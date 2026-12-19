#!/usr/bin/env python3
"""Ingesta de inteligencia de amenazas para el Threat-to-Risk Dashboard.

Este script es la primera pieza del pipeline. Se ejecuta de forma periódica
(cada hora, desde GitHub Actions) y hace cuatro cosas:

1. Descarga indicadores de compromiso (IOC) de tres fuentes abiertas de
   abuse.ch: Feodo Tracker, URLhaus y ThreatFox.
2. Normaliza los registros a un modelo común y se queda solo con las
   direcciones IP públicas (descarta dominios e IP privadas o reservadas).
3. Geolocaliza cada IP con las bases de datos gratuitas GeoLite2 de MaxMind
   (ciudad y, si está disponible, sistema autónomo / proveedor).
4. Agrega y deduplica los datos y escribe un único ``data.json`` que consume
   el frontend estático publicado en GitHub Pages.

Variables de entorno (secretos, nunca en el código ni en el repositorio):
    ABUSECH_AUTH_KEY      Clave personal de https://auth.abuse.ch/ (obligatoria
                          para URLhaus y ThreatFox desde junio de 2025).
    MAXMIND_ACCOUNT_ID    ID de cuenta de MaxMind (solo con --download-geoip).
    MAXMIND_LICENSE_KEY   Clave de licencia de MaxMind (solo con --download-geoip).

Uso:
    python scripts/ingest.py --download-geoip
    python scripts/ingest.py --output site/data/data.json --threatfox-days 1

Códigos de salida:
    0  Ejecución correcta (aunque alguna fuente haya fallado de forma aislada).
    1  Todas las fuentes han fallado; no se sobrescribe el data.json anterior.
    2  Error de configuración (falta la base de datos GeoLite2 o credenciales).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import sys
import tarfile
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import geoip2.database
import geoip2.errors
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ---------------------------------------------------------------------------
# Constantes de configuración
# ---------------------------------------------------------------------------

#: Versión del esquema de data.json. Se incrementa si cambia la estructura,
#: para que el frontend pueda detectar incompatibilidades.
SCHEMA_VERSION = "1.0"

#: Identificarse con un User-Agent propio es una cortesía con los proveedores
#: de datos: si algo va mal, saben quién hace las peticiones.
USER_AGENT = "threat-to-risk-dashboard/0.1 (+https://github.com/)"

#: Endpoints de las fuentes. Centralizarlos facilita revisarlos si cambian.
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
MAXMIND_DOWNLOAD_URL = (
    "https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz"
)

#: Ediciones de GeoLite2 que usamos. La de ASN es opcional pero muy útil para
#: el análisis de riesgo (concentración de amenazas por proveedor de hosting).
GEOIP_CITY_EDITION = "GeoLite2-City"
GEOIP_ASN_EDITION = "GeoLite2-ASN"

#: Antigüedad máxima (en días) de una base local antes de volver a descargarla.
GEOIP_MAX_AGE_DAYS = 3

#: Causa probable de cada error HTTP de la descarga de MaxMind.
MAXMIND_HTTP_HINTS = {
    401: (
        "credenciales rechazadas. Revisa que MAXMIND_ACCOUNT_ID sea el número de "
        "cuenta (no el email) y MAXMIND_LICENSE_KEY la clave completa (no su ID), "
        "sin comillas ni espacios"
    ),
    403: (
        "la cuenta no tiene acceso a esta base. Comprueba en el portal de MaxMind "
        "que tu cuenta GeoLite está activa y que la clave de licencia no está revocada"
    ),
    404: "edición no encontrada; revisa el nombre de la base",
    429: "límite de descargas alcanzado; espera unas horas antes de reintentar",
}

#: Timeout de las peticiones HTTP: (conexión, lectura) en segundos. Sin
#: timeout, una petición colgada bloquearía el job de Actions hasta su límite.
HTTP_TIMEOUT = (10, 60)

#: Límites que imponen las propias APIs.
URLHAUS_MAX_LIMIT = 1000
THREATFOX_MAX_DAYS = 7

#: Precisión de las coordenadas publicadas. GeoLite2 no es preciso a nivel de
#: calle; publicar más decimales daría una falsa sensación de exactitud.
COORD_DECIMALS = 2

#: Ruta de salida por defecto (carpeta que publicará GitHub Pages).
DEFAULT_OUTPUT = Path("site/data/data.json")
DEFAULT_GEOIP_DIR = Path("data/geoip")

logger = logging.getLogger("ingest")


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Indicator:
    """Un indicador de compromiso normalizado, independiente de su fuente.

    Attributes:
        ip: Dirección IP pública en formato canónico.
        source: Fuente de origen (``feodo``, ``urlhaus`` o ``threatfox``).
        threat_type: Tipo de amenaza (p. ej. ``botnet_cc``, ``malware_download``).
        port: Puerto asociado, si la fuente lo proporciona.
        malware: Familia de malware, si se conoce.
        first_seen: Primera observación en ISO 8601 (UTC), si se conoce.
        confidence: Nivel de confianza 0-100 (solo ThreatFox lo publica).
        status: Estado en origen (``online``/``offline``), si se conoce.
        tags: Etiquetas libres aportadas por la comunidad.
    """

    ip: str
    source: str
    threat_type: str
    port: int | None = None
    malware: str | None = None
    first_seen: str | None = None
    confidence: int | None = None
    status: str | None = None
    tags: tuple[str, ...] = ()


@dataclass(slots=True)
class FeedResult:
    """Resultado de procesar una fuente, incluido su estado y lo descartado.

    Guardar qué se ha descartado y por qué no es un detalle menor: es lo que
    permite documentar los sesgos del dataset en el panel y en el README.
    """

    name: str
    url: str
    status: str = "ok"  # "ok" | "error"
    error: str | None = None
    raw_count: int = 0
    indicators: list[Indicator] = field(default_factory=list)
    discarded: Counter[str] = field(default_factory=Counter)


class GeoLookup(Protocol):
    """Interfaz mínima de un geolocalizador (permite usar un doble en tests)."""

    def lookup(self, ip: str) -> dict[str, Any] | None:
        """Devuelve los datos geográficos de una IP o ``None`` si no se conoce."""
        ...


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


class ConfigError(Exception):
    """Error de configuración que impide ejecutar la ingesta."""


def build_session(auth_key: str | None) -> requests.Session:
    """Crea una sesión HTTP con reintentos y cabeceras comunes.

    Los reintentos con *backoff* exponencial absorben fallos transitorios
    (errores 5xx o 429 por limitación de tasa) sin intervención manual.

    Args:
        auth_key: Clave de abuse.ch. Si se indica, se envía en la cabecera
            ``Auth-Key`` de todas las peticiones.

    Returns:
        Sesión de ``requests`` lista para usar.
    """
    retry = Retry(
        total=3,
        backoff_factor=2,  # Espera 2 s, 4 s y 8 s entre intentos.
        status_forcelist=(429, 500, 502, 503, 504),
        # Las consultas POST de ThreatFox son de solo lectura (idempotentes),
        # por lo que reintentarlas es seguro.
        allowed_methods=frozenset({"GET", "POST"}),
        respect_retry_after_header=True,
    )
    session = requests.Session()
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.headers["User-Agent"] = USER_AGENT
    if auth_key:
        session.headers["Auth-Key"] = auth_key
    return session


def parse_public_ip(value: Any) -> str | None:
    """Valida un valor como IP pública y la devuelve en formato canónico.

    Se descartan las IP privadas, de loopback, reservadas, etc.: no se pueden
    geolocalizar y suelen indicar un error en el dato de origen.

    Args:
        value: Valor candidato (normalmente una cadena).

    Returns:
        La IP normalizada o ``None`` si no es una IP pública válida.
    """
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    return ip.compressed if ip.is_global else None


def normalize_timestamp(value: Any) -> str | None:
    """Convierte una fecha de abuse.ch a ISO 8601 en UTC.

    abuse.ch publica fechas como ``"2026-12-12 10:00:00"`` o
    ``"2026-12-12 10:00:00 UTC"``, siempre en UTC.

    Args:
        value: Fecha en el formato de origen.

    Returns:
        Fecha en formato ``YYYY-MM-DDTHH:MM:SSZ`` o ``None`` si no se reconoce.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().removesuffix("UTC").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            parsed = datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    return None


def _to_int(value: Any) -> int | None:
    """Convierte a entero de forma tolerante (los feeds mezclan str e int)."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _clean_tags(tags: Any) -> tuple[str, ...]:
    """Normaliza la lista de etiquetas (puede venir como ``None`` o lista)."""
    if not isinstance(tags, list):
        return ()
    return tuple(str(tag).strip() for tag in tags if str(tag).strip())


def _utc_now() -> str:
    """Devuelve la fecha y hora actuales en ISO 8601 (UTC)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Parsers: transforman la respuesta de cada fuente al modelo común.
# Son funciones puras (sin red), lo que permite probarlas con datos de ejemplo.
# ---------------------------------------------------------------------------


def parse_feodo(payload: Any, result: FeedResult) -> None:
    """Procesa el blocklist JSON de Feodo Tracker (servidores C2 de botnets).

    Nota: desde las operaciones policiales contra Emotet (2021) y Operation
    Endgame (2024) este dataset puede estar vacío. Una lista vacía es una
    respuesta válida, no un error.

    Args:
        payload: JSON decodificado (lista de objetos).
        result: Resultado de la fuente, que se rellena in situ.
    """
    if not isinstance(payload, list):
        raise ValueError("Respuesta inesperada de Feodo Tracker: se esperaba una lista")

    result.raw_count = len(payload)
    for entry in payload:
        ip = parse_public_ip(entry.get("ip_address"))
        if ip is None:
            result.discarded["ip_no_publica_o_invalida"] += 1
            continue
        result.indicators.append(
            Indicator(
                ip=ip,
                source="feodo",
                threat_type="botnet_cc",
                port=_to_int(entry.get("port")),
                malware=entry.get("malware") or None,
                first_seen=normalize_timestamp(entry.get("first_seen")),
                status=entry.get("status") or None,
            )
        )


def parse_urlhaus(payload: Any, result: FeedResult) -> None:
    """Procesa las URL recientes de URLhaus (distribución de malware).

    URLhaus publica URL, no IP. Solo nos quedamos con las URL cuyo *host* es
    una IP literal. Las que usan un dominio se descartan y se contabilizan:
    resolverlas por DNS desde el runner de CI introduciría ruido (CDN, fast
    flux) y supondría consultar infraestructura maliciosa activamente.

    Args:
        payload: JSON decodificado (objeto con ``query_status`` y ``urls``).
        result: Resultado de la fuente, que se rellena in situ.
    """
    status = payload.get("query_status") if isinstance(payload, dict) else None
    if status == "no_results":
        return
    if status != "ok":
        raise ValueError(f"URLhaus devolvió query_status={status!r}")

    entries = payload.get("urls") or []
    result.raw_count = len(entries)
    for entry in entries:
        ip = parse_public_ip(entry.get("host"))
        if ip is None:
            result.discarded["host_es_dominio_o_ip_no_publica"] += 1
            continue
        try:
            port = urlsplit(entry.get("url", "")).port
        except ValueError:  # Puerto fuera de rango en la URL de origen.
            port = None
        result.indicators.append(
            Indicator(
                ip=ip,
                source="urlhaus",
                threat_type=entry.get("threat") or "malware_download",
                port=port,
                first_seen=normalize_timestamp(entry.get("date_added")),
                status=entry.get("url_status") or None,
                tags=_clean_tags(entry.get("tags")),
            )
        )


def parse_threatfox(payload: Any, result: FeedResult) -> None:
    """Procesa los IOC recientes de ThreatFox.

    ThreatFox mezcla tipos de IOC (``ip:port``, ``domain``, ``url``, hashes).
    Aprovechamos ``ip:port`` y las ``url`` cuyo host es una IP; el resto se
    contabiliza como descartado por tipo.

    Args:
        payload: JSON decodificado (objeto con ``query_status`` y ``data``).
        result: Resultado de la fuente, que se rellena in situ.
    """
    status = payload.get("query_status") if isinstance(payload, dict) else None
    if status == "no_result":
        return
    if status != "ok":
        raise ValueError(f"ThreatFox devolvió query_status={status!r}")

    entries = payload.get("data") or []
    result.raw_count = len(entries)
    for entry in entries:
        ioc_type = entry.get("ioc_type")
        ioc = str(entry.get("ioc", ""))
        port: int | None = None

        if ioc_type == "ip:port":
            # rpartition separa por el ÚLTIMO ":" (compatible con IPv6).
            host, _, port_text = ioc.rpartition(":")
            port = _to_int(port_text)
        elif ioc_type == "url":
            try:
                parts = urlsplit(ioc)
                host, port = parts.hostname or "", parts.port
            except ValueError:
                host = ""
        else:
            result.discarded[f"tipo_{ioc_type}"] += 1
            continue

        ip = parse_public_ip(host)
        if ip is None:
            result.discarded["host_es_dominio_o_ip_no_publica"] += 1
            continue

        result.indicators.append(
            Indicator(
                ip=ip,
                source="threatfox",
                threat_type=entry.get("threat_type") or "unknown",
                port=port,
                malware=entry.get("malware_printable") or None,
                first_seen=normalize_timestamp(entry.get("first_seen")),
                confidence=_to_int(entry.get("confidence_level")),
                tags=_clean_tags(entry.get("tags")),
            )
        )


# ---------------------------------------------------------------------------
# Descarga de fuentes
# ---------------------------------------------------------------------------


def fetch_feodo(session: requests.Session) -> FeedResult:
    """Descarga y procesa Feodo Tracker."""
    result = FeedResult(name="feodo", url=FEODO_URL)
    response = session.get(FEODO_URL, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    parse_feodo(response.json(), result)
    return result


def fetch_urlhaus(session: requests.Session, limit: int) -> FeedResult:
    """Descarga y procesa las últimas ``limit`` URL de URLhaus."""
    url = URLHAUS_RECENT_URL.format(limit=limit)
    result = FeedResult(name="urlhaus", url=url)
    response = session.get(url, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    parse_urlhaus(response.json(), result)
    return result


def fetch_threatfox(session: requests.Session, days: int) -> FeedResult:
    """Descarga y procesa los IOC de ThreatFox de los últimos ``days`` días."""
    result = FeedResult(name="threatfox", url=THREATFOX_API_URL)
    response = session.post(
        THREATFOX_API_URL,
        json={"query": "get_iocs", "days": days},
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    parse_threatfox(response.json(), result)
    return result


def run_feed(name: str, url: str, fetcher: Any, *args: Any) -> FeedResult:
    """Ejecuta una fuente aislando sus fallos del resto del pipeline.

    Principio de degradación controlada: si una fuente cae, el dashboard
    sigue mostrando las demás y marca la caída de forma visible.

    Args:
        name: Nombre de la fuente (para logs y data.json).
        url: Endpoint (para documentar el origen aunque falle).
        fetcher: Función de descarga de la fuente.
        *args: Argumentos para ``fetcher``.

    Returns:
        El resultado de la fuente, con ``status="error"`` si ha fallado.
    """
    logger.info("Descargando fuente %s…", name)
    try:
        result = fetcher(*args)
    except (requests.RequestException, ValueError) as exc:
        # ValueError cubre JSON inválido y respuestas con formato inesperado.
        # No se registra la excepción completa para no volcar cabeceras
        # (que contienen la Auth-Key) en los logs públicos de Actions.
        logger.error("Fuente %s fallida: %s", name, type(exc).__name__)
        return FeedResult(name=name, url=url, status="error", error=type(exc).__name__)

    logger.info(
        "Fuente %s: %d registros, %d IP válidas, %d descartados",
        name,
        result.raw_count,
        len(result.indicators),
        sum(result.discarded.values()),
    )
    return result


# ---------------------------------------------------------------------------
# Geolocalización (MaxMind GeoLite2)
# ---------------------------------------------------------------------------


def download_geoip_db(edition: str, dest_dir: Path, account_id: str, license_key: str) -> Path:
    """Descarga una base de datos GeoLite2 y extrae el fichero ``.mmdb``.

    MaxMind distribuye un ``.tar.gz``. En lugar de ``tar.extractall`` (que
    expone a ataques de *path traversal* con rutas como ``../../etc``), se
    localiza el ``.mmdb`` y se copia su contenido a una ruta que controlamos.

    Args:
        edition: Edición a descargar (p. ej. ``GeoLite2-City``).
        dest_dir: Carpeta de destino.
        account_id: ID de cuenta de MaxMind.
        license_key: Clave de licencia de MaxMind.

    Returns:
        Ruta al fichero ``.mmdb`` descargado.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / f"{edition}.mmdb"

    # MaxMind actualiza GeoLite2 unas dos veces por semana y limita las
    # descargas diarias. Si la copia local es reciente, no se vuelve a bajar
    # (importante cuando el script se ejecute cada hora en GitHub Actions).
    if target.is_file():
        age_days = (time.time() - target.stat().st_mtime) / 86_400
        if age_days < GEOIP_MAX_AGE_DAYS:
            logger.info("%s ya está actualizado (%.1f días); no se descarga", edition, age_days)
            return target

    url = MAXMIND_DOWNLOAD_URL.format(edition=edition)
    logger.info("Descargando %s de MaxMind…", edition)

    with tempfile.TemporaryFile() as tmp:
        with requests.get(
            url,
            auth=(account_id, license_key),  # Autenticación HTTP Basic.
            headers={"User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
            stream=True,
        ) as response:
            if not response.ok:
                # Se traduce el código HTTP a un mensaje accionable. No se
                # incluyen las credenciales: solo el código y la causa probable.
                hint = MAXMIND_HTTP_HINTS.get(response.status_code, "respuesta inesperada")
                raise ConfigError(
                    f"MaxMind respondió HTTP {response.status_code} al descargar {edition}: {hint}"
                )
            for chunk in response.iter_content(chunk_size=1 << 20):
                tmp.write(chunk)
        tmp.seek(0)

        with tarfile.open(fileobj=tmp, mode="r:gz") as archive:
            member = next(
                (m for m in archive.getmembers() if m.isfile() and m.name.endswith(".mmdb")),
                None,
            )
            if member is None:
                raise ConfigError(f"El archivo de {edition} no contiene un .mmdb")
            source = archive.extractfile(member)
            if source is None:
                raise ConfigError(f"No se pudo leer el .mmdb de {edition}")
            target.write_bytes(source.read())

    logger.info("%s guardado en %s", edition, target)
    return target


class GeoLocator:
    """Geolocalizador basado en las bases locales GeoLite2.

    Se usa como gestor de contexto para garantizar que los ficheros se cierran.
    Las consultas son locales (sin red), por lo que geolocalizar miles de IP
    lleva milisegundos y no filtra las IP a ningún servicio externo.
    """

    def __init__(self, city_db: Path, asn_db: Path | None = None) -> None:
        if not city_db.is_file():
            raise ConfigError(
                f"No se encuentra {city_db}. Ejecuta con --download-geoip "
                "o descarga GeoLite2-City manualmente."
            )
        self._city = geoip2.database.Reader(str(city_db))
        self._asn = geoip2.database.Reader(str(asn_db)) if asn_db and asn_db.is_file() else None
        if self._asn is None:
            logger.warning("Sin base GeoLite2-ASN: no se incluirá el proveedor (ASN)")

    def __enter__(self) -> GeoLocator:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._city.close()
        if self._asn is not None:
            self._asn.close()

    def lookup(self, ip: str) -> dict[str, Any] | None:
        """Geolocaliza una IP.

        Args:
            ip: Dirección IP pública.

        Returns:
            Diccionario con coordenadas, país, ciudad y ASN, o ``None`` si la
            IP no está en la base o no tiene coordenadas.
        """
        try:
            city = self._city.city(ip)
        except (geoip2.errors.AddressNotFoundError, ValueError):
            return None
        lat, lon = city.location.latitude, city.location.longitude
        if lat is None or lon is None:
            return None

        geo: dict[str, Any] = {
            "lat": round(lat, COORD_DECIMALS),
            "lon": round(lon, COORD_DECIMALS),
            "country_iso": city.country.iso_code,
            "country": city.country.name,
            "city": city.city.name,
            # Radio de incertidumbre en km: útil para no sobreinterpretar.
            "accuracy_km": city.location.accuracy_radius,
            "asn": None,
            "as_org": None,
        }
        if self._asn is not None:
            try:
                asn = self._asn.asn(ip)
                geo["asn"] = asn.autonomous_system_number
                geo["as_org"] = asn.autonomous_system_organization
            except (geoip2.errors.AddressNotFoundError, ValueError):
                pass
        return geo


# ---------------------------------------------------------------------------
# Agregación y salida
# ---------------------------------------------------------------------------


def _top(counter: Counter[str], key: str, limit: int | None = None) -> list[dict[str, Any]]:
    """Convierte un Counter en una lista ordenada apta para JSON."""
    return [{key: name, "count": count} for name, count in counter.most_common(limit)]


def build_dataset(feeds: list[FeedResult], geo: GeoLookup) -> dict[str, Any]:
    """Une, deduplica, geolocaliza y resume los indicadores de todas las fuentes.

    Una misma IP puede aparecer en varias fuentes (p. ej. un C2 en ThreatFox y
    una URL de descarga en URLhaus). Se agrupa en un único punto del mapa que
    conserva todas sus fuentes, familias y puertos: que varias fuentes
    coincidan aumenta la confianza en el indicador.

    Args:
        feeds: Resultados de todas las fuentes.
        geo: Geolocalizador.

    Returns:
        Diccionario listo para serializar como data.json.
    """
    points: dict[str, dict[str, Any]] = {}
    not_geolocated = 0

    for feed in feeds:
        for ind in feed.indicators:
            point = points.get(ind.ip)
            if point is None:
                location = geo.lookup(ind.ip)
                if location is None:
                    not_geolocated += 1
                    continue
                point = {
                    "ip": ind.ip,
                    **location,
                    "sources": set(),
                    "malware": set(),
                    "threat_types": set(),
                    "ports": set(),
                    "first_seen": ind.first_seen,
                    "confidence": ind.confidence,
                    "observations": 0,
                }
                points[ind.ip] = point

            point["sources"].add(ind.source)
            point["threat_types"].add(ind.threat_type)
            point["observations"] += 1
            if ind.malware:
                point["malware"].add(ind.malware)
            if ind.port is not None:
                point["ports"].add(ind.port)
            # Primera observación = la más antigua; las fechas ISO 8601
            # en UTC se ordenan correctamente como texto.
            if ind.first_seen and (
                point["first_seen"] is None or ind.first_seen < point["first_seen"]
            ):
                point["first_seen"] = ind.first_seen
            if ind.confidence is not None:
                point["confidence"] = max(point["confidence"] or 0, ind.confidence)

    # Los sets no son serializables en JSON: se convierten a listas ordenadas
    # (el orden estable hace que los diffs de data.json entre commits sean legibles).
    point_list = []
    for point in sorted(points.values(), key=lambda p: p["ip"]):
        for key in ("sources", "malware", "threat_types", "ports"):
            point[key] = sorted(point[key])
        point_list.append(point)

    by_country: Counter[str] = Counter()
    country_names: dict[str, str] = {}
    by_malware: Counter[str] = Counter()
    by_threat: Counter[str] = Counter()
    by_asn: Counter[str] = Counter()
    for point in point_list:
        iso = point["country_iso"] or "??"
        by_country[iso] += 1
        country_names[iso] = point["country"] or "Desconocido"
        by_malware.update(point["malware"] or ["sin_familia"])
        by_threat.update(point["threat_types"])
        if point["as_org"]:
            by_asn[point["as_org"]] += 1

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _utc_now(),
        "sources": {
            feed.name: {
                "status": feed.status,
                "error": feed.error,
                "url": feed.url,
                "raw_records": feed.raw_count,
                "ip_indicators": len(feed.indicators),
                "discarded": dict(feed.discarded),
            }
            for feed in feeds
        },
        "summary": {
            "unique_ips": len(point_list),
            "not_geolocated": not_geolocated,
            "by_country": [
                {"country_iso": iso, "country": country_names[iso], "count": count}
                for iso, count in by_country.most_common()
            ],
            "by_malware": _top(by_malware, "malware", 20),
            "by_threat_type": _top(by_threat, "threat_type"),
            "by_as_org": _top(by_asn, "as_org", 20),
        },
        "points": point_list,
        "attribution": [
            "Datos de amenazas: abuse.ch (Feodo Tracker, URLhaus, ThreatFox).",
            "This product includes GeoLite2 data created by MaxMind, "
            "available from https://www.maxmind.com.",
        ],
    }


def write_json_atomic(data: dict[str, Any], path: Path) -> None:
    """Escribe el JSON de forma atómica.

    Se escribe primero en un fichero temporal del mismo directorio y después
    se renombra. Así nunca queda un data.json a medio escribir si el proceso
    se interrumpe, y el frontend siempre lee un fichero completo y válido.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".data-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(data, tmp, ensure_ascii=False, indent=2)
            tmp.write("\n")
        os.replace(tmp_name, path)  # Operación atómica en el mismo sistema de ficheros.
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Punto de entrada
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Define y procesa los argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        description="Descarga feeds de abuse.ch, geolocaliza las IP y genera data.json.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Ruta del JSON de salida (por defecto: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--geoip-dir",
        type=Path,
        default=DEFAULT_GEOIP_DIR,
        help=f"Carpeta de las bases GeoLite2 (por defecto: {DEFAULT_GEOIP_DIR})",
    )
    parser.add_argument(
        "--download-geoip",
        action="store_true",
        help="Descarga (o actualiza) las bases GeoLite2 antes de la ingesta",
    )
    parser.add_argument(
        "--urlhaus-limit",
        type=int,
        default=URLHAUS_MAX_LIMIT,
        help=f"Número de URL recientes de URLhaus (1-{URLHAUS_MAX_LIMIT})",
    )
    parser.add_argument(
        "--threatfox-days",
        type=int,
        default=1,
        help=f"Días de IOC de ThreatFox (1-{THREATFOX_MAX_DAYS})",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Nivel de detalle de los logs",
    )
    args = parser.parse_args(argv)

    # Validación temprana: mejor fallar al arrancar que a mitad de ejecución.
    if not 1 <= args.urlhaus_limit <= URLHAUS_MAX_LIMIT:
        parser.error(f"--urlhaus-limit debe estar entre 1 y {URLHAUS_MAX_LIMIT}")
    if not 1 <= args.threatfox_days <= THREATFOX_MAX_DAYS:
        parser.error(f"--threatfox-days debe estar entre 1 y {THREATFOX_MAX_DAYS}")
    return args


def main(argv: list[str] | None = None) -> int:
    """Orquesta la ingesta completa y devuelve el código de salida."""
    args = parse_args(argv)
    logging.basicConfig(
        level=args.log_level,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )

    # Los secretos se leen del entorno (GitHub Actions los inyecta desde
    # "Secrets"). Nunca se aceptan como argumentos: quedarían en el historial
    # de la shell y en los logs.
    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip() or None
    if auth_key is None:
        logger.warning(
            "ABUSECH_AUTH_KEY no definida: URLhaus y ThreatFox rechazarán las peticiones"
        )

    try:
        if args.download_geoip:
            account_id = os.environ.get("MAXMIND_ACCOUNT_ID", "").strip()
            license_key = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
            if not (account_id and license_key):
                raise ConfigError("Faltan MAXMIND_ACCOUNT_ID y/o MAXMIND_LICENSE_KEY")
            for edition in (GEOIP_CITY_EDITION, GEOIP_ASN_EDITION):
                try:
                    download_geoip_db(edition, args.geoip_dir, account_id, license_key)
                except (ConfigError, requests.RequestException) as exc:
                    # Degradación controlada: una base de hace unos días sigue
                    # siendo válida para geolocalizar. Solo se aborta si no
                    # hay ninguna copia local que usar.
                    if not (args.geoip_dir / f"{edition}.mmdb").is_file():
                        raise
                    logger.warning(
                        "No se pudo actualizar %s (%s); se usa la copia local",
                        edition,
                        exc if isinstance(exc, ConfigError) else type(exc).__name__,
                    )

        session = build_session(auth_key)
        feeds = [
            run_feed("feodo", FEODO_URL, fetch_feodo, session),
            run_feed(
                "urlhaus",
                URLHAUS_RECENT_URL.format(limit=args.urlhaus_limit),
                fetch_urlhaus,
                session,
                args.urlhaus_limit,
            ),
            run_feed(
                "threatfox",
                THREATFOX_API_URL,
                fetch_threatfox,
                session,
                args.threatfox_days,
            ),
        ]

        if all(feed.status == "error" for feed in feeds):
            # Mejor mostrar datos de hace una hora que un mapa vacío.
            logger.error("Todas las fuentes han fallado; se conserva el data.json anterior")
            return 1

        with GeoLocator(
            args.geoip_dir / f"{GEOIP_CITY_EDITION}.mmdb",
            args.geoip_dir / f"{GEOIP_ASN_EDITION}.mmdb",
        ) as geo:
            dataset = build_dataset(feeds, geo)

    except ConfigError as exc:
        logger.error("Error de configuración: %s", exc)
        return 2
    except requests.RequestException as exc:
        logger.error("Fallo de red descargando GeoLite2: %s", type(exc).__name__)
        return 2

    write_json_atomic(dataset, args.output)
    logger.info(
        "data.json generado en %s: %d IP únicas en %d países (%d sin geolocalizar)",
        args.output,
        dataset["summary"]["unique_ips"],
        len(dataset["summary"]["by_country"]),
        dataset["summary"]["not_geolocated"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
