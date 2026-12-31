#!/usr/bin/env python3
"""Capa de riesgo (GRC) del Threat-to-Risk Dashboard.

Traduce vulnerabilidades explotadas activamente a lenguaje de riesgo:

1. Descarga el catálogo KEV de CISA (Known Exploited Vulnerabilities).
2. Se queda con las CVE añadidas al KEV en la ventana de análisis (90 días
   por defecto) y las enriquece con:
   - CVSS de NVD, para estimar el IMPACTO técnico;
   - EPSS de FIRST, para estimar la PROBABILIDAD de explotación.
3. Calcula un riesgo inherente "probabilidad × impacto" en escala 5×5.
4. Mapea cada CVE a controles de ISO/IEC 27001:2022 (Anexo A) y NIST CSF 2.0
   con las reglas de ``mappings/controles.yaml``, guardando qué regla
   justifica cada control (trazabilidad) y separando los que ayudan a quien
   usa el producto de los que solo describen el origen del fallo.
5. Escribe ``risk.json`` para el panel web y el informe ejecutivo.

Limitación de fondo, documentada también en la web y en el informe: es un
riesgo GENÉRICO. El riesgo real de una organización depende de si tiene el
producto afectado y de lo crítico que sea ese activo, lo que exige cruzar
estos datos con su inventario (ISO A.5.9 / CSF ID.AM-02).

Variables de entorno (opcionales):
    NVD_API_KEY   Clave de NVD: sube el límite de peticiones. Sin ella funciona,
                  porque el script hace una sola petición por ejecución.

Uso:
    python scripts/risk.py --output site/data/risk.json

Códigos de salida:
    0  Correcto (aunque NVD o EPSS fallen: se degrada y se indica en el JSON).
    1  No se pudo obtener el KEV: sin él no hay capa de riesgo.
    2  Error de configuración (fichero de mapeo inválido).
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import requests
import yaml

# Reutilizamos utilidades ya probadas de la ingesta de amenazas.
from ingest import build_session, write_json_atomic

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "2.0"

#: Fuente oficial del KEV y réplica oficial de CISA en GitHub (respaldo).
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

HTTP_TIMEOUT = (10, 90)
DEFAULT_WINDOW_DAYS = 90
#: La API de EPSS admite hasta 2000 caracteres en el parámetro cve: con lotes
#: de 80 CVE (≈ 16 caracteres cada una) quedamos holgadamente por debajo.
EPSS_BATCH = 80

DEFAULT_MAPPING = Path("mappings/controles.yaml")
DEFAULT_OUTPUT = Path("site/data/risk.json")

logger = logging.getLogger("risk")


# ---------------------------------------------------------------------------
# Metodología de riesgo (escala 5×5)
#
# Se define en datos, no solo en código, para publicarla tal cual en la web
# y en el informe: una metodología que no se puede leer no se puede auditar.
# ---------------------------------------------------------------------------

#: Umbrales de EPSS (probabilidad de explotación en 30 días) -> nivel 1-5.
EPSS_BANDS = ((0.50, 5), (0.20, 4), (0.05, 3), (0.01, 2), (0.0, 1))

#: Umbrales de CVSS base -> impacto 1-5.
CVSS_BANDS = ((9.0, 5), (8.0, 4), (7.0, 3), (4.0, 2), (0.0, 1))

#: Explotación confirmada (está en el KEV): la probabilidad nunca baja de 2.
KEV_MIN_LIKELIHOOD = 2
#: Si no hay CVSS (NVD aún no la ha analizado), se asume impacto medio.
DEFAULT_IMPACT = 3
#: Si no hay EPSS, se asume probabilidad media.
DEFAULT_LIKELIHOOD = 3

#: Niveles de riesgo según la puntuación (probabilidad × impacto, 1-25).
LEVELS = (("critico", 20), ("alto", 10), ("medio", 5), ("bajo", 1))
LEVEL_LABELS = {"critico": "Crítico", "alto": "Alto", "medio": "Medio", "bajo": "Bajo"}

METHODOLOGY = {
    "probabilidad": (
        "Banda de EPSS (probabilidad de explotación en 30 días): ≥50 % → 5, ≥20 % → 4, "
        "≥5 % → 3, ≥1 % → 2, resto → 1. +1 si CISA documenta uso en ransomware (máx. 5). "
        f"Mínimo {KEV_MIN_LIKELIHOOD}, porque toda CVE del KEV tiene explotación confirmada. "
        f"Sin EPSS se asume {DEFAULT_LIKELIHOOD}."
    ),
    "impacto": (
        "Banda de CVSS base (NVD): ≥9,0 → 5, ≥8,0 → 4, ≥7,0 → 3, ≥4,0 → 2, resto → 1. "
        f"Sin CVSS publicado se asume {DEFAULT_IMPACT} y se marca como estimado."
    ),
    "nivel": (
        "Puntuación = probabilidad × impacto (1-25): ≥20 crítico, ≥10 alto, ≥5 medio, <5 bajo."
    ),
    "alcance": (
        "Riesgo inherente y genérico: no considera si la organización tiene el producto "
        "ni la criticidad del activo. Para un riesgo real hay que cruzarlo con el inventario."
    ),
}


def band(value: float, bands: tuple[tuple[float, int], ...]) -> int:
    """Devuelve el nivel de la primera banda cuyo umbral alcanza ``value``."""
    for threshold, level in bands:
        if value >= threshold:
            return level
    return bands[-1][1]


def likelihood_of(epss: float | None, ransomware: bool) -> int:
    """Probabilidad 1-5 a partir del EPSS y del uso en ransomware."""
    base = DEFAULT_LIKELIHOOD if epss is None else band(epss, EPSS_BANDS)
    if ransomware:
        base += 1
    return max(KEV_MIN_LIKELIHOOD, min(5, base))


def impact_of(cvss: float | None) -> tuple[int, bool]:
    """Impacto 1-5 a partir del CVSS. Devuelve también si es una estimación."""
    if cvss is None:
        return DEFAULT_IMPACT, True
    return band(cvss, CVSS_BANDS), False


def level_of(score: int) -> str:
    """Nivel de riesgo (clave) para una puntuación 1-25."""
    for name, threshold in LEVELS:
        if score >= threshold:
            return name
    return "bajo"


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class KevEntry:
    """Una vulnerabilidad del catálogo KEV (solo los campos que usamos)."""

    cve: str
    vendor: str
    product: str
    name: str
    description: str
    date_added: str  # AAAA-MM-DD
    due_date: str | None
    ransomware: bool
    cwes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CvssInfo:
    score: float
    version: str
    severity: str | None
    vector: str | None


@dataclass(slots=True)
class SourceStatus:
    status: str = "ok"
    error: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "error": self.error, **self.detail}


# ---------------------------------------------------------------------------
# Mapeo a controles
# ---------------------------------------------------------------------------


#: Papeles de un control, vistos desde la organización que usa el producto.
#: "remedia" y "compensa" son accionables para ella; "origen" solo lo es para
#: quien desarrolla el producto, y por eso no compite en los rankings.
ACTIONABLE_ROLES = ("remedia", "compensa")
ROLES = (*ACTIONABLE_ROLES, "origen")
FRAMEWORKS = ("iso27001", "csf2")


class ControlMapper:
    """Aplica las reglas de ``controles.yaml`` a una CVE."""

    def __init__(self, config: dict[str, Any]) -> None:
        try:
            self.iso_names: dict[str, str] = config["catalogo"]["iso27001"]
            self.csf_names: dict[str, str] = config["catalogo"]["csf2"]
            self.rules: list[dict[str, Any]] = config["reglas"]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"Fichero de mapeo sin la clave {exc}") from exc

        for rule in self.rules:
            self._validate(rule)
            if "producto" in rule["cuando"]:
                # Se compila una vez; IGNORECASE porque los nombres varían.
                rule["_regex"] = re.compile(rule["cuando"]["producto"], re.IGNORECASE)

    def _validate(self, rule: dict[str, Any]) -> None:
        """Detecta erratas al cargar, antes de publicar un mapeo incompleto."""
        # Una clave desconocida ("compensan", o el formato de la versión 1, con
        # los controles sin papel) se ignoraría en silencio.
        unknown = set(rule) - {"id", "descripcion", "nota", "cuando", *ROLES}
        if unknown:
            raise ValueError(f"Regla {rule['id']}: claves desconocidas {sorted(unknown)}")
        if rule["cuando"].get("siempre") and "origen" in rule:
            raise ValueError(f"Regla {rule['id']}: una regla transversal no admite 'origen'")
        catalogs = {"iso27001": self.iso_names, "csf2": self.csf_names}
        for role in ROLES:
            for framework, controls in rule.get(role, {}).items():
                if framework not in catalogs:
                    raise ValueError(f"Regla {rule['id']}: marco desconocido {framework}")
                for control in controls:
                    if control not in catalogs[framework]:
                        raise ValueError(
                            f"Regla {rule['id']}: {control} no está en el catálogo {framework}"
                        )

    @classmethod
    def from_file(cls, path: Path) -> ControlMapper:
        with path.open(encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh))

    @staticmethod
    def _matches(rule: dict[str, Any], entry: KevEntry) -> bool:
        cond = rule["cuando"]
        if cond.get("siempre"):
            return True
        if "cwe" in cond and set(cond["cwe"]) & set(entry.cwes):
            return True
        if cond.get("ransomware") and entry.ransomware:
            return True
        return "_regex" in rule and bool(rule["_regex"].search(f"{entry.vendor} {entry.product}"))

    @staticmethod
    def _collect(rules: list[dict[str, Any]], roles: tuple[str, ...], framework: str) -> list[str]:
        """Unión ordenada de los controles de unas reglas para unos papeles."""
        found = {c for r in rules for role in roles for c in r.get(role, {}).get(framework, [])}
        return sorted(found, key=_control_sort_key if framework == "iso27001" else str)

    @property
    def baseline(self) -> dict[str, list[str]]:
        """Controles transversales: los de las reglas que se aplican a TODAS las CVE.

        Se separan de los específicos porque, al afectar a todo, siempre
        empatarían en cabeza de cualquier ranking sin aportar información.
        """
        common = [r for r in self.rules if r["cuando"].get("siempre")]
        return {f: self._collect(common, ACTIONABLE_ROLES, f) for f in FRAMEWORKS}

    @property
    def notes(self) -> list[str]:
        """Matices del mapeo que se publican con la metodología."""
        return [r["nota"] for r in self.rules if r.get("nota")]

    def map(self, entry: KevEntry) -> dict[str, list[str]]:
        """Controles de una CVE y reglas que los justifican.

        - ``<marco>``: accionables para quien usa el producto (con los transversales).
        - ``<marco>_specific``: los anteriores sin los transversales.
        - ``<marco>_origin``: causa del fallo, accionable solo para el fabricante.
        """
        matched = [r for r in self.rules if self._matches(r, entry)]
        base = self.baseline
        result: dict[str, list[str]] = {}
        for framework in FRAMEWORKS:
            actionable = self._collect(matched, ACTIONABLE_ROLES, framework)
            result[framework] = actionable
            result[f"{framework}_specific"] = [c for c in actionable if c not in base[framework]]
            result[f"{framework}_origin"] = self._collect(matched, ("origen",), framework)
        result["rules"] = [r["id"] for r in matched]
        return result


def _control_sort_key(control: str) -> tuple[int, ...]:
    """Ordena "A.8.8" antes que "A.8.20" (orden numérico, no alfabético)."""
    return tuple(int(part) for part in control.removeprefix("A.").split("."))


# ---------------------------------------------------------------------------
# Parsers (puros, sin red: se prueban con datos de ejemplo)
# ---------------------------------------------------------------------------


def parse_kev(payload: Any) -> tuple[list[KevEntry], dict[str, Any]]:
    """Convierte el JSON del KEV en entradas y metadatos del catálogo."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Formato de KEV inesperado")
    entries = []
    for item in payload["vulnerabilities"]:
        cve = str(item.get("cveID", "")).strip()
        if not cve.startswith("CVE-") or not item.get("dateAdded"):
            continue
        entries.append(
            KevEntry(
                cve=cve,
                vendor=str(item.get("vendorProject", "")).strip(),
                product=str(item.get("product", "")).strip(),
                name=str(item.get("vulnerabilityName", "")).strip(),
                description=str(item.get("shortDescription", "")).strip(),
                date_added=item["dateAdded"],
                due_date=item.get("dueDate") or None,
                ransomware=str(item.get("knownRansomwareCampaignUse", "")).lower() == "known",
                cwes=[c for c in item.get("cwes") or [] if isinstance(c, str)],
            )
        )
    meta = {"catalog_version": payload.get("catalogVersion"), "total": len(entries)}
    return entries, meta


def parse_nvd(payload: Any) -> tuple[dict[str, CvssInfo], dict[str, list[str]]]:
    """Extrae el CVSS y las CWE de cada CVE de una respuesta de la API de NVD.

    Preferencia de métrica: CVSS 3.1 > 3.0 > 4.0 > 2.0 y, dentro de cada
    versión, la puntuación "Primary" (de NVD) antes que la "Secondary" (por
    ejemplo, la que añade CISA mientras NVD analiza la CVE).
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Formato de NVD inesperado")
    cvss: dict[str, CvssInfo] = {}
    cwes: dict[str, list[str]] = {}
    for item in payload["vulnerabilities"]:
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        metrics = cve.get("metrics", {})
        for key, version in (
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV40", "4.0"),
            ("cvssMetricV2", "2.0"),
        ):
            candidates = metrics.get(key) or []
            if not candidates:
                continue
            best = sorted(candidates, key=lambda m: m.get("type") != "Primary")[0]
            data = best.get("cvssData", {})
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                cvss[cve_id] = CvssInfo(
                    score=float(score),
                    version=version,
                    severity=data.get("baseSeverity") or best.get("baseSeverity"),
                    vector=data.get("vectorString"),
                )
                break
        found = {
            d.get("value")
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
            if str(d.get("value", "")).startswith("CWE-")
        }
        if found:
            cwes[cve_id] = sorted(found)
    return cvss, cwes


def parse_epss(payload: Any) -> dict[str, tuple[float, float]]:
    """Devuelve {cve: (epss, percentil)} de una respuesta de la API de EPSS."""
    if not isinstance(payload, dict) or payload.get("status") != "OK":
        raise ValueError("Respuesta de EPSS no válida")
    result = {}
    for row in payload.get("data", []):
        try:
            result[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except (KeyError, TypeError, ValueError):
            continue
    return result


# ---------------------------------------------------------------------------
# Descargas
# ---------------------------------------------------------------------------


def fetch_kev(session: requests.Session) -> tuple[list[KevEntry], dict[str, Any]]:
    """Descarga el KEV de CISA, con la réplica de GitHub como respaldo."""
    last_error: Exception | None = None
    for url in KEV_URLS:
        try:
            response = session.get(url, timeout=HTTP_TIMEOUT)
            response.raise_for_status()
            entries, meta = parse_kev(response.json())
            meta["url"] = url
            return entries, meta
        except (requests.RequestException, ValueError) as exc:
            logger.warning("KEV no disponible en %s (%s)", url, type(exc).__name__)
            last_error = exc
    raise RuntimeError("No se pudo descargar el KEV de ninguna fuente") from last_error


def fetch_nvd(
    session: requests.Session, start: date, end: date, api_key: str | None
) -> tuple[dict[str, CvssInfo], dict[str, list[str]]]:
    """Pide a NVD todas las CVE añadidas al KEV entre ``start`` y ``end``.

    Una sola petición: el parámetro kevStartDate/kevEndDate filtra en el
    servidor y una página admite hasta 2000 resultados.
    """
    params = {
        "kevStartDate": f"{start.isoformat()}T00:00:00.000",
        "kevEndDate": f"{end.isoformat()}T23:59:59.999",
        "resultsPerPage": 2000,
    }
    headers = {"apiKey": api_key} if api_key else {}
    response = session.get(NVD_API_URL, params=params, headers=headers, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    return parse_nvd(response.json())


def fetch_epss(session: requests.Session, cves: list[str]) -> dict[str, tuple[float, float]]:
    """EPSS de una lista de CVE, en lotes."""
    result: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), EPSS_BATCH):
        batch = cves[i : i + EPSS_BATCH]
        response = session.get(EPSS_API_URL, params={"cve": ",".join(batch)}, timeout=HTTP_TIMEOUT)
        response.raise_for_status()
        result.update(parse_epss(response.json()))
    return result


# ---------------------------------------------------------------------------
# Cálculo del riesgo y agregados
# ---------------------------------------------------------------------------


def assess(
    entries: list[KevEntry],
    cvss: dict[str, CvssInfo],
    epss: dict[str, tuple[float, float]],
    nvd_cwes: dict[str, list[str]],
    mapper: ControlMapper,
    today: date,
) -> list[dict[str, Any]]:
    """Calcula el riesgo y los controles de cada CVE de la ventana."""
    rows = []
    for entry in entries:
        # Si el KEV no trae CWE, se usan las de NVD (mejor dato disponible).
        if not entry.cwes:
            entry.cwes = nvd_cwes.get(entry.cve, [])
        cv = cvss.get(entry.cve)
        ep = epss.get(entry.cve)
        likelihood = likelihood_of(ep[0] if ep else None, entry.ransomware)
        impact, estimated = impact_of(cv.score if cv else None)
        score = likelihood * impact
        controls = mapper.map(entry)
        overdue = bool(entry.due_date) and date.fromisoformat(entry.due_date) < today
        rows.append(
            {
                "cve": entry.cve,
                "vendor": entry.vendor,
                "product": entry.product,
                "name": entry.name,
                "description": entry.description,
                "date_added": entry.date_added,
                "due_date": entry.due_date,
                "overdue": overdue,
                "ransomware": entry.ransomware,
                "cwes": entry.cwes,
                "cvss": cv.score if cv else None,
                "cvss_version": cv.version if cv else None,
                "cvss_severity": cv.severity if cv else None,
                "epss": round(ep[0], 5) if ep else None,
                "epss_percentile": round(ep[1], 5) if ep else None,
                "likelihood": likelihood,
                "impact": impact,
                "impact_estimated": estimated,
                "score": score,
                "level": level_of(score),
                "iso27001": controls["iso27001"],
                "csf2": controls["csf2"],
                "iso27001_specific": controls["iso27001_specific"],
                "csf2_specific": controls["csf2_specific"],
                "iso27001_origin": controls["iso27001_origin"],
                "csf2_origin": controls["csf2_origin"],
                "rules": controls["rules"],
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{entry.cve}",
            }
        )
    # Orden de prioridad: puntuación, luego EPSS y, a igualdad, la más reciente.
    # Python ordena de forma estable: se ordena primero por el criterio menos
    # importante (fecha, descendente) y después por los principales.
    rows.sort(key=lambda r: r["date_added"], reverse=True)
    rows.sort(key=lambda r: (-r["score"], -(r["epss"] or 0)))
    return rows


def aggregate_controls(
    rows: list[dict[str, Any]], key: str, names: dict[str, str]
) -> list[dict[str, Any]]:
    """Agrega por control: nº de CVE y suma de riesgo (prioridad de inversión)."""
    count: Counter[str] = Counter()
    risk: defaultdict[str, int] = defaultdict(int)
    for row in rows:
        for control in row[key]:
            count[control] += 1
            risk[control] += row["score"]
    # A igualdad de riesgo y de CVE, orden natural del control (A.8.8 antes que A.8.28).
    natural = _control_sort_key if key.startswith("iso27001") else str
    ranked = sorted(count, key=lambda c: (-risk[c], -count[c], natural(c)))
    return [
        {"id": c, "name": names.get(c, c), "cves": count[c], "risk_sum": risk[c]} for c in ranked
    ]


def build_matrix(rows: list[dict[str, Any]]) -> list[list[int]]:
    """Matriz 5×5 de recuentos: matrix[probabilidad-1][impacto-1]."""
    matrix = [[0] * 5 for _ in range(5)]
    for row in rows:
        matrix[row["likelihood"] - 1][row["impact"] - 1] += 1
    return matrix


def build_risk_dataset(
    kev: list[KevEntry],
    kev_meta: dict[str, Any],
    cvss: dict[str, CvssInfo],
    nvd_cwes: dict[str, list[str]],
    epss: dict[str, tuple[float, float]],
    mapper: ControlMapper,
    statuses: dict[str, SourceStatus],
    today: date,
    window_days: int,
) -> dict[str, Any]:
    """Ensambla el contenido completo de risk.json."""
    start = today - timedelta(days=window_days)
    in_window = [e for e in kev if date.fromisoformat(e.date_added) >= start]
    rows = assess(in_window, cvss, epss, nvd_cwes, mapper, today)

    last_7 = (today - timedelta(days=7)).isoformat()
    by_level = Counter(r["level"] for r in rows)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_days": window_days,
        "window_start": start.isoformat(),
        "methodology": METHODOLOGY,
        "level_labels": LEVEL_LABELS,
        "sources": {name: s.as_dict() for name, s in statuses.items()},
        "summary": {
            "kev_total": kev_meta.get("total", 0),
            "kev_catalog_version": kev_meta.get("catalog_version"),
            "in_window": len(rows),
            "added_7d": sum(1 for r in rows if r["date_added"] >= last_7),
            "ransomware": sum(1 for r in rows if r["ransomware"]),
            "overdue": sum(1 for r in rows if r["overdue"]),
            "impact_estimated": sum(1 for r in rows if r["impact_estimated"]),
            "by_level": {lvl: by_level.get(lvl, 0) for lvl in ("critico", "alto", "medio", "bajo")},
        },
        "matrix": build_matrix(rows),
        # Ranking solo con controles específicos; los transversales se listan aparte.
        "controls": {
            "baseline": {
                "iso27001": [
                    {"id": c, "name": mapper.iso_names[c]} for c in mapper.baseline["iso27001"]
                ],
                "csf2": [{"id": c, "name": mapper.csf_names[c]} for c in mapper.baseline["csf2"]],
            },
            "iso27001": aggregate_controls(rows, "iso27001_specific", mapper.iso_names),
            "csf2": aggregate_controls(rows, "csf2_specific", mapper.csf_names),
            # Causa del fallo en el producto: solo accionable para quien lo desarrolla.
            "origin": {
                "iso27001": aggregate_controls(rows, "iso27001_origin", mapper.iso_names),
                "csf2": aggregate_controls(rows, "csf2_origin", mapper.csf_names),
            },
        },
        "mapping_notes": mapper.notes,
        "cves": rows,
        "attribution": [
            "Vulnerabilidades explotadas: CISA Known Exploited Vulnerabilities Catalog.",
            "CVSS: NIST National Vulnerability Database (NVD). This product uses the NVD API "
            "but is not endorsed or certified by the NVD.",
            "EPSS: FIRST.org (Exploit Prediction Scoring System).",
        ],
    }


# ---------------------------------------------------------------------------
# Punto de entrada
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Genera risk.json a partir de KEV, NVD y EPSS.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Ruta de risk.json")
    parser.add_argument(
        "--mapping", type=Path, default=DEFAULT_MAPPING, help="Reglas de mapeo YAML"
    )
    parser.add_argument(
        "--window-days",
        type=int,
        default=DEFAULT_WINDOW_DAYS,
        help="Días hacia atrás de entradas en el KEV a evaluar (1-90)",
    )
    parser.add_argument(
        "--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR")
    )
    args = parser.parse_args(argv)
    if not 1 <= args.window_days <= 90:
        parser.error("--window-days debe estar entre 1 y 90")
    return args


def main(argv: list[str] | None = None, today: date | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=args.log_level, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s"
    )
    today = today or datetime.now(UTC).date()

    try:
        mapper = ControlMapper.from_file(args.mapping)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        logger.error("Mapeo de controles inválido: %s", exc)
        return 2

    session = build_session(auth_key=None)
    statuses = {"kev": SourceStatus(), "nvd": SourceStatus(), "epss": SourceStatus()}

    # 1) KEV: imprescindible.
    try:
        kev, kev_meta = fetch_kev(session)
        statuses["kev"].detail = {"url": kev_meta["url"], "total": kev_meta["total"]}
    except RuntimeError as exc:
        logger.error("%s; no se genera risk.json", exc)
        return 1

    start = today - timedelta(days=args.window_days)
    window_cves = sorted({e.cve for e in kev if date.fromisoformat(e.date_added) >= start})
    logger.info(
        "KEV: %d entradas en total, %d en los últimos %d días",
        len(kev),
        len(window_cves),
        args.window_days,
    )

    # 2) NVD y 3) EPSS: opcionales. Si fallan, se usan valores por defecto
    #    documentados y el JSON lo indica (degradación controlada).
    cvss: dict[str, CvssInfo] = {}
    nvd_cwes: dict[str, list[str]] = {}
    try:
        cvss, nvd_cwes = fetch_nvd(
            session, start, today, os.environ.get("NVD_API_KEY", "").strip() or None
        )
        statuses["nvd"].detail = {"with_cvss": sum(1 for c in window_cves if c in cvss)}
    except (requests.RequestException, ValueError) as exc:
        logger.warning("NVD no disponible (%s): impacto estimado", type(exc).__name__)
        statuses["nvd"] = SourceStatus("error", type(exc).__name__)

    epss: dict[str, tuple[float, float]] = {}
    try:
        epss = fetch_epss(session, window_cves)
        statuses["epss"].detail = {"with_epss": len(epss)}
    except (requests.RequestException, ValueError) as exc:
        logger.warning("EPSS no disponible (%s): probabilidad estimada", type(exc).__name__)
        statuses["epss"] = SourceStatus("error", type(exc).__name__)

    dataset = build_risk_dataset(
        kev, kev_meta, cvss, nvd_cwes, epss, mapper, statuses, today, args.window_days
    )
    write_json_atomic(dataset, args.output)
    s = dataset["summary"]
    logger.info(
        "risk.json generado en %s: %d CVE · %d críticas · %d altas · %d con ransomware",
        args.output,
        s["in_window"],
        s["by_level"]["critico"],
        s["by_level"]["alto"],
        s["ransomware"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
