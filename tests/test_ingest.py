"""Tests unitarios de la ingesta.

Usan respuestas de ejemplo con la misma forma que las de abuse.ch y un
geolocalizador falso, así que no necesitan red ni las bases de MaxMind.
Ejecutar con:  python -m pytest -q
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

# Permite importar scripts/ingest.py sin empaquetar el proyecto.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import ingest  # noqa: E402


class FakeGeo:
    """Geolocalizador de pruebas: conoce solo las IP del diccionario."""

    TABLE = {
        "8.8.8.8": ("US", "United States", 37.75, -97.82, "GOOGLE"),
        "1.1.1.1": ("AU", "Australia", -33.49, 143.21, "CLOUDFLARENET"),
    }

    def lookup(self, ip: str) -> dict[str, Any] | None:
        if ip not in self.TABLE:
            return None
        iso, name, lat, lon, org = self.TABLE[ip]
        return {
            "lat": lat,
            "lon": lon,
            "country_iso": iso,
            "country": name,
            "city": None,
            "accuracy_km": 1000,
            "asn": 1,
            "as_org": org,
        }


# --- Utilidades --------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", "8.8.8.8"),
        (" 8.8.8.8 ", "8.8.8.8"),
        ("2001:4860:4860:0000:0000:0000:0000:8888", "2001:4860:4860::8888"),
        ("192.168.1.1", None),  # Privada
        ("127.0.0.1", None),  # Loopback
        ("evil.example", None),  # Dominio
        (None, None),
    ],
)
def test_parse_public_ip(value: Any, expected: str | None) -> None:
    assert ingest.parse_public_ip(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-12 10:00:00", "2026-12-12T10:00:00Z"),
        ("2026-12-12 10:00:00 UTC", "2026-12-12T10:00:00Z"),
        ("2026-12-12", "2026-12-12T00:00:00Z"),
        ("ayer", None),
        (None, None),
    ],
)
def test_normalize_timestamp(value: Any, expected: str | None) -> None:
    assert ingest.normalize_timestamp(value) == expected


# --- Parsers -----------------------------------------------------------------


def test_parse_feodo_lista_vacia_es_valida() -> None:
    result = ingest.FeedResult(name="feodo", url="x")
    ingest.parse_feodo([], result)
    assert result.raw_count == 0
    assert result.indicators == []


def test_parse_urlhaus_descarta_dominios() -> None:
    payload = {
        "query_status": "ok",
        "urls": [
            {
                "url": "http://8.8.8.8:8080/bins/x.arm",
                "host": "8.8.8.8",
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-12 09:00:00 UTC",
                "tags": ["elf", "Mozi"],
            },
            {
                "url": "https://malo.example/a.exe",
                "host": "malo.example",
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-12 09:00:00 UTC",
                "tags": None,
            },
        ],
    }
    result = ingest.FeedResult(name="urlhaus", url="x")
    ingest.parse_urlhaus(payload, result)

    assert result.raw_count == 2
    assert len(result.indicators) == 1
    assert result.indicators[0].port == 8080
    assert result.indicators[0].tags == ("elf", "Mozi")
    assert result.discarded["host_es_dominio_o_ip_no_publica"] == 1


def test_parse_threatfox_tipos() -> None:
    payload = {
        "query_status": "ok",
        "data": [
            {
                "ioc": "8.8.8.8:443",
                "ioc_type": "ip:port",
                "threat_type": "botnet_cc",
                "malware_printable": "Cobalt Strike",
                "confidence_level": 75,
                "first_seen": "2026-12-12 08:00:00 UTC",
                "tags": ["c2"],
            },
            {
                "ioc": "http://1.1.1.1/gate.php",
                "ioc_type": "url",
                "threat_type": "payload_delivery",
                "malware_printable": "Unknown",
                "confidence_level": 50,
                "first_seen": "2026-12-12 07:00:00 UTC",
            },
            {"ioc": "malo.example", "ioc_type": "domain", "threat_type": "botnet_cc"},
            {"ioc": "abc123", "ioc_type": "md5_hash", "threat_type": "payload"},
        ],
    }
    result = ingest.FeedResult(name="threatfox", url="x")
    ingest.parse_threatfox(payload, result)

    assert [i.ip for i in result.indicators] == ["8.8.8.8", "1.1.1.1"]
    assert result.indicators[0].port == 443
    assert result.indicators[0].confidence == 75
    assert result.discarded == {"tipo_domain": 1, "tipo_md5_hash": 1}


def test_parse_threatfox_sin_resultados() -> None:
    result = ingest.FeedResult(name="threatfox", url="x")
    ingest.parse_threatfox({"query_status": "no_result", "data": None}, result)
    assert result.indicators == []


def test_parse_threatfox_error_de_api() -> None:
    result = ingest.FeedResult(name="threatfox", url="x")
    with pytest.raises(ValueError):
        ingest.parse_threatfox({"query_status": "unknown_auth_key"}, result)


# --- Agregación ----------------------------------------------------------------


def test_build_dataset_deduplica_y_resume() -> None:
    tf = ingest.FeedResult(name="threatfox", url="x")
    tf.indicators = [
        ingest.Indicator(
            ip="8.8.8.8",
            source="threatfox",
            threat_type="botnet_cc",
            port=443,
            malware="Cobalt Strike",
            first_seen="2026-12-12T08:00:00Z",
            confidence=75,
        ),
    ]
    uh = ingest.FeedResult(name="urlhaus", url="x")
    uh.indicators = [
        ingest.Indicator(
            ip="8.8.8.8",
            source="urlhaus",
            threat_type="malware_download",
            port=8080,
            first_seen="2026-12-11T08:00:00Z",
        ),
        ingest.Indicator(ip="9.9.9.9", source="urlhaus", threat_type="malware_download"),
    ]
    feodo = ingest.FeedResult(name="feodo", url="x", status="error", error="HTTPError")

    data = ingest.build_dataset([tf, uh, feodo], FakeGeo())

    assert data["summary"]["unique_ips"] == 1  # 8.8.8.8 se fusiona
    assert data["summary"]["not_geolocated"] == 1  # 9.9.9.9 no está en FakeGeo
    point = data["points"][0]
    assert point["sources"] == ["threatfox", "urlhaus"]
    assert point["ports"] == [443, 8080]
    assert point["first_seen"] == "2026-12-11T08:00:00Z"  # la más antigua
    assert point["observations"] == 2
    assert data["sources"]["feodo"]["status"] == "error"
    json.dumps(data)  # Debe ser serializable.


def test_write_json_atomic(tmp_path: Path) -> None:
    target = tmp_path / "sub" / "data.json"
    ingest.write_json_atomic({"ok": True}, target)
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert list(target.parent.iterdir()) == [target]  # Sin temporales huérfanos.


def test_main_sin_fuentes_no_sobrescribe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / "data.json"
    output.write_text('{"previo": true}', encoding="utf-8")

    def failing(*_: Any) -> ingest.FeedResult:
        raise ingest.requests.ConnectionError("sin red")

    for name in ("fetch_feodo", "fetch_urlhaus", "fetch_threatfox"):
        monkeypatch.setattr(ingest, name, failing)

    code = ingest.main(["--output", str(output), "--geoip-dir", str(tmp_path)])
    assert code == 1
    assert output.read_text(encoding="utf-8") == '{"previo": true}'


def test_download_geoip_401_da_mensaje_util(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeResponse:
        ok = False
        status_code = 401

        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setattr(ingest.requests, "get", lambda *a, **k: FakeResponse())
    with pytest.raises(ingest.ConfigError, match="HTTP 401.*número de cuenta"):
        ingest.download_geoip_db("GeoLite2-City", tmp_path, "123", "clave")


def test_download_geoip_omite_base_reciente(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing = tmp_path / "GeoLite2-City.mmdb"
    existing.write_bytes(b"x")

    def no_network(*_: Any, **__: Any) -> None:
        raise AssertionError("No debería descargar")

    monkeypatch.setattr(ingest.requests, "get", no_network)
    assert ingest.download_geoip_db("GeoLite2-City", tmp_path, "1", "k") == existing


def test_main_usa_copia_local_si_maxmind_falla(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Si MaxMind falla pero hay una base local, la ingesta continúa."""
    (tmp_path / "GeoLite2-City.mmdb").write_bytes(b"x")
    (tmp_path / "GeoLite2-ASN.mmdb").write_bytes(b"x")
    monkeypatch.setenv("MAXMIND_ACCOUNT_ID", "1")
    monkeypatch.setenv("MAXMIND_LICENSE_KEY", "k")

    def rate_limited(*_: Any) -> None:
        raise ingest.ConfigError("HTTP 429")

    calls: list[str] = []

    def failing_feed(*_: Any) -> ingest.FeedResult:
        calls.append("feed")
        raise ingest.requests.ConnectionError("sin red")

    monkeypatch.setattr(ingest, "download_geoip_db", rate_limited)
    for name in ("fetch_feodo", "fetch_urlhaus", "fetch_threatfox"):
        monkeypatch.setattr(ingest, name, failing_feed)

    code = ingest.main(
        ["--download-geoip", "--geoip-dir", str(tmp_path), "--output", str(tmp_path / "d.json")]
    )
    assert calls == ["feed"] * 3  # Llegó a descargar las fuentes: no abortó por MaxMind.
    assert code == 1  # Falla solo porque todas las fuentes simuladas fallan.
