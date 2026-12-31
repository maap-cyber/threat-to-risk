"""Tests de la capa de riesgo (scripts/risk.py). Sin red."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import risk

TODAY = date(2026, 12, 19)


# --- Metodología ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("epss", "ransomware", "expected"),
    [
        (0.71, False, 5),
        (0.30, False, 4),
        (0.06, False, 3),
        (0.02, False, 2),
        (0.001, False, 2),  # Mínimo 2: explotación confirmada
        (0.30, True, 5),  # +1 por ransomware
        (0.71, True, 5),  # Tope 5
        (None, False, 3),  # Sin EPSS: valor por defecto
    ],
)
def test_likelihood(epss: float | None, ransomware: bool, expected: int) -> None:
    assert risk.likelihood_of(epss, ransomware) == expected


@pytest.mark.parametrize(
    ("cvss", "expected"),
    [
        (9.8, (5, False)),
        (8.1, (4, False)),
        (7.0, (3, False)),
        (5.0, (2, False)),
        (2.0, (1, False)),
        (None, (3, True)),
    ],
)
def test_impact(cvss: float | None, expected: tuple[int, bool]) -> None:
    assert risk.impact_of(cvss) == expected


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (25, "critico"),
        (20, "critico"),
        (16, "alto"),
        (10, "alto"),
        (9, "medio"),
        (5, "medio"),
        (4, "bajo"),
    ],
)
def test_level(score: int, level: str) -> None:
    assert risk.level_of(score) == level


# --- Parsers ---------------------------------------------------------------------


def test_parse_kev(kev_payload: dict) -> None:
    entries, meta = risk.parse_kev(kev_payload)
    assert meta == {"catalog_version": "2026.12.18", "total": 4}
    assert entries[0].ransomware is True
    assert entries[1].ransomware is False
    assert entries[0].cwes == ["CWE-787"]


def test_parse_kev_formato_invalido() -> None:
    with pytest.raises(ValueError):
        risk.parse_kev({"foo": "bar"})


def test_parse_nvd_prefiere_primary_y_v31(nvd_payload: dict) -> None:
    cvss, cwes = risk.parse_nvd(nvd_payload)
    assert cvss["CVE-2026-0001"].score == 9.8  # Primary antes que Secondary
    assert cvss["CVE-2026-0002"].version == "4.0"  # Sin 3.x, usa 4.0
    assert "CVE-2026-0003" not in cvss  # Sin métricas
    assert cwes["CVE-2026-0003"] == ["CWE-843"]


def test_parse_epss(epss_payload: dict) -> None:
    assert risk.parse_epss(epss_payload)["CVE-2026-0001"] == (0.71, 0.991)
    with pytest.raises(ValueError):
        risk.parse_epss({"status": "ERROR"})


# --- Mapeo a controles -------------------------------------------------------------


def test_mapeo_trazable(mapping_path: Path, kev_payload: dict) -> None:
    mapper = risk.ControlMapper.from_file(mapping_path)
    entries, _ = risk.parse_kev(kev_payload)
    forti = mapper.map(entries[0])
    # Regla base + memoria (CWE-787) + ransomware + perímetro (FortiOS)
    assert forti["rules"] == [
        "explotacion_activa",
        "corrupcion_memoria",
        "ransomware",
        "dispositivo_perimetral",
    ]
    assert {"A.8.8", "A.8.13", "A.8.20"} <= set(forti["iso27001"])
    assert {"PR.DS-11", "PR.IR-01"} <= set(forti["csf2"])
    # Orden numérico de controles ISO: A.5.x antes que A.8.x, A.8.8 antes que A.8.13
    assert forti["iso27001"].index("A.8.8") < forti["iso27001"].index("A.8.13")

    sqli = mapper.map(entries[1])
    assert "inyeccion" in sqli["rules"]
    # A.8.28 describe la causa: no es algo que pueda aplicar quien usa el producto.
    assert "A.8.28" in sqli["iso27001_origin"] and "A.8.28" not in sqli["iso27001"]
    assert sqli["iso27001_specific"] == ["A.8.22"]
    assert "dispositivo_perimetral" not in sqli["rules"]


def test_mapeo_rechaza_control_desconocido() -> None:
    config = {
        "catalogo": {"iso27001": {"A.8.8": "x"}, "csf2": {}},
        "reglas": [
            {"id": "mala", "cuando": {"siempre": True}, "remedia": {"iso27001": ["A.8.80"]}}
        ],
    }
    with pytest.raises(ValueError, match="A.8.80"):
        risk.ControlMapper(config)


@pytest.mark.parametrize(
    ("rule", "error"),
    [
        ({"cuando": {"cwe": ["CWE-1"]}, "iso27001": ["A.8.8"]}, "claves desconocidas"),
        ({"cuando": {"cwe": ["CWE-1"]}, "compensan": {}}, "claves desconocidas"),
        ({"cuando": {"cwe": ["CWE-1"]}, "compensa": {"iso": ["A.8.8"]}}, "marco desconocido"),
        ({"cuando": {"siempre": True}, "origen": {"iso27001": ["A.8.8"]}}, "transversal"),
    ],
)
def test_mapeo_rechaza_reglas_mal_escritas(rule: dict, error: str) -> None:
    """Sin esta validación, una errata dejaría controles fuera sin avisar."""
    config = {
        "catalogo": {"iso27001": {"A.8.8": "x"}, "csf2": {}},
        "reglas": [{"id": "mala", **rule}],
    }
    with pytest.raises(ValueError, match=error):
        risk.ControlMapper(config)


@pytest.mark.parametrize(
    ("cwe", "compensa", "origen"),
    [
        # Si se salta el login, ni las credenciales ni el MFA compensan.
        ("CWE-288", ["A.8.20", "A.8.22"], "A.8.5"),
        ("CWE-798", ["A.5.17", "A.8.5"], "A.8.28"),
        ("CWE-502", ["A.8.22"], "A.8.28"),
        ("CWE-918", ["A.8.20", "A.8.22"], "A.8.26"),
        ("CWE-79", ["A.8.23"], "A.8.26"),
        ("CWE-416", [], "A.8.28"),  # Memoria: solo transversales
    ],
)
def test_papeles_por_debilidad(
    mapping_path: Path, cwe: str, compensa: list[str], origen: str
) -> None:
    mapper = risk.ControlMapper.from_file(mapping_path)
    entry = risk.KevEntry("CVE-1", "Acme", "Portal", "", "", "2026-12-01", None, False, [cwe])
    result = mapper.map(entry)
    assert result["iso27001_specific"] == compensa
    assert origen in result["iso27001_origin"]


@pytest.mark.parametrize("product", ["FortiWeb", "Expressway Series", "Check Point Quantum"])
def test_reconoce_dispositivos_perimetrales(mapping_path: Path, product: str) -> None:
    mapper = risk.ControlMapper.from_file(mapping_path)
    entry = risk.KevEntry("CVE-1", "X", product, "", "", "2026-12-01", None, False)
    assert "dispositivo_perimetral" in mapper.map(entry)["rules"]


def test_regex_de_producto_no_da_falsos_positivos(mapping_path: Path) -> None:
    """ "asa" no debe casar con palabras que lo contienen (p. ej. "Kasa")."""
    mapper = risk.ControlMapper.from_file(mapping_path)
    entry = risk.KevEntry("CVE-1", "TP-Link", "Kasa Smart Plug", "", "", "2026-12-01", None, False)
    assert "dispositivo_perimetral" not in mapper.map(entry)["rules"]
    entry.product = "ASA Software"
    entry.vendor = "Cisco"
    assert "dispositivo_perimetral" in mapper.map(entry)["rules"]


# --- Dataset completo -----------------------------------------------------------------


def _dataset(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> dict[str, Any]:
    entries, meta = risk.parse_kev(kev_payload)
    cvss, cwes = risk.parse_nvd(nvd_payload)
    return risk.build_risk_dataset(
        entries,
        meta,
        cvss,
        cwes,
        risk.parse_epss(epss_payload),
        risk.ControlMapper.from_file(mapping_path),
        {"kev": risk.SourceStatus(), "nvd": risk.SourceStatus(), "epss": risk.SourceStatus()},
        TODAY,
        90,
    )


def test_build_risk_dataset(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> None:
    data = _dataset(mapping_path, kev_payload, nvd_payload, epss_payload)
    s = data["summary"]
    assert s["in_window"] == 3  # La de 2021 queda fuera
    assert s["added_7d"] == 1  # Solo la del 15/12 (el límite es el 12/12)
    assert s["ransomware"] == 1
    assert s["overdue"] == 1  # Plazo 22/11 vencido; 22/12 y 31/12 no
    first = data["cves"][0]
    assert first["cve"] == "CVE-2026-0001"  # Mayor riesgo primero
    assert (first["likelihood"], first["impact"], first["score"], first["level"]) == (
        5,
        5,
        25,
        "critico",
    )
    chromium = next(c for c in data["cves"] if c["cve"] == "CVE-2026-0003")
    assert chromium["impact_estimated"] is True
    assert chromium["cwes"] == ["CWE-843"]  # CWE tomada de NVD
    assert "navegador_cliente" in chromium["rules"]
    assert sum(map(sum, data["matrix"])) == 3
    assert data["matrix"][4][4] == 1  # Probabilidad 5 × impacto 5
    # Los controles transversales (regla "siempre") van aparte y no compiten en
    # el ranking: si no, empatarían siempre en cabeza sin aportar información.
    baseline = [c["id"] for c in data["controls"]["baseline"]["iso27001"]]
    assert baseline == ["A.5.7", "A.5.9", "A.8.8", "A.8.16"]
    ranking = [c["id"] for c in data["controls"]["iso27001"]]
    assert not set(baseline) & set(ranking)
    # A.8.22 compensa en FortiOS (25) y en la inyección SQL (6).
    assert data["controls"]["iso27001"][0] == {
        "id": "A.8.22",
        "name": "Segregación de redes",
        "cves": 2,
        "risk_sum": 31,
    }
    # A.8.28 está en las 3, pero describe la causa: va aparte y no compite.
    assert "A.8.28" not in ranking
    assert data["controls"]["origin"]["iso27001"][0] == {
        "id": "A.8.28",
        "name": "Codificación segura",
        "cves": 3,
        "risk_sum": 40,
    }
    assert chromium["iso27001_specific"] == ["A.8.7", "A.8.23"]
    json.dumps(data)  # Serializable


def test_main_sin_kev_devuelve_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_kev(*_: Any) -> None:
        raise RuntimeError("sin KEV")

    monkeypatch.setattr(risk, "fetch_kev", no_kev)
    out = tmp_path / "risk.json"
    assert risk.main(["--output", str(out)], today=TODAY) == 1
    assert not out.exists()


def test_main_degrada_si_nvd_y_epss_fallan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kev_payload: dict
) -> None:
    monkeypatch.setattr(
        risk,
        "fetch_kev",
        lambda _s: (
            *risk.parse_kev(kev_payload)[:1],
            {"total": 4, "url": "x", "catalog_version": "v"},
        ),
    )

    def caida(*_: Any) -> None:
        raise risk.requests.ConnectionError("caída")

    monkeypatch.setattr(risk, "fetch_nvd", caida)
    monkeypatch.setattr(risk, "fetch_epss", caida)
    out = tmp_path / "risk.json"
    assert risk.main(["--output", str(out)], today=TODAY) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["sources"]["nvd"]["status"] == "error"
    assert data["sources"]["epss"]["status"] == "error"
    assert data["summary"]["impact_estimated"] == 3
