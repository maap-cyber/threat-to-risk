"""Tests del informe ejecutivo (scripts/report.py)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import report
import risk

TODAY = date(2026, 12, 19)


def _risk(mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict) -> dict:
    entries, meta = risk.parse_kev(kev_payload)
    cvss, cwes = risk.parse_nvd(nvd_payload)
    return risk.build_risk_dataset(
        entries,
        meta,
        cvss,
        cwes,
        risk.parse_epss(epss_payload),
        risk.ControlMapper.from_file(mapping_path),
        {
            "kev": risk.SourceStatus(),
            "nvd": risk.SourceStatus(),
            "epss": risk.SourceStatus("error", "HTTPError"),
        },
        TODAY,
        90,
    )


THREATS = {
    "summary": {
        "unique_ips": 420,
        "by_country": [{"country_iso": "US", "country": "United States", "count": 134}],
        "by_malware": [
            {"malware": "sin_familia", "count": 9},
            {"malware": "Cobalt Strike", "count": 43},
        ],
        "by_as_org": [{"as_org": "Hetzner Online GmbH", "count": 61}],
    },
    "sources": {
        "feodo": {"status": "ok"},
        "urlhaus": {"status": "ok"},
        "threatfox": {"status": "ok"},
    },
    "points": [{"threat_types": ["botnet_cc"]}, {"threat_types": ["malware_download"]}],
    "attribution": ["abuse.ch"],
}


def test_md_escapa_html_y_tablas() -> None:
    assert report.md("Portal | <b>Web</b>\n") == "Portal \\| &lt;b&gt;Web&lt;/b&gt;"


def test_iso_week() -> None:
    assert report.iso_week(TODAY) == "2026-W51"


def test_informe_completo(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> None:
    text = report.build_report(
        _risk(mapping_path, kev_payload, nvd_payload, epss_payload), THREATS, TODAY
    )

    # Estructura: las 7 secciones en orden
    positions = [text.index(f"## {i}.") for i in range(1, 8)]
    assert positions == sorted(positions)
    assert text.startswith("# Informe ejecutivo de ciberriesgo · Semana 2026-W51")

    # Contenido derivado de los datos
    assert "**3 vulnerabilidades con explotación activa confirmada**" in text
    assert "Fortinet FortiOS" in text  # Acción sobre críticas
    assert "Verificar copias de seguridad" in text  # Hay ransomware
    assert "dispositivos perimetrales" in text  # Regla de perímetro
    assert "1 IP de servidores C2" not in text or "Valorar el bloqueo" in text
    assert "Calidad del dato" in text and "epss" in text  # EPSS caído en el fixture
    assert "Cobalt Strike (43)" in text and "sin_familia" not in text

    # Seguridad: el HTML de los datos llega escapado
    assert "<b>" not in text and "&lt;b&gt;" in text


def test_informe_sin_amenazas(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> None:
    text = report.build_report(
        _risk(mapping_path, kev_payload, nvd_payload, epss_payload), None, TODAY
    )
    assert "No disponible en esta ejecución" in text


def test_informe_es_determinista(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> None:
    data = _risk(mapping_path, kev_payload, nvd_payload, epss_payload)
    assert report.build_report(data, THREATS, TODAY) == report.build_report(data, THREATS, TODAY)


def test_acciones_listan_los_productos_por_riesgo() -> None:
    """Los productos a confirmar salen por riesgo, sin repetir y con un máximo de seis."""
    # Como en risk.json, las CVE llegan ya ordenadas de mayor a menor riesgo.
    names = ["Zyxel", "PHP", "Zyxel", "Drupal", "Vite", "GitLab", "Ivanti", "Adobe"]
    cves = [{"vendor": n, "product": "X", "level": "critico", "rules": []} for n in names]
    data = {
        "summary": {"ransomware": 0, "overdue": 0},
        "cves": cves,
        "controls": {"iso27001": []},
        "sources": {},
    }

    text = report.section_actions(data, None)

    assert "inventario: Zyxel X, PHP X, Drupal X, Vite X, GitLab X, Ivanti X y otros." in text


def test_la_causa_del_fallo_no_se_propone_como_accion(
    mapping_path: Path, kev_payload: dict, nvd_payload: dict, epss_payload: dict
) -> None:
    data = _risk(mapping_path, kev_payload, nvd_payload, epss_payload)
    text = report.build_report(data, THREATS, TODAY)

    assert "A.8.28" not in report.section_summary(data, THREATS)
    assert "A.8.28" not in report.section_actions(data, THREATS)
    assert "### Causa del fallo" in text and "A.8.28 Codificación segura (3 CVE)" in text
    assert "Matiz del mapeo" in text
