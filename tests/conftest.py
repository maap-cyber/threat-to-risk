"""Datos de ejemplo compartidos por los tests (misma forma que las APIs reales)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


@pytest.fixture
def mapping_path() -> Path:
    return ROOT / "mappings" / "controles.yaml"


@pytest.fixture
def kev_payload() -> dict:
    """Fragmento del KEV de CISA."""
    return {
        "catalogVersion": "2026.12.18",
        "count": 4,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-0001",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet FortiOS Out-of-Bounds Write",
                "dateAdded": "2026-12-15",
                "shortDescription": "Escritura fuera de límites.",
                "requiredAction": "Apply mitigations.",
                "dueDate": "2026-12-22",
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
                "cwes": ["CWE-787"],
            },
            {
                "cveID": "CVE-2026-0002",
                "vendorProject": "Acme",
                "product": "Portal | <b>Web</b>",
                "vulnerabilityName": "Acme SQL Injection",
                "dateAdded": "2026-11-01",
                "shortDescription": "SQLi.",
                "requiredAction": "Apply updates.",
                "dueDate": "2026-11-22",
                "knownRansomwareCampaignUse": "Unknown",
                "cwes": ["CWE-89"],
            },
            {
                "cveID": "CVE-2026-0003",
                "vendorProject": "Google",
                "product": "Chromium V8",
                "vulnerabilityName": "Type confusion",
                "dateAdded": "2026-12-10",
                "shortDescription": "Confusión de tipos.",
                "requiredAction": "Apply updates.",
                "dueDate": "2026-12-31",
                "knownRansomwareCampaignUse": "Unknown",
                "cwes": [],
            },
            {
                # Fuera de la ventana de 90 días: no debe evaluarse.
                "cveID": "CVE-2021-9999",
                "vendorProject": "Old",
                "product": "Thing",
                "vulnerabilityName": "Antigua",
                "dateAdded": "2021-11-03",
                "shortDescription": "x",
                "requiredAction": "x",
                "dueDate": "2021-11-17",
                "knownRansomwareCampaignUse": "Unknown",
                "cwes": [],
            },
        ],
    }


@pytest.fixture
def nvd_payload() -> dict:
    """Respuesta de la API 2.0 de NVD (solo los campos que usamos)."""
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-0001",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Secondary",
                                "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"},
                            },
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                            },
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-0002",
                    "metrics": {
                        "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 7.2}}]
                    },
                    "weaknesses": [],
                }
            },
            {
                "cve": {
                    # Sin métricas: NVD aún no la ha analizado -> impacto estimado.
                    "id": "CVE-2026-0003",
                    "metrics": {},
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-843"}]}],
                }
            },
        ]
    }


@pytest.fixture
def epss_payload() -> dict:
    return {
        "status": "OK",
        "data": [
            {"cve": "CVE-2026-0001", "epss": "0.71000", "percentile": "0.99100"},
            {"cve": "CVE-2026-0002", "epss": "0.03000", "percentile": "0.85000"},
        ],
    }
