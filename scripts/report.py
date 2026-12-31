#!/usr/bin/env python3
"""Informe ejecutivo semanal de ciberriesgo, en Markdown.

Lee ``risk.json`` (capa GRC) y, si existe, ``data.json`` (amenazas), y
genera el informe que un CISO llevaría al comité de dirección.

Estructura (de lo estratégico a lo técnico, como se lee en un comité):
    1. Resumen ejecutivo
    2. Decisiones y acciones propuestas
    3. Matriz de riesgo
    4. Vulnerabilidades prioritarias
    5. Controles a reforzar (ISO 27001 y NIST CSF 2.0)
    6. Panorama de amenazas
    7. Metodología, fuentes y limitaciones

Todo el texto se genera con reglas deterministas a partir de los datos: no
hay redacción "inventada". Con los mismos datos, el informe es idéntico.

Uso:
    python scripts/report.py --risk site/data/risk.json \
        --threats site/data/data.json --output site/reports/latest.md
"""

from __future__ import annotations

import argparse
import html
import json
import logging
import sys
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("report")

LEVEL_ORDER = ("critico", "alto", "medio", "bajo")
LEVEL_LABELS = {"critico": "Crítico", "alto": "Alto", "medio": "Medio", "bajo": "Bajo"}

#: Número de filas de cada tabla del informe (un comité no lee 80 CVE).
TOP_CVES = 10
TOP_CONTROLS = 5


# ---------------------------------------------------------------------------
# Utilidades de formato
# ---------------------------------------------------------------------------


def md(text: Any) -> str:
    """Escapa texto de terceros para insertarlo en Markdown de forma segura.

    Los nombres de producto o de malware vienen de fuentes externas: se
    neutraliza el HTML (``<script>``…), las barras verticales que romperían
    las tablas y los saltos de línea.
    """
    value = html.escape(str(text), quote=False)
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def num(value: int | float) -> str:
    """Número con separador de miles español (1.234)."""
    return f"{value:,}".replace(",", ".")


def plural(n: int, singular: str, plural_form: str) -> str:
    """'1 vulnerabilidad' / '3 vulnerabilidades' (concordancia de número)."""
    return f"{num(n)} {singular if n == 1 else plural_form}"


def pct(value: float | None) -> str:
    return "–" if value is None else f"{value * 100:.1f} %".replace(".", ",")


def table(headers: list[str], rows: list[list[str]]) -> str:
    """Tabla Markdown. Los valores ya deben venir escapados."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def iso_week(day: date) -> str:
    year, week, _ = day.isocalendar()
    return f"{year}-W{week:02d}"


# ---------------------------------------------------------------------------
# Secciones
# ---------------------------------------------------------------------------


def section_summary(risk: dict[str, Any], threats: dict[str, Any] | None) -> str:
    s = risk["summary"]
    lvl = s["by_level"]
    bullets = [
        f"**{plural(s['in_window'], 'vulnerabilidad', 'vulnerabilidades')} con explotación "
        f"activa confirmada** en el catálogo KEV de CISA (últimos {risk['window_days']} días); "
        f"**{num(s['added_7d'])}** {'nueva' if s['added_7d'] == 1 else 'nuevas'} esta semana.",
        f"Riesgo inherente: **{plural(lvl['critico'], 'crítica', 'críticas')}** y "
        f"**{plural(lvl['alto'], 'alta', 'altas')}** de {num(s['in_window'])}.",
    ]
    if s["ransomware"]:
        verb = "se ha usado" if s["ransomware"] == 1 else "se han usado"
        bullets.append(
            f"**{num(s['ransomware'])}** {verb} en campañas de **ransomware** según CISA."
        )
    top_iso = risk["controls"]["iso27001"][:1]
    if top_iso:
        c = top_iso[0]
        bullets.append(
            f"Además de parchear, el control compensatorio asociado a más riesgo es "
            f"**{md(c['id'])} {md(c['name'])}** "
            f"({plural(c['cves'], 'vulnerabilidad', 'vulnerabilidades')})."
        )
    if threats:
        t = threats["summary"]
        bullets.append(
            f"Infraestructura maliciosa activa observada: **{num(t['unique_ips'])} IP** en "
            f"**{plural(len(t['by_country']), 'país', 'países')}**."
        )
    return "## 1. Resumen ejecutivo\n\n" + "\n".join(f"- {b}" for b in bullets)


def section_actions(risk: dict[str, Any], threats: dict[str, Any] | None) -> str:
    """Acciones propuestas, generadas por reglas a partir de los datos."""
    s = risk["summary"]
    cves = risk["cves"]
    actions: list[str] = []

    critical = [c for c in cves if c["level"] == "critico"]
    if critical:
        # Las CVE ya vienen ordenadas por riesgo: dict.fromkeys quita los productos
        # repetidos sin perder ese orden (un set ordenado los pondría por alfabeto).
        products = list(dict.fromkeys(f"{c['vendor']} {c['product']}" for c in critical))
        shown = ", ".join(md(p) for p in products[:6]) + (" y otros" if len(products) > 6 else "")
        actions.append(
            f"**Confirmar en 48 h** si estos productos están en el inventario: {shown}. "
            "Si lo están, aplicar la actualización o la mitigación que indica CISA y "
            "registrar la excepción si no es posible (ISO A.8.8 · CSF ID.RA-01, PR.PS-02)."
        )
    if s["ransomware"]:
        actions.append(
            "**Verificar copias de seguridad aisladas y probadas** de los sistemas que usen "
            "productos con vulnerabilidades ligadas a ransomware "
            "(ISO A.8.13 · CSF PR.DS-11, RC.RP-03)."
        )
    perimeter = sum(1 for c in cves if "dispositivo_perimetral" in c["rules"])
    if perimeter:
        affected = plural(perimeter, "vulnerabilidad los afecta", "vulnerabilidades los afectan")
        actions.append(
            "**Revisar la exposición a Internet de dispositivos perimetrales** (VPN, "
            f"cortafuegos, pasarelas): {affected} (ISO A.8.20 · CSF PR.IR-01)."
        )
    if s["overdue"]:
        actions.append(
            f"{plural(s['overdue'], 'vulnerabilidad ha', 'vulnerabilidades han')} superado ya "
            "el plazo de remediación que CISA fija para la Administración federal de EE. UU. "
            "Se propone adoptarlo como referencia de SLA interno de parcheo."
        )
    if threats:
        c2 = sum(1 for p in threats.get("points", []) if "botnet_cc" in p.get("threat_types", []))
        if c2:
            target = (
                "la IP de servidor C2 publicada"
                if c2 == 1
                else f"las {num(c2)} IP de servidores C2 publicadas"
            )
            actions.append(
                f"**Valorar el bloqueo perimetral** de {target} en este panel, tras validar "
                "falsos positivos (ISO A.5.7, A.8.20 · CSF ID.RA-02, DE.CM-01)."
            )
    top = risk["controls"]["iso27001"][:1]
    if top:
        actions.append(
            f"**Pedir al responsable de {md(top[0]['id'])} ({md(top[0]['name'])})** evidencia "
            "de su eficacia: es el control compensatorio asociado a más riesgo esta semana."
        )
    degraded = [n for n, st in risk["sources"].items() if st.get("status") != "ok"]
    if threats:
        degraded += [n for n, st in threats["sources"].items() if st.get("status") != "ok"]
    if degraded:
        actions.append(
            "Calidad del dato: fuentes no disponibles en esta ejecución "
            f"({', '.join(md(d) for d in degraded)}). Las cifras pueden estar incompletas."
        )
    if not actions:
        actions.append("Sin acciones urgentes esta semana: mantener la vigilancia habitual.")
    return "## 2. Decisiones y acciones propuestas\n\n" + "\n".join(
        f"{i}. {a}" for i, a in enumerate(actions, start=1)
    )


def section_matrix(risk: dict[str, Any]) -> str:
    """Matriz 5×5 en texto. Probabilidad de 5 (arriba) a 1; impacto de 1 a 5."""
    from risk import level_of  # Misma regla de niveles que el cálculo.

    headers = ["Probabilidad \\ Impacto"] + [str(i) for i in range(1, 6)]
    rows = []
    for likelihood in range(5, 0, -1):
        row = [f"**{likelihood}**"]
        for impact in range(1, 6):
            count = risk["matrix"][likelihood - 1][impact - 1]
            label = LEVEL_LABELS[level_of(likelihood * impact)]
            row.append(f"{count} · {label}" if count else f"· {label}")
        rows.append(row)
    legend = "Cada celda indica: número de vulnerabilidades · nivel de riesgo de esa celda."
    return (
        "## 3. Matriz de riesgo (probabilidad × impacto)\n\n"
        + table(headers, rows)
        + f"\n\n{legend}"
    )


def section_cves(risk: dict[str, Any]) -> str:
    rows = []
    for c in risk["cves"][:TOP_CVES]:
        cvss = "–" if c["cvss"] is None else f"{c['cvss']:.1f}".replace(".", ",")
        if c["impact_estimated"]:
            cvss += " (est.)"
        rows.append(
            [
                f"[{md(c['cve'])}]({c['nvd_url']})",
                md(f"{c['vendor']} {c['product']}"),
                f"{LEVEL_LABELS[c['level']]} ({c['score']})",
                pct(c["epss"]),
                cvss,
                "Sí" if c["ransomware"] else "–",
                md(c["due_date"] or "–") + (" ⚠ vencido" if c["overdue"] else ""),
                ", ".join(md(x) for x in c["iso27001_specific"][:4]) or "Solo transversales",
            ]
        )
    headers = [
        "CVE",
        "Producto",
        "Riesgo",
        "EPSS",
        "CVSS",
        "Ransomware",
        "Plazo CISA",
        "Controles ISO que compensan",
    ]
    shown = min(TOP_CVES, len(risk["cves"]))
    intro = f"Las {shown} vulnerabilidades con mayor riesgo inherente de la ventana:"
    if not rows:
        return "## 4. Vulnerabilidades prioritarias\n\nNo hay vulnerabilidades en la ventana."
    return f"## 4. Vulnerabilidades prioritarias\n\n{intro}\n\n" + table(headers, rows)


def section_controls(risk: dict[str, Any]) -> str:
    base = risk["controls"]["baseline"]
    baseline = ", ".join(f"{md(c['id'])} {md(c['name'])}" for c in base["iso27001"])
    baseline_csf = ", ".join(md(c["id"]) for c in base["csf2"])
    parts = [
        "## 5. Controles a reforzar",
        f"**Controles transversales** (aplican a todas las vulnerabilidades explotadas): "
        f"{baseline} · CSF {baseline_csf}.",
        "**Controles compensatorios:** reducen la probabilidad o el impacto mientras no se "
        "aplica el parche. No lo sustituyen. Se ordenan por el riesgo al que están asociados.",
    ]
    for key, title in (("iso27001", "ISO/IEC 27001:2022 · Anexo A"), ("csf2", "NIST CSF 2.0")):
        rows = [
            [md(c["id"]), md(c["name"]), num(c["cves"]), num(c["risk_sum"])]
            for c in risk["controls"][key][:TOP_CONTROLS]
        ]
        parts.append(
            f"### {title}\n\n" + table(["Control", "Descripción", "CVE", "Riesgo acumulado"], rows)
        )
    parts.append(
        "El *riesgo acumulado* suma la puntuación (probabilidad × impacto) de las vulnerabilidades "
        "asociadas a cada control. Indica a cuánto riesgo afecta, no cuánto lo reduce."
    )
    origin = risk["controls"]["origin"]["iso27001"]
    if origin:
        causes = ", ".join(
            f"{md(c['id'])} {md(c['name'])} ({plural(c['cves'], 'CVE', 'CVE')})" for c in origin
        )
        parts.append(
            "### Causa del fallo (para quien desarrolla software)\n\n"
            f"{causes}.\n\n"
            "Estos controles describen qué falló en el producto. Son accionables si la "
            "organización desarrolla software, no si solo usa el producto afectado."
        )
    return "\n\n".join(parts)


def section_threats(threats: dict[str, Any] | None) -> str:
    title = "## 6. Panorama de amenazas (instantánea)"
    if not threats:
        return f"{title}\n\nNo disponible en esta ejecución."
    t = threats["summary"]
    countries = (
        ", ".join(f"{md(c['country'])} ({num(c['count'])})" for c in t["by_country"][:5]) or "–"
    )
    named = [m for m in t["by_malware"] if m["malware"] != "sin_familia"][:5]
    families = ", ".join(f"{md(m['malware'])} ({num(m['count'])})" for m in named) or "–"
    providers = (
        ", ".join(f"{md(a['as_org'])} ({num(a['count'])})" for a in t["by_as_org"][:5]) or "–"
    )
    lines = [
        f"- **IP maliciosas únicas:** {num(t['unique_ips'])}",
        f"- **Países con más infraestructura:** {countries}",
        f"- **Familias de malware más presentes:** {families}",
        f"- **Proveedores de hosting más usados:** {providers}",
    ]
    note = (
        "Ubicación de la infraestructura (servidores alquilados o comprometidos), no del atacante "
        "ni de las víctimas. Datos de abuse.ch actualizados cada hora."
    )
    return f"{title}\n\n" + "\n".join(lines) + f"\n\n{note}"


def section_methodology(risk: dict[str, Any], threats: dict[str, Any] | None) -> str:
    m = risk["methodology"]
    sources = [f"{md(n)}: {md(st.get('status'))}" for n, st in risk["sources"].items()]
    if threats:
        sources += [f"{md(n)}: {md(st.get('status'))}" for n, st in threats["sources"].items()]
    attribution = risk.get("attribution", []) + (threats.get("attribution", []) if threats else [])
    lines = [
        "## 7. Metodología, fuentes y limitaciones\n",
        f"- **Probabilidad:** {m['probabilidad']}",
        f"- **Impacto:** {m['impacto']}",
        f"- **Nivel:** {m['nivel']}",
        f"- **Alcance:** {m['alcance']}",
        "- **Mapeo a controles:** indicativo y basado en reglas "
        "(CWE, ransomware y tipo de producto), "
        "no oficial. Las reglas son públicas en `mappings/controles.yaml`.",
        *(f"- **Matiz del mapeo:** {md(note)}" for note in risk["mapping_notes"]),
        f"- **Estado de las fuentes:** {', '.join(sources)}.",
        "",
        "Fuentes y atribución: " + " ".join(md(a) for a in attribution),
    ]
    return "\n".join(lines)


def build_report(risk: dict[str, Any], threats: dict[str, Any] | None, today: date) -> str:
    """Compone el informe completo (función pura: fácil de probar)."""
    header = (
        f"# Informe ejecutivo de ciberriesgo · Semana {iso_week(today)}\n\n"
        f"*Generado automáticamente el {today.strftime('%d/%m/%Y')} "
        "por el Threat-to-Risk Dashboard "
        f"a partir de fuentes abiertas. Ventana analizada: desde el "
        f"{date.fromisoformat(risk['window_start']).strftime('%d/%m/%Y')}.*"
    )
    sections = [
        header,
        section_summary(risk, threats),
        section_actions(risk, threats),
        section_matrix(risk),
        section_cves(risk),
        section_controls(risk),
        section_threats(threats),
        section_methodology(risk, threats),
    ]
    return "\n\n".join(sections) + "\n"


# ---------------------------------------------------------------------------
# Punto de entrada
# ---------------------------------------------------------------------------


def load_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("No se pudo leer %s (%s)", path, type(exc).__name__)
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera el informe ejecutivo semanal en Markdown.")
    parser.add_argument("--risk", type=Path, default=Path("site/data/risk.json"))
    parser.add_argument("--threats", type=Path, default=Path("site/data/data.json"))
    parser.add_argument("--output", type=Path, default=Path("site/reports/latest.md"))
    args = parser.parse_args(argv)
    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)-8s %(name)s: %(message)s")

    risk = load_json(args.risk)
    if risk is None:
        logger.error("Sin risk.json no se puede generar el informe")
        return 1
    threats = load_json(args.threats)

    report = build_report(risk, threats, datetime.now(UTC).date())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report, encoding="utf-8")
    logger.info("Informe generado en %s", args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
