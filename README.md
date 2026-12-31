# Threat-to-Risk Dashboard

[![CI](https://github.com/maap-cyber/threat-to-risk/actions/workflows/ci.yml/badge.svg)](https://github.com/maap-cyber/threat-to-risk/actions/workflows/ci.yml)
[![Ingesta y publicación](https://github.com/maap-cyber/threat-to-risk/actions/workflows/ingest.yml/badge.svg)](https://github.com/maap-cyber/threat-to-risk/actions/workflows/ingest.yml)

Convierte inteligencia de amenazas abierta en lenguaje de riesgo: qué se está explotando, qué gravedad tiene, qué controles de ISO/IEC 27001:2022 y NIST CSF 2.0 se ven afectados y qué debería decidir la dirección.

**[Ver el panel en vivo](https://maap-cyber.github.io/threat-to-risk/)** · **[Leer los informes semanales](reports/)**

![Panel con el mapa de infraestructura maliciosa](docs/panel.png)

## Qué problema resuelve

Los avisos de vulnerabilidades hablan de CVE; un comité de dirección necesita prioridades y decisiones. Este proyecto une los dos extremos con reglas públicas y trazables, de modo que cada nivel de riesgo y cada control se pueda explicar.

## Qué hace

- **Mapa de amenazas:** infraestructura maliciosa observada por abuse.ch, en 2D o en un globo 3D.
- **Matriz de riesgo 5×5** de las vulnerabilidades añadidas al catálogo KEV de CISA en los últimos 90 días.
- **Mapeo a controles** de ISO 27001 y NIST CSF 2.0, indicando qué regla justifica cada uno.
- **Informe ejecutivo** en Markdown, con una copia semanal guardada en el repositorio.

El mapa, la matriz y el último informe se actualizan cada hora con GitHub Actions.

## Cómo funciona

```mermaid
flowchart LR
    A["abuse.ch<br>Feodo Tracker, URLhaus, ThreatFox"] --> I[ingest.py]
    G[MaxMind GeoLite2] --> I
    K[CISA KEV] --> R[risk.py]
    N["NVD (CVSS)"] --> R
    E["FIRST (EPSS)"] --> R
    M[controles.yaml] --> R
    I --> D[data.json]
    R --> J[risk.json]
    D --> P[report.py]
    J --> P
    D --> W[GitHub Pages]
    J --> W
    P --> W
```

## Metodología de riesgo

Riesgo = probabilidad × impacto, en una escala de 1 a 25.

| Nivel | Probabilidad (EPSS) | Impacto (CVSS base) |
| --- | --- | --- |
| 5 | ≥ 50 % | ≥ 9,0 |
| 4 | ≥ 20 % | ≥ 8,0 |
| 3 | ≥ 5 % | ≥ 7,0 |
| 2 | ≥ 1 % | ≥ 4,0 |
| 1 | < 1 % | < 4,0 |

- **Ajustes de probabilidad:** suma 1 si CISA documenta uso en ransomware (máximo 5) y nunca baja de 2, porque toda CVE del KEV tiene explotación confirmada.
- **Datos ausentes:** sin EPSS o sin CVSS se asume un 3. El impacto asumido se marca como estimado.
- **Clasificación:** crítico ≥ 20, alto ≥ 10, medio ≥ 5, bajo < 5.

### Mapeo a controles

Cada control tiene un papel, visto desde la organización que usa el producto afectado:

| Papel | Qué significa | Ejemplo |
| --- | --- | --- |
| Remedia | Elimina la exposición o es necesario para hacerlo | A.8.8 Gestión de vulnerabilidades técnicas |
| Compensa | Reduce el riesgo mientras no se aplica el parche | A.8.22 Segregación de redes |
| Origen | Describe qué falló en el producto | A.8.28 Codificación segura |

El ranking y las acciones del informe usan los controles que compensan. Los de origen se muestran aparte, porque solo son accionables para quien desarrolla el software. Los que aplican a todas las vulnerabilidades se listan como transversales.

Las reglas y sus matices están en [`mappings/controles.yaml`](mappings/controles.yaml).

## Limitaciones

- **Es un riesgo genérico.** No sabe si una organización usa el producto afectado ni lo crítico que es. Para obtener un riesgo real hay que cruzarlo con el inventario de activos.
- **El mapeo a controles es indicativo.** No existe una correspondencia oficial entre CVE y controles, y no sirve como evidencia de cumplimiento.
- **El riesgo acumulado de un control mide a cuánto riesgo afecta, no cuánto lo reduce.** A.8.22 (segregación de redes) sale alto porque ayuda en muchos casos, no porque baste por sí solo.
- **El mapa muestra servidores, no atacantes.** La ubicación de las IP es aproximada, y suelen ser equipos alquilados o comprometidos.

## Seguridad del propio proyecto

- Acciones de GitHub fijadas por SHA y revisadas con Dependabot.
- Permisos mínimos en cada workflow y secretos expuestos solo al paso que los usa.
- Content Security Policy en la web y Subresource Integrity en las librerías y estilos que carga desde CDN.
- Los datos externos nunca se insertan como HTML, para evitar XSS.
- Si fallan todas las fuentes de amenazas, no se publica nada y se conserva la última versión válida.

## Ejecutarlo en local

Requisitos: Python 3.11 o posterior y, solo para las pruebas de la web, Node 20 o posterior.

```bash
git clone https://github.com/maap-cyber/threat-to-risk.git
cd threat-to-risk
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

**Capa de riesgo e informe** (no necesitan claves):

```bash
python scripts/risk.py
python scripts/report.py
```

**Mapa de amenazas** (necesita claves gratuitas). Define estas variables de entorno en la terminal; los scripts no leen el archivo `.env` por sí solos:

| Variable | Dónde se obtiene |
| --- | --- |
| `ABUSECH_AUTH_KEY` | [auth.abuse.ch](https://auth.abuse.ch/) |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2/signup) |
| `NVD_API_KEY` (opcional) | [NVD](https://nvd.nist.gov/developers/request-an-api-key) |

```bash
python scripts/ingest.py --download-geoip
```

**Ver la web:**

```bash
python -m http.server 8000 --directory site
```

Abre http://localhost:8000.

## Pruebas

```bash
python -m pytest
npm test
ruff check .
```

Usan datos de ejemplo: no necesitan claves ni conexión a las fuentes.

## Estructura

```
scripts/     Ingesta, cálculo de riesgo e informe
mappings/    Reglas de mapeo a ISO 27001 y NIST CSF 2.0
site/        Web estática, sin frameworks
reports/     Histórico de informes semanales
tests/       Pruebas de Python y JavaScript
```

## Próximas mejoras

- [ ] Cruzar las vulnerabilidades con un inventario de activos de ejemplo.
- [ ] Revisar la probabilidad mínima de las vulnerabilidades con explotación confirmada.

## Fuentes

[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NVD](https://nvd.nist.gov/) · [EPSS, de FIRST](https://www.first.org/epss/) · [abuse.ch](https://abuse.ch/) · [MaxMind GeoLite2](https://www.maxmind.com)

This product uses the NVD API but is not endorsed or certified by the NVD. This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.

## Autor

**Marcos Antonio Agudo Prieto** · [@maap-cyber](https://github.com/maap-cyber)