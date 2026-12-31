/**
 * Panel de la capa de riesgo (GRC).
 *
 * Lee data/risk.json (generado por scripts/risk.py) y pinta:
 *   - indicadores del KEV;
 *   - la matriz de riesgo 5×5, cuyas celdas filtran la tabla;
 *   - los controles ISO 27001 / NIST CSF 2.0 que compensan el riesgo y, aparte,
 *     los que describen la causa del fallo;
 *   - la tabla de vulnerabilidades priorizadas;
 *   - la metodología y el estado de las fuentes.
 *
 * Es independiente del mapa: si risk.json no está disponible, el resto de la
 * página funciona igual y aquí se muestra un aviso.
 */

import { el, formatDate, numberFmt } from "./util.js";

const RISK_URL = "data/risk.json";
const LEVELS = ["critico", "alto", "medio", "bajo"];
const TABLE_LIMIT = 50;

/** Mismos umbrales que scripts/risk.py (level_of). */
function levelOf(score) {
  if (score >= 20) return "critico";
  if (score >= 10) return "alto";
  if (score >= 5) return "medio";
  return "bajo";
}

const $ = (id) => document.getElementById(id);

const state = { data: null, cell: null };

// ---------------------------------------------------------------------------
// Bloques del panel
// ---------------------------------------------------------------------------

function renderKpis() {
  const s = state.data.summary;
  $("kpi-kev").textContent = numberFmt.format(s.in_window);
  $("kpi-kev-label").textContent = `Explotadas (últimos ${state.data.window_days} días)`;
  $("kpi-kev-new").textContent = numberFmt.format(s.added_7d);
  $("kpi-kev-ransom").textContent = numberFmt.format(s.ransomware);
  $("kpi-kev-high").textContent = numberFmt.format(s.by_level.critico + s.by_level.alto);
}

/** Etiqueta de nivel con color E icono de texto: nunca solo color. */
function levelBadge(level, score) {
  const label = state.data.level_labels[level];
  return el("span", { className: `level-badge lvl-${level}`, text: score === undefined ? label : `${label} ${score}` });
}

/**
 * Matriz 5×5. Filas: probabilidad 5 (arriba) a 1. Columnas: impacto 1 a 5.
 * El color de cada celda es su NIVEL de riesgo (fijo); el número, cuántas
 * vulnerabilidades caen en ella. Cada celda es un botón accesible por teclado.
 */
function renderHeatmap() {
  const grid = $("heatmap");
  const cells = [];
  for (let likelihood = 5; likelihood >= 1; likelihood--) {
    cells.push(el("span", { className: "hm-label", text: likelihood, attrs: { "aria-hidden": "true" } }));
    for (let impact = 1; impact <= 5; impact++) {
      const count = state.data.matrix[likelihood - 1][impact - 1];
      const level = levelOf(likelihood * impact);
      const label = state.data.level_labels[level];
      const button = el("button", {
        className: `hm-cell lvl-${level}${count ? "" : " empty"}`,
        text: count || "",
        attrs: {
          type: "button",
          "aria-label": `Probabilidad ${likelihood}, impacto ${impact}: ${count} vulnerabilidades, riesgo ${label.toLowerCase()}`,
          "aria-pressed": "false",
          title: `P${likelihood} × I${impact} = ${likelihood * impact} · ${label} · ${count} CVE`,
        },
      });
      button.dataset.l = likelihood;
      button.dataset.i = impact;
      button.disabled = count === 0;
      button.addEventListener("click", () => toggleCell(likelihood, impact));
      cells.push(button);
    }
  }
  // Fila del eje X
  cells.push(el("span"));
  for (let impact = 1; impact <= 5; impact++) {
    cells.push(el("span", { className: "hm-label", text: impact, attrs: { "aria-hidden": "true" } }));
  }
  grid.replaceChildren(...cells);

  $("level-legend").replaceChildren(
    ...LEVELS.map((lvl) => el("li", {}, [
      el("span", { className: `legend-swatch lvl-${lvl}`, attrs: { "aria-hidden": "true" } }),
      el("span", { text: `${state.data.level_labels[lvl]} (${numberFmt.format(state.data.summary.by_level[lvl])})` }),
    ])),
  );
}

function toggleCell(likelihood, impact) {
  const same = state.cell && state.cell.l === likelihood && state.cell.i === impact;
  state.cell = same ? null : { l: likelihood, i: impact };
  for (const button of $("heatmap").querySelectorAll(".hm-cell")) {
    const active = state.cell && Number(button.dataset.l) === state.cell.l && Number(button.dataset.i) === state.cell.i;
    button.setAttribute("aria-pressed", String(Boolean(active)));
  }
  renderTable();
}

/** Ranking de controles con barras (mismo estilo que los del mapa). */
function renderControlBars(id, controls) {
  const list = $(id);
  const top = controls.slice(0, 8);
  if (!top.length) {
    list.replaceChildren(el("li", { className: "empty", text: "Sin controles específicos en la ventana" }));
    return;
  }
  const max = top[0].risk_sum;
  list.replaceChildren(...top.map((c) => {
    const fill = el("div", { className: "fill" });
    fill.style.width = `${(c.risk_sum / max) * 100}%`;
    return el("li", {}, [
      el("span", { className: "name", text: `${c.id} · ${c.name}`, attrs: { title: `${c.id} · ${c.name}` } }),
      el("span", { className: "value", text: `${numberFmt.format(c.risk_sum)} · ${c.cves} CVE` }),
      el("div", { className: "track", attrs: { "aria-hidden": "true" } }, [fill]),
    ]);
  }));
}

function renderControls() {
  const { controls } = state.data;
  renderControlBars("controls-iso", controls.iso27001);
  renderControlBars("controls-csf", controls.csf2);
  renderControlBars("controls-origin", controls.origin.iso27001);
  const iso = controls.baseline.iso27001.map((c) => `${c.id} ${c.name}`).join(", ");
  const csf = controls.baseline.csf2.map((c) => c.id).join(", ");
  $("controls-baseline").textContent =
    `Transversales (aplican a todas las vulnerabilidades explotadas y por eso no se ordenan): ${iso} · CSF ${csf}.`;
}

function fmtPct(value) {
  return value === null ? "–" : `${(value * 100).toLocaleString("es-ES", { maximumFractionDigits: 1 })} %`;
}

function renderTable() {
  const all = state.data.cves;
  const rows = state.cell
    ? all.filter((c) => c.likelihood === state.cell.l && c.impact === state.cell.i)
    : all;

  $("cve-filter").hidden = !state.cell;
  if (state.cell) {
    $("cve-filter-text").textContent =
      `Filtrando: probabilidad ${state.cell.l} × impacto ${state.cell.i} (${rows.length} CVE)`;
  }

  const body = rows.slice(0, TABLE_LIMIT).map((c) => {
    const link = el("a", { text: c.cve, attrs: { href: c.nvd_url, target: "_blank", rel: "noopener noreferrer" } });
    const cvss = c.cvss === null ? "–" : c.cvss.toLocaleString("es-ES", { minimumFractionDigits: 1 });
    const due = el("td", { text: c.due_date ? formatDate(`${c.due_date}T00:00:00`).split(",")[0] : "–" });
    if (c.overdue) due.append(el("span", { className: "overdue", text: "vencido" }));
    return el("tr", {}, [
      el("td", { className: "mono" }, [link]),
      el("td", { text: `${c.vendor} ${c.product}`, attrs: { title: c.name } }),
      el("td", {}, [levelBadge(c.level, c.score)]),
      el("td", { className: "num", text: `${c.likelihood} × ${c.impact}` }),
      el("td", { className: "num", text: fmtPct(c.epss) }),
      el("td", { className: "num", text: c.impact_estimated ? `${cvss} (est.)` : cvss }),
      el("td", { text: c.ransomware ? "✓ Sí" : "–" }),
      el("td", { text: formatDate(`${c.date_added}T00:00:00`).split(",")[0] }),
      due,
      el("td", { text: c.iso27001_specific.join(", ") || "Solo transversales" }),
    ]);
  });
  $("cves-table").replaceChildren(...body);
  $("cves-note").textContent = rows.length > TABLE_LIMIT
    ? `Se muestran las ${TABLE_LIMIT} de mayor riesgo de ${numberFmt.format(rows.length)}. El detalle completo está en ${RISK_URL}.`
    : "";
}

function renderMethodology() {
  const d = state.data;
  const m = d.methodology;
  const sources = Object.entries(d.sources)
    .map(([name, s]) => `${name.toUpperCase()}: ${s.status === "ok" ? "operativa" : `caída (${s.error})`}`)
    .join(" · ");
  const items = [
    ["Probabilidad", m.probabilidad],
    ["Impacto", m.impacto],
    ["Nivel", m.nivel],
    ["Alcance", m.alcance],
    ["Mapeo a controles", "Indicativo y basado en reglas públicas (CWE, ransomware y tipo de producto): mappings/controles.yaml. No es un mapeo oficial."],
    ["Matices del mapeo", d.mapping_notes.join(" ")],
    ["Colores", "Escala de un solo tono, legible con daltonismo, en lugar del semáforo rojo/verde, y siempre con el nivel escrito."],
    ["Fuentes", `${sources}. Catálogo KEV ${d.summary.kev_catalog_version ?? "–"} (${numberFmt.format(d.summary.kev_total)} entradas). Actualizado ${formatDate(d.generated_at)}.`],
  ];
  $("methodology").replaceChildren(...items.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })]));
  $("risk-attribution").textContent = d.attribution.join(" ");

  // Avisos de calidad del dato, visibles sin abrir la metodología.
  const warnings = [];
  if (d.sources.nvd?.status !== "ok") warnings.push("NVD no respondió: el impacto es estimado");
  if (d.sources.epss?.status !== "ok") warnings.push("EPSS no respondió: la probabilidad es estimada");
  if (d.summary.impact_estimated) warnings.push(`${d.summary.impact_estimated} CVE sin CVSS publicado (impacto estimado)`);
  const status = $("grc-status");
  status.textContent = warnings.length ? `Aviso: ${warnings.join(" · ")}.` : "";
  status.classList.toggle("warn", warnings.length > 0);
}

/** Enlace al histórico de informes en GitHub, deducido de la URL de Pages. */
function setupHistoryLink() {
  const { hostname, pathname } = window.location;
  if (!hostname.endsWith(".github.io")) return;
  const owner = hostname.split(".")[0];
  const repo = pathname.split("/").filter(Boolean)[0];
  if (!repo) return;
  const link = $("history-link");
  link.href = `https://github.com/${owner}/${repo}/tree/main/reports`;
  link.hidden = false;
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------

export async function initRiskPanel() {
  try {
    const response = await fetch(RISK_URL, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.data = await response.json();
  } catch (error) {
    $("grc-status").textContent =
      `La capa de riesgo no está disponible en esta actualización (${error.message}). El mapa de amenazas no se ve afectado.`;
    $("grc-status").classList.add("warn");
    $("report-link").hidden = true;
    return;
  }
  $("grc-body").hidden = false;
  $("cve-filter-clear").addEventListener("click", () => toggleCell(state.cell.l, state.cell.i));
  setupHistoryLink();
  renderKpis();
  renderHeatmap();
  renderControls();
  renderTable();
  renderMethodology();
}
