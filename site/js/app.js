/**
 * Threat-to-Risk Dashboard: orquestación de la página.
 *
 * Responsabilidades de este módulo:
 *   - cargar data/data.json;
 *   - mantener el estado (filtros, vista activa, familia de arcos);
 *   - pintar los indicadores, paneles y tabla;
 *   - delegar el dibujo en Globe3D (globe3d.js) o Map2D (map2d.js).
 *
 * La vista se refleja en la URL (#3d / #2d), de modo que un enlace
 * compartido abre directamente la vista elegida.
 */

import { buildFamilyLinks, mergeArcsByCountryPair } from "./families.js";
import { Globe3D } from "./globe3d.js";
import { Map2D } from "./map2d.js";
import { initRiskPanel } from "./risk.js";
import {
  CATEGORIES, DATA_URL, SOURCE_LABELS, categoryOf, el, formatDate, numberFmt,
  prefersReducedMotion, timeAgo,
} from "./util.js";

/** Horas a partir de las cuales los datos se consideran desactualizados. */
const STALE_HOURS = 3;

/** Máximo de filas en la vista de tabla (el DOM se resiente con miles). */
const TABLE_LIMIT = 500;

/** Por debajo de este ancho se abre el 2D por defecto (más ligero en móvil). */
const MOBILE_BREAKPOINT = 700;

const ARCS_ALL = "__all";
const ARCS_NONE = "__none";

const $ = (id) => document.getElementById(id);

const state = {
  data: null,
  points: [],
  activeCategories: new Set(CATEGORIES.map((c) => c.id)),
  activeSources: new Set(),
  arcFamily: ARCS_ALL,
  view: null,
  globe: null,
  map2d: null,
};

// ---------------------------------------------------------------------------
// Indicadores (KPI) con contador animado
// ---------------------------------------------------------------------------

/**
 * Anima un número desde 0 hasta su valor final (efecto "contador").
 * Respeta la preferencia de movimiento reducido del sistema.
 */
function animateCount(node, target, suffix = "") {
  if (prefersReducedMotion() || target === 0) {
    node.textContent = numberFmt.format(target) + suffix;
    return;
  }
  const duration = 900;
  const start = performance.now();
  const step = (now) => {
    const progress = Math.min((now - start) / duration, 1);
    const eased = 1 - (1 - progress) ** 3; // ease-out cúbico: rápido al inicio, frena al final
    node.textContent = numberFmt.format(Math.round(target * eased)) + suffix;
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function renderHeader() {
  const { data } = state;
  const generated = new Date(data.generated_at);
  const fresh = $("freshness");
  fresh.textContent = `Actualizado ${timeAgo(generated)} (${formatDate(data.generated_at)})`;
  if ((Date.now() - generated.getTime()) / 3600000 > STALE_HOURS) {
    fresh.classList.add("stale");
    fresh.textContent += ` · datos con más de ${STALE_HOURS} h de antigüedad`;
  }

  const sources = Object.values(data.sources);
  const ok = sources.filter((s) => s.status === "ok").length;
  animateCount($("kpi-ips"), data.summary.unique_ips);
  animateCount($("kpi-countries"), data.summary.by_country.length);
  $("kpi-sources").textContent = `${ok} de ${sources.length}`;
  animateCount($("kpi-corroborated"), state.points.filter((p) => p.sources.length > 1).length);
}

// ---------------------------------------------------------------------------
// Filtros
// ---------------------------------------------------------------------------

function filterCheckbox({ id, label, count, swatch, onChange }) {
  const input = el("input", { attrs: { type: "checkbox", value: id } });
  input.checked = true;
  input.addEventListener("change", () => onChange(id, input.checked));
  const children = [input];
  if (swatch) children.push(el("span", { className: "swatch", attrs: { "data-cat": id } }));
  children.push(el("span", { text: label }), el("span", { className: "count", text: numberFmt.format(count) }));
  return el("label", {}, children);
}

function toggleFilter(set, id, on) {
  if (on) set.add(id);
  else set.delete(id);
  renderViews();
}

function renderFilters() {
  for (const cat of CATEGORIES) {
    $("filter-categories").append(filterCheckbox({
      id: cat.id,
      label: cat.label,
      count: state.points.filter((p) => p.category === cat).length,
      swatch: true,
      onChange: (id, on) => toggleFilter(state.activeCategories, id, on),
    }));
  }
  for (const [name, info] of Object.entries(state.data.sources)) {
    state.activeSources.add(name);
    $("filter-sources").append(filterCheckbox({
      id: name,
      label: SOURCE_LABELS[name] || name,
      count: info.ip_indicators,
      onChange: (id, on) => toggleFilter(state.activeSources, id, on),
    }));
  }
  $("arc-family").addEventListener("change", (event) => {
    state.arcFamily = event.target.value;
    renderViews();
  });
}

function visiblePoints() {
  return state.points.filter(
    (p) => state.activeCategories.has(p.category.id) && p.sources.some((s) => state.activeSources.has(s)),
  );
}

/** Rellena el selector de familias conservando la selección si sigue existiendo. */
function updateArcSelect(families) {
  const select = $("arc-family");
  const options = [
    el("option", { text: `Todas (${families.length} familias)`, attrs: { value: ARCS_ALL } }),
    ...families.map((f) => el("option", { text: `${f.name} · ${f.countries} países`, attrs: { value: f.name } })),
    el("option", { text: "Ninguno", attrs: { value: ARCS_NONE } }),
  ];
  select.replaceChildren(...options);
  const values = options.map((o) => o.value);
  if (!values.includes(state.arcFamily)) state.arcFamily = ARCS_ALL;
  select.value = state.arcFamily;
}

// ---------------------------------------------------------------------------
// Vistas (3D / 2D)
// ---------------------------------------------------------------------------

/** Repinta la vista activa y la tabla con los filtros actuales. */
function renderViews() {
  const visible = visiblePoints();
  $("map-count").textContent =
    `Mostrando ${numberFmt.format(visible.length)} de ${numberFmt.format(state.points.length)} IP`;

  const { families, arcs } = buildFamilyLinks(visible);
  updateArcSelect(families);
  const selectedArcs =
    state.arcFamily === ARCS_ALL ? arcs
      : state.arcFamily === ARCS_NONE ? []
        : arcs.filter((a) => a.family === state.arcFamily);

  if (state.view === "3d") state.globe.render(visible, mergeArcsByCountryPair(selectedArcs));
  else state.map2d.render(visible);
  renderTable(visible);
}

function showMessage(text) {
  $("viz").replaceChildren(el("div", { className: "viz-message", text }));
}

/**
 * Cambia de vista. El globo se crea la primera vez que se pide; si falla
 * (sin WebGL, CDN bloqueado...), se vuelve al 2D y se desactiva el botón.
 * @param {"3d"|"2d"} view
 */
async function setView(view) {
  if (view === "3d" && !state.globe) {
    $("view-status").textContent = "Cargando el globo…";
    try {
      state.globe = await Globe3D.create($("globe"));
      $("view-status").textContent = "";
    } catch (error) {
      console.warn("Vista 3D no disponible:", error);
      $("view-status").textContent = `Vista 3D no disponible (${error.message}). Se muestra el mapa 2D.`;
      document.querySelector('[data-view="3d"]').disabled = true;
      view = "2d";
    }
  }
  if (view === "2d" && !state.map2d) {
    $("map").hidden = false; // Leaflet necesita el contenedor visible al crearse.
    state.map2d = new Map2D($("map"));
  }

  state.view = view;
  $("globe").hidden = view !== "3d";
  $("map").hidden = view !== "2d";
  $("arc-control").hidden = view !== "3d";
  $("note-3d").hidden = view !== "3d";
  for (const button of document.querySelectorAll("[data-view]")) {
    button.setAttribute("aria-pressed", String(button.dataset.view === view));
  }
  history.replaceState(null, "", `#${view}`);

  if (view === "3d") {
    state.globe.onShow();
  } else {
    state.globe?.onHide();
    state.map2d.onShow();
  }
  renderViews();
}

function initialView() {
  const fromUrl = location.hash.slice(1);
  if (fromUrl === "2d" || fromUrl === "3d") return fromUrl;
  return window.innerWidth < MOBILE_BREAKPOINT ? "2d" : "3d";
}

// ---------------------------------------------------------------------------
// Paneles laterales y tabla
// ---------------------------------------------------------------------------

function renderSources() {
  for (const [name, info] of Object.entries(state.data.sources)) {
    let cls = "ok";
    let label = "Operativa";
    let note = null;
    if (info.status === "error") {
      cls = "error";
      label = "Caída";
      note = info.error;
    } else if (info.raw_records === 0) {
      // Caso real de Feodo Tracker: responde bien, pero no hay C2 activos.
      cls = "empty";
      label = "Sin datos";
      note = "La fuente responde, pero no publica indicadores";
    }
    const status = el("td", {}, [el("span", { className: `status ${cls}`, text: label })]);
    if (note) status.append(el("span", { className: "status-note", text: note }));
    $("sources-table").append(el("tr", {}, [
      el("td", { text: SOURCE_LABELS[name] || name }),
      status,
      el("td", { className: "num", text: numberFmt.format(info.ip_indicators) }),
    ]));
  }
}

/** Ranking con barras horizontales. */
function renderBars(id, items) {
  const list = $(id);
  if (!items.length) {
    list.append(el("li", { className: "empty", text: "Sin datos" }));
    return;
  }
  const max = items[0].count;
  for (const { name, count } of items) {
    const fill = el("div", { className: "fill" });
    fill.style.width = `${(count / max) * 100}%`;
    list.append(el("li", {}, [
      el("span", { className: "name", text: name, attrs: { title: name } }),
      el("span", { className: "value", text: numberFmt.format(count) }),
      el("div", { className: "track", attrs: { "aria-hidden": "true" } }, [fill]),
    ]));
  }
}

function renderRankings() {
  const { summary } = state.data;
  renderBars("top-countries", summary.by_country.slice(0, 10).map((c) => ({ name: c.country, count: c.count })));
  renderBars(
    "top-malware",
    summary.by_malware
      .filter((m) => m.malware !== "sin_familia")
      .slice(0, 8)
      .map((m) => ({ name: m.malware, count: m.count })),
  );
  renderBars("top-asn", summary.by_as_org.slice(0, 8).map((a) => ({ name: a.as_org, count: a.count })));
}

/** Vista en tabla: alternativa accesible con los mismos datos filtrados. */
function renderTable(visible) {
  const rows = visible.slice(0, TABLE_LIMIT).map((p) => el("tr", {}, [
    el("td", { className: "mono", text: p.ip }),
    el("td", { text: p.category.label }),
    el("td", { text: p.country || "–" }),
    el("td", { text: p.as_org || "–" }),
    el("td", { text: p.malware.join(", ") || "–" }),
    el("td", { text: p.sources.map((s) => SOURCE_LABELS[s] || s).join(", ") }),
  ]));
  $("points-table").replaceChildren(...rows);
  $("table-note").textContent =
    visible.length > TABLE_LIMIT
      ? `Se muestran las primeras ${TABLE_LIMIT} de ${numberFmt.format(visible.length)} filas. El JSON completo está en ${DATA_URL}.`
      : "";
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------

async function init() {
  // La capa de riesgo es independiente: arranca en paralelo y no bloquea el mapa.
  initRiskPanel();

  let data;
  try {
    // no-store: evita que el navegador muestre un data.json en caché.
    const response = await fetch(DATA_URL, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    data = await response.json();
  } catch (error) {
    $("freshness").textContent = "No se pudieron cargar los datos";
    showMessage(`No se pudo cargar ${DATA_URL} (${error.message}).`);
    return;
  }

  state.data = data;
  state.points = data.points.map((p) => ({ ...p, category: categoryOf(p) }));

  renderHeader();
  renderFilters();
  renderSources();
  renderRankings();
  $("attribution").textContent = data.attribution.join(" ");

  for (const button of document.querySelectorAll("[data-view]")) {
    button.addEventListener("click", () => setView(button.dataset.view));
  }
  if (typeof L === "undefined") {
    showMessage("No se pudo cargar la librería del mapa. Revisa tu conexión o desactiva el bloqueador de contenido.");
    return;
  }
  await setView(initialView());
}

init();
