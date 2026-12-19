/**
 * Threat-to-Risk Dashboard: mapa 2D de infraestructura maliciosa.
 *
 * Lee data/data.json (generado cada hora por scripts/ingest.py) y pinta:
 *   - un mapa Leaflet con un punto por IP, coloreado por tipo de amenaza;
 *   - filtros por tipo de amenaza y por fuente;
 *   - indicadores (KPI), estado de las fuentes y rankings;
 *   - una vista en tabla accesible con los mismos datos que el mapa.
 *
 * Seguridad: todos los textos que vienen de los feeds (nombres de malware,
 * proveedores, etiquetas...) los escriben terceros, y algunos podrían ser
 * atacantes. Por eso se insertan SIEMPRE con textContent (helper `el`) y
 * nunca con innerHTML, lo que impide la inyección de HTML/JS (XSS).
 */

"use strict";

// ---------------------------------------------------------------------------
// Configuración
// ---------------------------------------------------------------------------

const DATA_URL = "data/data.json";

/** Contornos de países (Natural Earth 1:110m), con hash de integridad. */
const WORLD_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json";
const WORLD_SRI = "sha384-yOCJ+8ShBm8UDqtAVtAvxTDDf4gXo5edxl/YG0FmVC5OTmqVLl7utuVGBDEeZWHf";

/** Horas a partir de las cuales los datos se consideran desactualizados. */
const STALE_HOURS = 3;

/** Máximo de filas en la vista de tabla (el DOM se resiente con miles). */
const TABLE_LIMIT = 500;

/**
 * Categorías del mapa. Un mapa no admite más de 3 colores distinguibles
 * para personas con daltonismo, así que los tipos de amenaza se agrupan.
 * El orden es la prioridad: una IP que es C2 y además distribuye malware
 * se clasifica como C2 (la amenaza más grave).
 */
const CATEGORIES = [
  { id: "c2", label: "C2 de botnet", cssVar: "--series-1", types: ["botnet_cc"] },
  { id: "dist", label: "Distribución de malware", cssVar: "--series-2", types: ["malware_download", "payload_delivery"] },
  { id: "other", label: "Otros", cssVar: "--series-3", types: [] },
];

const SOURCE_LABELS = { feodo: "Feodo Tracker", urlhaus: "URLhaus", threatfox: "ThreatFox" };

const numberFmt = new Intl.NumberFormat("es-ES");

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

/**
 * Crea un elemento DOM de forma segura.
 * @param {string} tag Etiqueta HTML.
 * @param {{className?: string, text?: (string|number), attrs?: Object}} [opts]
 * @param {Node[]} [children]
 * @returns {HTMLElement}
 */
function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
  for (const [key, value] of Object.entries(opts.attrs || {})) node.setAttribute(key, value);
  for (const child of children) node.append(child);
  return node;
}

/** Lee el valor de una variable CSS (el canvas de Leaflet necesita el color real). */
function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/** Clasifica un punto en una de las categorías del mapa. */
function categoryOf(point) {
  for (const cat of CATEGORIES) {
    if (cat.types.some((t) => point.threat_types.includes(t))) return cat;
  }
  return CATEGORIES[CATEGORIES.length - 1];
}

/** "hace 5 min", "hace 2 h"... */
function timeAgo(date) {
  const minutes = Math.round((Date.now() - date.getTime()) / 60000);
  if (minutes < 1) return "hace un momento";
  if (minutes < 60) return `hace ${minutes} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `hace ${hours} h`;
  return `hace ${Math.round(hours / 24)} días`;
}

function formatDate(iso) {
  return iso ? new Date(iso).toLocaleString("es-ES", { dateStyle: "short", timeStyle: "short" }) : "–";
}

// ---------------------------------------------------------------------------
// Estado de la aplicación
// ---------------------------------------------------------------------------

const state = {
  data: null,
  points: [],                      // Puntos enriquecidos con su categoría
  activeCategories: new Set(CATEGORIES.map((c) => c.id)),
  activeSources: new Set(),
  map: null,
  pointsLayer: null,
};

// ---------------------------------------------------------------------------
// Mapa
// ---------------------------------------------------------------------------

/**
 * Corrige los polígonos que cruzan el antimeridiano (180°), como el extremo
 * oriental de Rusia o Fiyi. Sin esto, un salto de +179° a -179° se dibuja
 * como una franja horizontal que atraviesa todo el mapa. Se "desenrolla"
 * cada anillo sumando o restando 360° cuando dos vértices seguidos están a
 * más de 180° de distancia.
 * @param {GeoJSON.Feature} feature Se modifica in situ.
 */
function unwrapAntimeridian(feature) {
  const { geometry } = feature;
  if (!geometry) return;
  const polygons = geometry.type === "Polygon" ? [geometry.coordinates] : geometry.coordinates;
  for (const polygon of polygons) {
    for (const ring of polygon) {
      for (let i = 1; i < ring.length; i++) {
        const delta = ring[i][0] - ring[i - 1][0];
        if (delta > 180) ring[i][0] -= 360;
        else if (delta < -180) ring[i][0] += 360;
      }
    }
  }
}

/** Crea el mapa base. No usa teselas de terceros: solo los contornos de países. */
function createMap() {
  const map = L.map("map", {
    preferCanvas: true,      // Canvas en lugar de SVG: fluido con miles de puntos
    worldCopyJump: true,
    minZoom: 0,  // 0 permite ver el mundo entero en pantallas de móvil
    maxZoom: 8,
    zoomSnap: 0.5,
    maxBounds: [[-85, -220], [85, 220]],
  });
  // Encuadra el mundo habitado (sin la Antártida) sea cual sea el ancho de pantalla.
  map.fitBounds([[-55, -170], [75, 190]]);

  map.attributionControl.setPrefix(false);
  map.attributionControl.addAttribution("Contornos: Natural Earth · Geolocalización: MaxMind GeoLite2");

  // Los países se cargan aparte: si el CDN falla, el mapa sigue mostrando los puntos.
  fetch(WORLD_URL, { integrity: WORLD_SRI })
    .then((response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then((topology) => {
      const countries = topojson.feature(topology, topology.objects.countries);
      // La Antártida no aporta nada (no hay IP) y deforma la proyección.
      countries.features = countries.features.filter((f) => f.properties.name !== "Antarctica");
      countries.features.forEach(unwrapAntimeridian);
      L.geoJSON(countries, {
        interactive: false,
        style: { color: cssVar("--land-border"), weight: 0.6, fillColor: cssVar("--land"), fillOpacity: 1 },
      }).addTo(map).bringToBack();
    })
    .catch((error) => console.warn("No se pudieron cargar los contornos de países:", error));

  state.pointsLayer = L.layerGroup().addTo(map);
  return map;
}

/** Construye el contenido del tooltip de un punto (DOM seguro, sin innerHTML). */
function buildTooltip(point) {
  const place = [point.city, point.country].filter(Boolean).join(", ") || "Desconocida";
  const rows = [
    ["Ubicación", `${place} (±${point.accuracy_km ?? "?"} km)`],
    ["Proveedor", point.as_org ? `${point.as_org} (AS${point.asn})` : "–"],
    ["Malware", point.malware.join(", ") || "Sin familia asignada"],
    ["Puertos", point.ports.join(", ") || "–"],
    ["Fuentes", point.sources.map((s) => SOURCE_LABELS[s] || s).join(", ")],
    ["Visto por 1.ª vez", formatDate(point.first_seen)],
  ];
  if (point.confidence !== null) rows.push(["Confianza", `${point.confidence} %`]);

  const grid = el("dl", { className: "tip-grid" });
  for (const [label, value] of rows) grid.append(el("dt", { text: label }), el("dd", { text: value }));

  return el("div", {}, [
    el("p", { className: "tip-ip", text: point.ip }),
    el("p", { className: "tip-cat" }, [
      el("span", { className: "swatch", attrs: { "data-cat": point.category.id } }),
      el("span", { text: point.category.label }),
    ]),
    grid,
  ]);
}

/** ¿El punto pasa los filtros activos? */
function isVisible(point) {
  return (
    state.activeCategories.has(point.category.id) &&
    point.sources.some((s) => state.activeSources.has(s))
  );
}

/** Pinta (o repinta tras un filtro) los puntos visibles y la tabla. */
function renderPoints() {
  const surface = cssVar("--surface");
  const corroboratedRing = cssVar("--text-primary");
  const colors = Object.fromEntries(CATEGORIES.map((c) => [c.id, cssVar(c.cssVar)]));

  state.pointsLayer.clearLayers();
  const visible = state.points.filter(isVisible);

  // Se dibujan primero los de menor prioridad para que los C2 queden encima.
  const drawOrder = [...visible].sort(
    (a, b) => CATEGORIES.indexOf(b.category) - CATEGORIES.indexOf(a.category),
  );

  for (const point of drawOrder) {
    const corroborated = point.sources.length > 1;
    L.circleMarker([point.lat, point.lon], {
      radius: corroborated ? 6 : 4.5,
      fillColor: colors[point.category.id],
      fillOpacity: 0.9,
      // Anillo de 2 px del color de la superficie: separa puntos superpuestos.
      // Las IP corroboradas por varias fuentes llevan anillo claro.
      color: corroborated ? corroboratedRing : surface,
      weight: 2,
    })
      .bindTooltip(() => buildTooltip(point), { className: "threat-tip", direction: "top", offset: [0, -6] })
      .addTo(state.pointsLayer);
  }

  document.getElementById("map-count").textContent =
    `Mostrando ${numberFmt.format(visible.length)} de ${numberFmt.format(state.points.length)} IP`;
  renderTable(visible);
}

// ---------------------------------------------------------------------------
// Filtros
// ---------------------------------------------------------------------------

/** Crea una casilla de filtro con su contador. */
function filterCheckbox({ id, label, count, checked, swatch, onChange }) {
  const input = el("input", { attrs: { type: "checkbox", value: id } });
  input.checked = checked;
  input.addEventListener("change", () => onChange(id, input.checked));
  const children = [input];
  if (swatch) children.push(el("span", { className: "swatch", attrs: { "data-cat": id } }));
  children.push(el("span", { text: label }), el("span", { className: "count", text: numberFmt.format(count) }));
  return el("label", {}, children);
}

function toggle(set, id, on) {
  if (on) set.add(id);
  else set.delete(id);
  renderPoints();
}

function renderFilters() {
  const catBox = document.getElementById("filter-categories");
  for (const cat of CATEGORIES) {
    const count = state.points.filter((p) => p.category === cat).length;
    catBox.append(filterCheckbox({
      id: cat.id, label: cat.label, count, checked: true, swatch: true,
      onChange: (id, on) => toggle(state.activeCategories, id, on),
    }));
  }

  const srcBox = document.getElementById("filter-sources");
  for (const [name, info] of Object.entries(state.data.sources)) {
    state.activeSources.add(name);
    srcBox.append(filterCheckbox({
      id: name, label: SOURCE_LABELS[name] || name, count: info.ip_indicators, checked: true,
      onChange: (id, on) => toggle(state.activeSources, id, on),
    }));
  }
}

// ---------------------------------------------------------------------------
// Paneles
// ---------------------------------------------------------------------------

function renderHeader() {
  const { data } = state;
  const generated = new Date(data.generated_at);
  const hours = (Date.now() - generated.getTime()) / 3600000;
  const fresh = document.getElementById("freshness");
  fresh.textContent = `Actualizado ${timeAgo(generated)} (${formatDate(data.generated_at)})`;
  if (hours > STALE_HOURS) {
    fresh.classList.add("stale");
    fresh.textContent += ` · datos con más de ${STALE_HOURS} h de antigüedad`;
  }

  const sources = Object.values(data.sources);
  const ok = sources.filter((s) => s.status === "ok").length;
  document.getElementById("kpi-ips").textContent = numberFmt.format(data.summary.unique_ips);
  document.getElementById("kpi-countries").textContent = numberFmt.format(data.summary.by_country.length);
  document.getElementById("kpi-sources").textContent = `${ok} de ${sources.length}`;
  document.getElementById("kpi-corroborated").textContent =
    numberFmt.format(state.points.filter((p) => p.sources.length > 1).length);
}

function renderSources() {
  const tbody = document.getElementById("sources-table");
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
    tbody.append(el("tr", {}, [
      el("td", { text: SOURCE_LABELS[name] || name }),
      status,
      el("td", { className: "num", text: numberFmt.format(info.ip_indicators) }),
    ]));
  }
}

/**
 * Ranking con barras horizontales.
 * @param {string} id Id del <ol>.
 * @param {{name: string, count: number}[]} items Elementos ya ordenados.
 */
function renderBars(id, items) {
  const list = document.getElementById(id);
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

/** Vista en tabla: alternativa accesible al mapa con los mismos datos filtrados. */
function renderTable(visible) {
  const tbody = document.getElementById("points-table");
  tbody.replaceChildren();
  for (const p of visible.slice(0, TABLE_LIMIT)) {
    tbody.append(el("tr", {}, [
      el("td", { text: p.ip }),
      el("td", { text: p.category.label }),
      el("td", { text: p.country || "–" }),
      el("td", { text: p.as_org || "–" }),
      el("td", { text: p.malware.join(", ") || "–" }),
      el("td", { text: p.sources.map((s) => SOURCE_LABELS[s] || s).join(", ") }),
    ]));
  }
  document.getElementById("table-note").textContent =
    visible.length > TABLE_LIMIT
      ? `Se muestran las primeras ${TABLE_LIMIT} de ${numberFmt.format(visible.length)} filas. El JSON completo está en ${DATA_URL}.`
      : "";
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------

function showMapMessage(text) {
  document.getElementById("map").replaceChildren(el("div", { className: "map-message", text }));
}

async function init() {
  if (typeof L === "undefined") {
    showMapMessage("No se pudo cargar la librería del mapa. Revisa tu conexión o desactiva el bloqueador de contenido.");
    return;
  }
  state.map = createMap();

  let data;
  try {
    // no-store: evita que el navegador muestre un data.json en caché.
    const response = await fetch(DATA_URL, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    data = await response.json();
  } catch (error) {
    document.getElementById("freshness").textContent = "No se pudieron cargar los datos";
    showMapMessage(`No se pudo cargar ${DATA_URL} (${error.message}).`);
    return;
  }

  state.data = data;
  state.points = data.points.map((p) => ({ ...p, category: categoryOf(p) }));

  renderHeader();
  renderFilters();
  renderSources();
  renderRankings();
  renderPoints();
  document.getElementById("attribution").textContent = data.attribution.join(" ");
}

init();
