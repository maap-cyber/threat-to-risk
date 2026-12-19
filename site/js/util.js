/**
 * Utilidades y constantes compartidas por todas las vistas.
 *
 * Regla de seguridad del proyecto: los textos de los feeds los escriben
 * terceros (algunos, atacantes). Se insertan SIEMPRE con `el()` (textContent),
 * nunca con innerHTML, para impedir la inyección de HTML/JS (XSS).
 */

/** URL del dataset que genera scripts/ingest.py cada hora. */
export const DATA_URL = "data/data.json";

/**
 * Categorías del mapa. Un mapa no admite más de 3 colores distinguibles para
 * personas con daltonismo, así que los tipos de amenaza se agrupan. El orden
 * es la prioridad: una IP que es C2 y además distribuye malware cuenta como
 * C2, la amenaza más grave.
 */
export const CATEGORIES = [
  { id: "c2", label: "C2 de botnet", cssVar: "--series-1", types: ["botnet_cc"] },
  { id: "dist", label: "Distribución de malware", cssVar: "--series-2", types: ["malware_download", "payload_delivery"] },
  { id: "other", label: "Otros", cssVar: "--series-3", types: [] },
];

export const SOURCE_LABELS = { feodo: "Feodo Tracker", urlhaus: "URLhaus", threatfox: "ThreatFox" };

export const numberFmt = new Intl.NumberFormat("es-ES");

/**
 * Crea un elemento DOM de forma segura.
 * @param {string} tag Etiqueta HTML.
 * @param {{className?: string, text?: (string|number), attrs?: Object}} [opts]
 * @param {Node[]} [children]
 * @returns {HTMLElement}
 */
export function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
  for (const [key, value] of Object.entries(opts.attrs || {})) node.setAttribute(key, value);
  for (const child of children) node.append(child);
  return node;
}

/** Lee el valor de una variable CSS (WebGL y canvas necesitan el color real). */
export function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/** ¿El usuario ha pedido reducir el movimiento en su sistema operativo? */
export function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Clasifica un punto en una de las categorías del mapa.
 * @param {{threat_types: string[]}} point
 */
export function categoryOf(point) {
  for (const cat of CATEGORIES) {
    if (cat.types.some((t) => point.threat_types.includes(t))) return cat;
  }
  return CATEGORIES[CATEGORIES.length - 1];
}

/** "hace 5 min", "hace 2 h"... */
export function timeAgo(date, now = Date.now()) {
  const minutes = Math.round((now - date.getTime()) / 60000);
  if (minutes < 1) return "hace un momento";
  if (minutes < 60) return `hace ${minutes} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `hace ${hours} h`;
  return `hace ${Math.round(hours / 24)} días`;
}

export function formatDate(iso) {
  return iso ? new Date(iso).toLocaleString("es-ES", { dateStyle: "short", timeStyle: "short" }) : "–";
}

/**
 * Carga un script externo bajo demanda, con comprobación de integridad (SRI).
 * Así la librería del globo (~1,9 MB) solo se descarga si se usa la vista 3D.
 * @param {string} src URL del script.
 * @param {string} integrity Hash SRI.
 * @returns {Promise<void>}
 */
export function loadScript(src, integrity) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = src;
    script.integrity = integrity;
    script.crossOrigin = "anonymous";
    script.onload = () => resolve();
    script.onerror = () => reject(new Error(`No se pudo cargar ${src}`));
    document.head.append(script);
  });
}
