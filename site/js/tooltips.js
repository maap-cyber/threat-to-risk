/**
 * Contenido de los tooltips, compartido por el mapa 2D y el globo 3D.
 * Se construyen como nodos DOM (nunca como cadenas HTML) para evitar XSS.
 */

import { el, formatDate, numberFmt, SOURCE_LABELS } from "./util.js";

/** Lista de definiciones (dt/dd) a partir de pares [etiqueta, valor]. */
function definitionList(rows) {
  const grid = el("dl", { className: "tip-grid" });
  for (const [label, value] of rows) grid.append(el("dt", { text: label }), el("dd", { text: value }));
  return grid;
}

/** Tooltip de una IP. */
export function pointTooltip(point) {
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

  return el("div", { className: "tip" }, [
    el("p", { className: "tip-title mono", text: point.ip }),
    el("p", { className: "tip-cat" }, [
      el("span", { className: "swatch", attrs: { "data-cat": point.category.id } }),
      el("span", { text: point.category.label }),
    ]),
    definitionList(rows),
  ]);
}

/**
 * Tooltip de un arco (ya fusionado por par de países, ver families.js).
 * @param {import("./families.js").MergedArc} arc
 */
export function arcTooltip(arc) {
  const n = arc.families.length;
  const rows = arc.families.map((f) => [
    f.name,
    `${numberFmt.format(f.fromCount)} IP · ${numberFmt.format(f.toCount)} IP`,
  ]);
  return el("div", { className: "tip" }, [
    el("p", { className: "tip-title", text: `${arc.from.country} — ${arc.to.country}` }),
    el("p", { className: "tip-sub", text: n === 1 ? "1 familia en común" : `${n} familias en común` }),
    definitionList(rows),
    el("p", { className: "tip-note", text: "Misma familia de malware en ambos países. No indica un ataque ni su dirección." }),
  ]);
}
