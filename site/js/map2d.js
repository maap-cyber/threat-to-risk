/**
 * Vista 2D: mapa Leaflet con un punto por IP.
 *
 * Es la vista analítica y la alternativa ligera al globo: funciona sin
 * aceleración gráfica y en cualquier móvil.
 */

import { CATEGORIES, cssVar } from "./util.js";
import { pointTooltip } from "./tooltips.js";
import { loadWorld } from "./world.js";

export class Map2D {
  /** @param {HTMLElement} container */
  constructor(container) {
    this.container = container;
    this.map = L.map(container, {
      preferCanvas: true, // Canvas en lugar de SVG: fluido con miles de puntos
      worldCopyJump: true,
      minZoom: 0, // 0 permite ver el mundo entero en pantallas de móvil
      maxZoom: 8,
      zoomSnap: 0.5,
      maxBounds: [[-85, -220], [85, 220]],
    });
    this.fitWorld();
    this.map.attributionControl.setPrefix(false);
    this.map.attributionControl.addAttribution("Contornos: Natural Earth · Geolocalización: MaxMind GeoLite2");

    // Sin teselas de terceros: el fondo son solo los contornos de los países.
    // Si no cargan, el mapa sigue mostrando los puntos.
    loadWorld()
      .then((countries) => {
        L.geoJSON(countries, {
          interactive: false,
          style: { color: cssVar("--land-border"), weight: 0.6, fillColor: cssVar("--land"), fillOpacity: 1 },
        }).addTo(this.map).bringToBack();
      })
      .catch((error) => console.warn("No se pudieron cargar los contornos de países:", error));

    this.layer = L.layerGroup().addTo(this.map);
  }

  /** Encuadra el mundo habitado (sin la Antártida) sea cual sea el ancho. */
  fitWorld() {
    this.map.fitBounds([[-55, -170], [75, 190]]);
  }

  /** Leaflet necesita recalcular su tamaño cuando su contenedor pasa de oculto a visible. */
  onShow() {
    this.map.invalidateSize();
    this.fitWorld();
  }

  /** @param {Array} points Puntos visibles tras aplicar los filtros. */
  render(points) {
    const surface = cssVar("--surface");
    const ring = cssVar("--text-primary");
    const colors = Object.fromEntries(CATEGORIES.map((c) => [c.id, cssVar(c.cssVar)]));

    this.layer.clearLayers();
    // Se dibujan primero los de menor prioridad para que los C2 queden encima.
    const drawOrder = [...points].sort(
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
        color: corroborated ? ring : surface,
        weight: 2,
      })
        .bindTooltip(() => pointTooltip(point), { className: "threat-tip", direction: "top", offset: [0, -6] })
        .addTo(this.layer);
    }
  }
}
