/**
 * Contornos de los países (Natural Earth 1:110m, paquete world-atlas),
 * compartidos por el mapa 2D y el globo 3D. Se descargan una sola vez.
 */

const WORLD_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json";
const WORLD_SRI = "sha384-yOCJ+8ShBm8UDqtAVtAvxTDDf4gXo5edxl/YG0FmVC5OTmqVLl7utuVGBDEeZWHf";

let worldPromise = null;

/**
 * Corrige los polígonos que cruzan el antimeridiano (180°), como el extremo
 * oriental de Rusia o Fiyi. Sin esto, un salto de +179° a -179° se dibuja
 * como una franja que atraviesa todo el mapa (en 2D) o un triángulo erróneo
 * (en 3D). Se "desenrolla" cada anillo sumando o restando 360° cuando dos
 * vértices seguidos están a más de 180° de distancia.
 * @param {GeoJSON.Feature} feature Se modifica in situ.
 */
export function unwrapAntimeridian(feature) {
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

/**
 * Devuelve los países como GeoJSON FeatureCollection.
 * @returns {Promise<GeoJSON.FeatureCollection>}
 */
export function loadWorld() {
  worldPromise ??= fetch(WORLD_URL, { integrity: WORLD_SRI })
    .then((response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then((topology) => {
      const countries = topojson.feature(topology, topology.objects.countries);
      // La Antártida no tiene IP y deforma la proyección: se descarta.
      countries.features = countries.features.filter((f) => f.properties.name !== "Antarctica");
      countries.features.forEach(unwrapAntimeridian);
      return countries;
    });
  return worldPromise;
}
