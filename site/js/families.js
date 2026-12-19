/**
 * Cálculo de los arcos "por familia de malware" del globo 3D.
 *
 * Qué representa un arco: que la MISMA familia de malware (p. ej. Cobalt
 * Strike) tiene infraestructura activa en ambos países. Es un dato real que
 * muestra lo distribuida que está una amenaza.
 *
 * Qué NO representa: un ataque ni un flujo de tráfico de un país a otro. Los
 * feeds de abuse.ch no incluyen víctimas ni destinos. Por eso cada familia se
 * dibuja como una estrella desde el país con más IP (el "núcleo"), y la
 * interfaz advierte de que la animación no indica dirección.
 *
 * Es una función pura (sin DOM ni red): se prueba con `node --test`.
 */

/**
 * @typedef {Object} CountryNode
 * @property {string} iso      Código ISO del país.
 * @property {string} country  Nombre del país.
 * @property {number} lat      Latitud media de las IP de la familia en ese país.
 * @property {number} lon      Longitud media.
 * @property {number} count    Número de IP de la familia en ese país.
 */

/**
 * @typedef {Object} FamilyArc
 * @property {string} family
 * @property {CountryNode} from  País núcleo (con más IP de la familia).
 * @property {CountryNode} to
 */

/**
 * Agrupa los puntos por familia y país y genera los arcos.
 *
 * @param {Array<{malware: string[], country_iso: (string|null), country: (string|null), lat: number, lon: number}>} points
 * @param {Object} [options]
 * @param {number} [options.maxFamilies=8]       Familias a representar (las de más IP).
 * @param {number} [options.maxArcsPerFamily=12] Arcos máximos por familia (los países con más IP).
 * @returns {{families: Array<{name: string, ips: number, countries: number}>, arcs: FamilyArc[]}}
 */
export function buildFamilyLinks(points, { maxFamilies = 8, maxArcsPerFamily = 12 } = {}) {
  // familia -> iso -> acumulador
  /** @type {Map<string, Map<string, {iso: string, country: string, latSum: number, lonSum: number, count: number}>>} */
  const byFamily = new Map();

  for (const point of points) {
    if (!point.country_iso) continue; // Sin país no se puede ubicar el extremo del arco.
    for (const family of point.malware) {
      if (!byFamily.has(family)) byFamily.set(family, new Map());
      const countries = byFamily.get(family);
      const acc = countries.get(point.country_iso) ?? {
        iso: point.country_iso, country: point.country ?? point.country_iso, latSum: 0, lonSum: 0, count: 0,
      };
      acc.latSum += point.lat;
      acc.lonSum += point.lon;
      acc.count += 1;
      countries.set(point.country_iso, acc);
    }
  }

  // Orden determinista: más IP primero y, a igualdad, orden alfabético.
  // Así el resultado no cambia entre recargas con los mismos datos.
  const byCountThenName = (a, b) => b.count - a.count || a.iso.localeCompare(b.iso);

  const families = [];
  for (const [name, countries] of byFamily) {
    if (countries.size < 2) continue; // Sin al menos 2 países no hay arco.
    const nodes = [...countries.values()]
      .map((c) => ({
        iso: c.iso,
        country: c.country,
        lat: c.latSum / c.count,
        lon: c.lonSum / c.count,
        count: c.count,
      }))
      .sort(byCountThenName);
    const ips = nodes.reduce((sum, n) => sum + n.count, 0);
    families.push({ name, ips, nodes });
  }
  families.sort((a, b) => b.ips - a.ips || a.name.localeCompare(b.name));

  const selected = families.slice(0, maxFamilies);
  const arcs = [];
  for (const { name, nodes } of selected) {
    const [hub, ...others] = nodes;
    for (const node of others.slice(0, maxArcsPerFamily)) {
      arcs.push({ family: name, from: hub, to: node });
    }
  }

  return {
    families: selected.map(({ name, ips, nodes }) => ({ name, ips, countries: nodes.length })),
    arcs,
  };
}

/**
 * @typedef {Object} MergedArc
 * @property {CountryNode} from
 * @property {CountryNode} to
 * @property {Array<{name: string, fromCount: number, toCount: number}>} families
 */

/**
 * Fusiona en un solo arco todos los que unen el mismo par de países.
 *
 * Sin esto, varias familias entre (p. ej.) EE. UU. y Alemania dibujarían
 * arcos idénticos superpuestos: un haz ilegible. Con la fusión hay un arco
 * por par, y el número de familias que lo comparten se codifica en el grosor.
 * El par no tiene orden (A-B es igual que B-A), coherente con que los arcos
 * no representan una dirección.
 *
 * @param {FamilyArc[]} arcs
 * @returns {MergedArc[]} Ordenados de más a menos familias.
 */
export function mergeArcsByCountryPair(arcs) {
  /** @type {Map<string, MergedArc>} */
  const byPair = new Map();
  for (const arc of arcs) {
    const key = [arc.from.iso, arc.to.iso].sort().join("-");
    const merged = byPair.get(key) ?? { from: arc.from, to: arc.to, families: [] };
    // Los recuentos se guardan según el orden del arco fusionado.
    const sameOrder = merged.from.iso === arc.from.iso;
    merged.families.push({
      name: arc.family,
      fromCount: sameOrder ? arc.from.count : arc.to.count,
      toCount: sameOrder ? arc.to.count : arc.from.count,
    });
    byPair.set(key, merged);
  }
  return [...byPair.values()].sort(
    (a, b) => b.families.length - a.families.length || a.from.iso.localeCompare(b.from.iso)
      || a.to.iso.localeCompare(b.to.iso),
  );
}
