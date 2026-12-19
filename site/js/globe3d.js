/**
 * Vista 3D: globo interactivo con globe.gl (WebGL sobre three.js).
 *
 * Capas:
 *   - polígonos: los países, en relieve mínimo;
 *   - puntos: una columna por IP, con el color de su categoría;
 *   - anillos: pulsos sobre las IP corroboradas por 2 o más fuentes;
 *   - arcos: misma familia de malware en dos países (ver families.js).
 *
 * La librería (~1,9 MB) se carga bajo demanda y con SRI. Si el equipo no
 * tiene WebGL o la carga falla, quien llama recibe un error y vuelve al 2D.
 */

import { CATEGORIES, cssVar, loadScript, prefersReducedMotion } from "./util.js";
import { arcTooltip, pointTooltip } from "./tooltips.js";
import { loadWorld } from "./world.js";

const GLOBE_URL = "https://cdn.jsdelivr.net/npm/globe.gl@2.46.2/dist/globe.gl.min.js";
const GLOBE_SRI = "sha384-1uolMBZ25k3zJcNwCLEv49+L+m2dZudqAzsoSAJfQTzDCSBxJzrMuZ2dkp/5JKiT";

/** Máximo de pulsos simultáneos: son la capa más costosa de animar. */
const MAX_RINGS = 40;

/** ¿El navegador puede crear un contexto WebGL? */
function hasWebGL() {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext("webgl2") || canvas.getContext("webgl"));
  } catch {
    return false;
  }
}

export class Globe3D {
  /**
   * Usa `Globe3D.create()`: el constructor no puede ser asíncrono.
   * @param {HTMLElement} container
   * @param {GeoJSON.FeatureCollection} countries
   */
  constructor(container, countries) {
    this.container = container;
    this.reducedMotion = prefersReducedMotion();
    const colors = Object.fromEntries(CATEGORIES.map((c) => [c.id, cssVar(c.cssVar)]));
    const ink = cssVar("--text-primary");

    this.globe = Globe({ animateIn: !this.reducedMotion })(container)
      .backgroundColor("rgba(0,0,0,0)")
      .showAtmosphere(true)
      .atmosphereColor(cssVar("--series-1"))
      .atmosphereAltitude(0.12)
      // Países
      .polygonsData(countries.features)
      .polygonCapColor(() => cssVar("--land"))
      .polygonSideColor(() => "rgba(0,0,0,0)")
      .polygonStrokeColor(() => cssVar("--land-border"))
      .polygonAltitude(0.004)
      // Puntos (IP)
      .pointLat("lat")
      .pointLng("lon")
      .pointColor((p) => colors[p.category.id])
      .pointAltitude((p) => (p.sources.length > 1 ? 0.05 : 0.02))
      .pointRadius((p) => (p.sources.length > 1 ? 0.4 : 0.28))
      .pointsTransitionDuration(0)
      .pointLabel((p) => pointTooltip(p))
      // Pulsos sobre las IP corroboradas
      .ringLat("lat")
      .ringLng("lon")
      .ringColor(() => (t) => `rgba(239, 239, 239, ${1 - t})`)
      .ringMaxRadius(2.5)
      .ringPropagationSpeed(1.2)
      .ringRepeatPeriod(this.reducedMotion ? 0 : 1600)
      // Arcos por familia. El degradado va de casi transparente a claro, y la
      // animación de trazos es decorativa (no indica dirección).
      .arcStartLat((a) => a.from.lat)
      .arcStartLng((a) => a.from.lon)
      .arcEndLat((a) => a.to.lat)
      .arcEndLng((a) => a.to.lon)
      .arcColor(() => ["rgba(239, 239, 239, 0.08)", ink])
      // Grosor según cuántas familias comparten el par de países (tope en 5).
      .arcStroke((a) => 0.2 + 0.12 * Math.min(a.families.length, 5))
      .arcAltitudeAutoScale(0.35)
      .arcDashLength(0.5)
      .arcDashGap(0.15)
      .arcDashAnimateTime(this.reducedMotion ? 0 : 4000)
      .arcsTransitionDuration(0)
      .arcLabel((a) => arcTooltip(a));

    // Material del océano: el color de la superficie de la página.
    this.globe.globeMaterial().color.set(cssVar("--ocean"));

    // Rotación automática suave, que se detiene en cuanto el usuario interactúa.
    const controls = this.globe.controls();
    controls.autoRotate = !this.reducedMotion;
    controls.autoRotateSpeed = 0.35;
    controls.addEventListener("start", () => { controls.autoRotate = false; });

    this.globe.pointOfView({ lat: 30, lng: 10, altitude: 1.8 });
    this.resize();
    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(container);
  }

  /**
   * Carga la librería y crea el globo.
   * @param {HTMLElement} container
   * @returns {Promise<Globe3D>}
   */
  static async create(container) {
    if (!hasWebGL()) throw new Error("Este navegador no tiene WebGL");
    const [countries] = await Promise.all([loadWorld(), loadScript(GLOBE_URL, GLOBE_SRI)]);
    return new Globe3D(container, countries);
  }

  resize() {
    this.globe.width(this.container.clientWidth).height(this.container.clientHeight);
  }

  /** Detiene el bucle de render cuando el globo está oculto (ahorra CPU y batería). */
  onHide() {
    this.globe.pauseAnimation();
  }

  onShow() {
    this.globe.resumeAnimation();
    this.resize();
  }

  /**
   * @param {Array} points Puntos visibles tras los filtros.
   * @param {Array} arcs Arcos ya fusionados por par de países.
   */
  render(points, arcs) {
    // Pulsos solo sobre las IP corroboradas (las de mayor confianza).
    const rings = points.filter((p) => p.sources.length > 1).slice(0, MAX_RINGS);
    this.globe.pointsData(points).ringsData(rings).arcsData(arcs);
  }
}
