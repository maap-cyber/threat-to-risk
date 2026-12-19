/**
 * Tests de la lógica del frontend que no depende del DOM.
 * Ejecutar con:  node --test "tests/js/*.test.js"   (o  npm test)
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildFamilyLinks, mergeArcsByCountryPair } from "../../site/js/families.js";
import { categoryOf, timeAgo } from "../../site/js/util.js";
import { unwrapAntimeridian } from "../../site/js/world.js";

/** Crea un punto mínimo para las pruebas. */
const point = (iso, malware, lat = 0, lon = 0) => ({
  country_iso: iso, country: iso, lat, lon, malware, threat_types: ["botnet_cc"],
});

describe("buildFamilyLinks", () => {
  it("une el país con más IP (núcleo) con el resto", () => {
    const { arcs, families } = buildFamilyLinks([
      point("US", ["Cobalt Strike"]), point("US", ["Cobalt Strike"]),
      point("DE", ["Cobalt Strike"]), point("FR", ["Cobalt Strike"]),
    ]);
    assert.equal(families.length, 1);
    assert.deepEqual(families[0], { name: "Cobalt Strike", ips: 4, countries: 3 });
    assert.deepEqual(arcs.map((a) => [a.from.iso, a.to.iso]), [["US", "DE"], ["US", "FR"]]);
  });

  it("calcula el centroide de las IP de cada país", () => {
    const { arcs } = buildFamilyLinks([
      point("US", ["X"], 40, -100), point("US", ["X"], 30, -90), point("DE", ["X"], 50, 10),
    ]);
    assert.equal(arcs[0].from.lat, 35);
    assert.equal(arcs[0].from.lon, -95);
  });

  it("ignora familias presentes en un solo país y puntos sin país", () => {
    const { arcs } = buildFamilyLinks([
      point("US", ["Local"]), point("US", ["Local"]), point(null, ["Local"]),
    ]);
    assert.equal(arcs.length, 0);
  });

  it("respeta los límites de familias y de arcos por familia", () => {
    const pts = [];
    for (const fam of ["A", "B", "C"]) {
      for (const iso of ["US", "DE", "FR", "NL", "RU"]) pts.push(point(iso, [fam]));
    }
    const { families, arcs } = buildFamilyLinks(pts, { maxFamilies: 2, maxArcsPerFamily: 2 });
    assert.equal(families.length, 2);
    assert.equal(arcs.length, 4);
  });

  it("es determinista ante empates", () => {
    const pts = [point("FR", ["X"]), point("DE", ["X"])];
    const a = buildFamilyLinks(pts).arcs;
    const b = buildFamilyLinks([...pts].reverse()).arcs;
    assert.deepEqual(a, b);
    assert.equal(a[0].from.iso, "DE"); // Empate: orden alfabético
  });
});

describe("mergeArcsByCountryPair", () => {
  const node = (iso, count) => ({ iso, country: iso, lat: 0, lon: 0, count });

  it("fusiona arcos del mismo par en cualquier orden", () => {
    const merged = mergeArcsByCountryPair([
      { family: "A", from: node("US", 5), to: node("DE", 2) },
      { family: "B", from: node("DE", 7), to: node("US", 1) }, // Orden inverso
      { family: "C", from: node("US", 3), to: node("FR", 1) },
    ]);
    assert.equal(merged.length, 2);
    const usDe = merged[0];
    assert.deepEqual([usDe.from.iso, usDe.to.iso], ["US", "DE"]);
    // Los recuentos de B se reordenan al sentido del arco fusionado (US -> DE).
    assert.deepEqual(usDe.families, [
      { name: "A", fromCount: 5, toCount: 2 },
      { name: "B", fromCount: 1, toCount: 7 },
    ]);
  });

  it("ordena por número de familias compartidas", () => {
    const merged = mergeArcsByCountryPair([
      { family: "A", from: node("US", 1), to: node("FR", 1) },
      { family: "A", from: node("US", 1), to: node("DE", 1) },
      { family: "B", from: node("US", 1), to: node("DE", 1) },
    ]);
    assert.equal(merged[0].to.iso, "DE");
  });
});

describe("categoryOf", () => {
  it("prioriza C2 sobre distribución", () => {
    assert.equal(categoryOf({ threat_types: ["malware_download", "botnet_cc"] }).id, "c2");
  });
  it("agrupa los tipos de distribución", () => {
    assert.equal(categoryOf({ threat_types: ["payload_delivery"] }).id, "dist");
  });
  it("envía lo desconocido a Otros", () => {
    assert.equal(categoryOf({ threat_types: ["cc_skimming"] }).id, "other");
  });
});

describe("timeAgo", () => {
  const now = Date.parse("2026-12-19T12:00:00Z");
  it("formatea minutos, horas y días", () => {
    assert.equal(timeAgo(new Date(now - 5 * 60000), now), "hace 5 min");
    assert.equal(timeAgo(new Date(now - 3 * 3600000), now), "hace 3 h");
    assert.equal(timeAgo(new Date(now - 72 * 3600000), now), "hace 3 días");
  });
});

describe("unwrapAntimeridian", () => {
  it("elimina el salto de 360° en un anillo que cruza los 180°", () => {
    const feature = {
      geometry: { type: "Polygon", coordinates: [[[179, 0], [-179, 1], [-178, 0], [179, 0]]] },
    };
    unwrapAntimeridian(feature);
    const lons = feature.geometry.coordinates[0].map(([lon]) => lon);
    assert.deepEqual(lons, [179, 181, 182, 179]);
  });
});
