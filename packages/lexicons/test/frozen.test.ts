/**
 * A published lexicon version never changes. The tests beside this one validate bodies by id, and the registry
 * answers an older id with the newest version of its major, so they cannot see an older shape move. This one
 * holds each version's own shape to a hash (PD-3's review, 2026-11-29).
 *
 * The hashes of every version but `kash.rule@1.4.0` were taken from the published `@kashscript/lexicons`
 * 0.8.0-alpha.0. A new version adds its line. A changed line is a changed published version: don't.
 */

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { PUBLIC_RECORD_LEXICONS } from "../src/extensions/public";

const SHAPES: Readonly<Record<string, string>> = {
  "kash.rule@1.0.0": "5c8f3d034c6000e3225020cea35dd1be59fd48eeb3767986ae2d2494eb018f17",
  "kash.rule@1.1.0": "7a3da0612a92d26dd7997d45c7ab8378481c11800bf2ac46b1244f05196f95e0",
  "kash.rule@1.2.0": "c7347d655c08e190688180b6869b6dbea4b519f51ebba6d8e551394366d8444a",
  "kash.rule@1.3.0": "c7347d655c08e190688180b6869b6dbea4b519f51ebba6d8e551394366d8444a",
  "kash.rule@1.4.0": "191a50dea14b94ba852bf1efb2b051a7dd131008e119c5ce30d6d16cd9f0fa3a",
  "kash.rule@1.5.0": "b3642779f385db566551c9ea3daced2df5d8bde3e114351e94cd3f0189222b2b",
  "kash.adoption@1.0.0": "55ca322946073d3fb2df327b67cd2c9a1dffac49505d9d6cd81b956aab34ac01",
  "kash.adoption@1.1.0": "55ca322946073d3fb2df327b67cd2c9a1dffac49505d9d6cd81b956aab34ac01",
  "kash.place@1.0.0": "08f17cd1af43b32dd286967dab1cbc91c0ab4e3edbb413a2a72fd394a2687857",
  "kash.place@1.1.0": "08f17cd1af43b32dd286967dab1cbc91c0ab4e3edbb413a2a72fd394a2687857",
  "kash.place.pointer@1.0.0": "dd8d3579f44f9050e9bb274ed150ecc07adffb00ea2207f1227ea8135c3cb8fc",
  "kash.place.pointer@1.1.0": "dd8d3579f44f9050e9bb274ed150ecc07adffb00ea2207f1227ea8135c3cb8fc",
  "kash.listing@1.0.0": "90da6af8abf2d5b381d4c1ce127587a8689c8c236f88b988dcdb6eb934920b4a",
  "kash.listing@1.1.0": "90da6af8abf2d5b381d4c1ce127587a8689c8c236f88b988dcdb6eb934920b4a",
  "kash.guide@1.0.0": "6f9a84af2cb3e6edbce1b1a125e35a6dcadf795b9c39c33d1ee2da61d2c60b50",
  "kash.guide@1.1.0": "6f9a84af2cb3e6edbce1b1a125e35a6dcadf795b9c39c33d1ee2da61d2c60b50",
  "kash.trust-list@1.0.0": "219bb33497cbf16d772cf07b274c05b8158034366540e604602920dd9ca2e6ef",
  "kash.trust-list@1.1.0": "219bb33497cbf16d772cf07b274c05b8158034366540e604602920dd9ca2e6ef",
  "kash.status-list@1.0.0": "2dace4b810bdaecb4478ca4595666a57ce264d960bd239d6cd7e0af405ef1ccf",
  "kash.status-list@1.1.0": "da2c5132ad78404271ddc3590041764678d0b4912d506de5f4002fc90560ba9a",
};

/** The shape as written, a pattern by its source and flags (JSON alone would drop it). */
const shapeHash = (schema: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(schema, (_key, v: unknown) => (v instanceof RegExp ? { re: v.source, flags: v.flags } : v)))
    .digest("hex");

describe("every public record version keeps the shape it was published with", () => {
  test("exactly these versions are registered, each once", () => {
    expect(PUBLIC_RECORD_LEXICONS.map((d) => d.id).sort()).toEqual(Object.keys(SHAPES).sort());
  });
  for (const d of PUBLIC_RECORD_LEXICONS) {
    test(`${d.id}: its shape, and its id says its kind and version`, () => {
      expect(shapeHash(d.bodySchema)).toBe(SHAPES[d.id]!);
      expect(d.id).toBe(`${d.nsid}@${d.semver.major}.${d.semver.minor}.${d.semver.patch}`);
    });
  }
});
