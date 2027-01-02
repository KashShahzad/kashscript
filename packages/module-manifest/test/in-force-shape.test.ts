/**
 * The acts in force held to their shape (OS-11t; specs/module-manifest.md §7.3). Every check that takes the table holds it
 * to what `readInForce` reads: a missing table, and any table `readInForce` would refuse, throws the one TypeError before
 * anything is read. Never read as nothing in force: a `Map` of classes read as empty would let a manifest lower an act
 * the host pinned.
 */
import { describe, expect, test } from "bun:test";

import type { DsseEnvelope } from "@kashscript/attest/dsse";

import { fixtureWords, STOCK_SAMPLE } from "../fixtures/index.ts";
import { checkSignedManifest, heldClass, heldConfirm, type InForce, lintManifest, NONE_IN_FORCE, readInForce, wordKeysOf } from "../src/index.ts";

const MISSING = "The acts in force are the checker's own input: pass NONE_IN_FORCE when there are none.";

/** Each a table `readInForce` refuses, as a caller might hand one over in code. */
const MALFORMED: ReadonlyArray<readonly [string, unknown]> = [
  ["no table", undefined],
  ["null", null],
  ["the table a Map", new Map([["classes", {}], ["confirmed", []]])],
  ["classes a Map", { classes: new Map([["stock.move", "binds"]]), confirmed: [] }],
  ["confirmed a Set", { classes: {}, confirmed: new Set(["stock.move"]) }],
  ["a class outside the six", { classes: { "stock.move": "huge" }, confirmed: [] }],
  ["an act that is not a string", { classes: {}, confirmed: [7] }],
];

const [actName, act] = Object.entries(STOCK_SAMPLE.acts)[0]!;
const aboutOf = (kind: string) => STOCK_SAMPLE.objects[kind]?.about;
const lookup = { aboutOf, madeByOf: (kind: string, state: string) => STOCK_SAMPLE.objects[kind]?.madeBy?.[state] };
const JUNK_ENVELOPE = { payloadType: "junk", payload: "", signatures: [] } as unknown as DsseEnvelope;

/** Runs `run` on each malformed table and says what each threw: the one TypeError, or what else happened. */
async function verdicts(run: (inForce: InForce) => unknown): Promise<string[]> {
  const out: string[] = [];
  for (const [name, table] of MALFORMED) {
    try {
      await run(table as InForce);
      out.push(`${name}: no throw`);
    } catch (e) {
      out.push(e instanceof TypeError && e.message === MISSING ? `${name}: refused` : `${name}: ${String(e)}`);
    }
  }
  return out;
}
const allRefused = MALFORMED.map(([name]) => `${name}: refused`);

describe("every check that takes the acts in force holds them to readInForce's shape", () => {
  test("each malformed table is one readInForce refuses", () => {
    for (const [, table] of MALFORMED) expect(() => readInForce(table)).toThrow();
  });
  test("lintManifest", async () => {
    expect(await verdicts((inForce) => lintManifest(STOCK_SAMPLE, { words: fixtureWords(STOCK_SAMPLE), inForce }))).toEqual(allRefused);
  });
  test("checkSignedManifest", async () => {
    expect(await verdicts((inForce) => checkSignedManifest(JUNK_ENVELOPE, { words: {} as never, trusted: [], inForce }))).toEqual(allRefused);
  });
  test("wordKeysOf", async () => {
    expect(await verdicts((inForce) => wordKeysOf(STOCK_SAMPLE, [], inForce))).toEqual(allRefused);
  });
  test("heldClass", async () => {
    expect(await verdicts((inForce) => heldClass(actName, act, aboutOf, inForce))).toEqual(allRefused);
  });
  test("heldConfirm", async () => {
    expect(await verdicts((inForce) => heldConfirm(actName, act, lookup, inForce))).toEqual(allRefused);
  });
  test("a table of the right shape is read as before", () => {
    const pinned: InForce = { classes: { [actName]: "about-a-person" }, confirmed: [actName] };
    expect(heldClass(actName, act, aboutOf, pinned)).toBe("about-a-person");
    expect(heldConfirm(actName, act, lookup, pinned)).toBe(true);
    expect(heldClass(actName, act, aboutOf, NONE_IN_FORCE)).toBe(heldClass(actName, act, aboutOf, { classes: Object.create(null), confirmed: [] }));
    expect(lintManifest(STOCK_SAMPLE, { words: fixtureWords(STOCK_SAMPLE), inForce: NONE_IN_FORCE })).toEqual([]);
  });
});

/* RW-46: an outside developer's first call, without the words. */
test("lintManifest without its words says what to pass", () => {
  const WORDS = "lintManifest reads the manifest's own words: pass { words: wordsTableOf(docs).words, inForce }.";
  for (const input of [undefined, null, {}, { inForce: NONE_IN_FORCE }, { inForce: NONE_IN_FORCE, words: null }]) {
    expect(() => lintManifest(STOCK_SAMPLE, input as never)).toThrow(new TypeError(WORDS));
  }
  expect(lintManifest(STOCK_SAMPLE, { words: fixtureWords(STOCK_SAMPLE), inForce: NONE_IN_FORCE })).toEqual([]);
});
