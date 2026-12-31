/**
 * What this runtime cannot do is said of the runtime (KS-B3). A manifest checked in a moment without memory, or on a
 * runtime that cannot run its publisher's algorithm, was not judged: a good manifest is never told that it holds no JSON
 * or that a condition of its is wrong, and a condition is never answered with null, which is never met, for want of room.
 */
import { describe, expect, test } from "bun:test";
import { join } from "node:path";

import { deriveDid, generateKeyPair } from "@kashscript/identity-core";

import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches.ts";
import { saidLacking } from "../../attest/test/helpers/no-algorithm.ts";
import { untrueOf } from "../../attest/test/helpers/no-room.ts";
import { fixtureWords, UPKEEP_SAMPLE } from "../fixtures/index.ts";
import { checkCondition, checkSignedManifest, evaluateCondition, type FeelValue, fromFeel, fromJson, heldInForce, type Manifest, NONE_IN_FORCE, scopeOf, signManifest, toFeel, wordsDocsOf, wordsHashesOf } from "../src/index.ts";

/** A sample whose views carry conditions, signed by a key made here, and what a host hands the check with it. */
async function signedSample() {
  const key = await generateKeyPair();
  const did = deriveDid(key.publicKey);
  const docs = wordsDocsOf(fixtureWords(UPKEEP_SAMPLE));
  const manifest = { ...UPKEEP_SAMPLE, publisher: did, words: await wordsHashesOf(docs) } as Manifest;
  const envelope = await signManifest(manifest, { keyid: did, privateKey: key.privateKey, publicKey: key.publicKey });
  return () => checkSignedManifest(envelope, { words: docs, trusted: [did], inForce: NONE_IN_FORCE });
}

const machine = UPKEEP_SAMPLE.objects.machine!;
const DUE = "dueBy != null and dueBy <= asOf";

describe("a moment without memory", () => {
  test("says nothing of a signed manifest, of any part of it", async () => {
    const check = await signedSample();
    expect((await check()).ok).toBe(true);
    expect(await untrueOf({ checkSignedManifest: check })).toEqual({});
  }, 120_000);

  test("says nothing of a condition, and gives it no answer", async () => {
    const vars = { dueBy: fromJson("2026-12-20T00:00:00Z", "date and time"), asOf: fromJson("2026-12-26T00:00:00Z", "date and time") };
    expect([checkCondition(DUE, scopeOf(machine)).ok, evaluateCondition(DUE, vars)]).toEqual([true, true]);
    expect(await untrueOf({ checkCondition: () => checkCondition(DUE, scopeOf(machine)), evaluateCondition: () => evaluateCondition(DUE, vars) })).toEqual({});
  });

  test("gives a field no value for it, on its way into a condition or out of one", () => {
    const short = { get: (): never => { throw new RangeError("Out of memory"); } };
    expect(() => toFeel({ type: "rule" }, Object.defineProperty({}, "id", short))).toThrow(new RangeError("Out of memory"));
    expect(() => fromFeel(Object.defineProperty({ kind: "date" }, "year", short) as FeelValue)).toThrow(new RangeError("Out of memory"));
    // What is wrong with the value itself is still no value.
    expect([toFeel({ type: "rule" }, "no rule"), fromFeel({ kind: "days and time duration", nanos: 1 } as unknown as FeelValue)]).toEqual([null, null]);
  });

  test("a host's own table is not called malformed for it", () => {
    const table = { classes: new Proxy({}, { ownKeys: () => { throw new RangeError("Out of memory"); } }), confirmed: [] };
    expect(() => heldInForce(table)).toThrow(new RangeError("Out of memory"));
    expect(() => heldInForce(undefined)).toThrow(TypeError);
  });
});

describe("an algorithm the runtime does not have", () => {
  test("says nothing of a signed manifest", async () => {
    const check = await signedSample();
    expect(await saidLacking("Ed25519", async () => (await check()).ok)).toBe("ALG_UNAVAILABLE");
    expect(await saidLacking("P-256", async () => (await check()).ok)).toBe(true);
  });
});

describe("the source", () => {
  test("no `catch` takes what the runtime cannot do for a fault of what it reads", () => {
    const src = join(import.meta.dir, "..", "src");
    expect(untoldUnder(src)).toEqual([]);
    expect(untoldOfAnAlgorithmUnder(src)).toEqual([]);
  });
});
