/**
 * KS-A1c (ADR-0050's note *KS-A1c* of 2026-12-24): a receipt nested past the 64 levels attest walks is refused the same
 * way on every engine, and never stops a packet's other items from being judged (AU-3, A7-04).
 *
 * attest names no artifact it will not walk, so there is no receipt to count: `readReceipt` gives null, as for anything
 * that is no receipt. An SD-JWT past the bound is a view that does not count, and says attest's own code.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { PRACTICE_VCT } from "../src/fixtures";
import { buildPacket, checkPacket, type ArtifactPresentation, type PacketEntry } from "../src/packet";
import { readReceipt } from "../src/receipts";
import { ruleRequest } from "../src/rule";
import { AS_OF, DAY, englishCert, hiringWorld, party, T0, type HiringWorld, type Party } from "./world";

/** attest's bound, written out: a test that took it from the source would hold for any number. */
const DEEPEST = 64;
/** Deeper than an engine's own stack goes. */
const ENDLESS = 30_000;
const SHAPES: Readonly<Record<string, (inner: unknown) => unknown>> = { objects: (inner) => ({ a: inner }), lists: (inner) => [inner] };
function nested(levels: number, wrap: (inner: unknown) => unknown): unknown {
  let value: unknown = 1;
  for (let i = 0; i < levels; i++) value = wrap(value);
  return value;
}

let w: HiringWorld;
let copy: Party;
beforeAll(async () => {
  [w, copy] = await Promise.all([hiringWorld(), party()]);
});

describe("a receipt nested past 64 levels", () => {
  test("an artifact at the bound counts, and one level more is no receipt, however deep it goes", async () => {
    for (const [shape, wrap] of Object.entries(SHAPES)) {
      // A member of its own is no part of what the bundle's two parties signed; the bundle itself is the first level.
      const read = (levels: number) => readReceipt({ ref: "r", value: { ...w.projects[0], more: nested(levels - 1, wrap) } }, { nowSec: T0 });
      const at = await read(DEEPEST);
      expect({ shape, counts: at?.counts, problems: at?.problems }).toEqual({ shape, counts: true, problems: [] });
      for (const levels of [DEEPEST + 1, ENDLESS]) expect({ shape, levels, view: (await read(levels)) === null }).toEqual({ shape, levels, view: true });
    }
  });

  test("an SD-JWT past the bound is a view that does not count, and says why", async () => {
    const token = (levels: number, wrap: (inner: unknown) => unknown): Promise<string> =>
      issueSdJwt({
        header: { kid: w.assessor.did },
        claims: { iss: w.assessor.did, iat: T0 - DAY, exp: T0 + DAY, vct: PRACTICE_VCT.languageAssessment, cnf: { jwk: jwkOf(copy.publicKey) }, more: nested(levels - 1, wrap) },
        signer: w.assessor,
      });
    for (const [shape, wrap] of Object.entries(SHAPES)) {
      const read = async (levels: number) => (await readReceipt({ ref: "r", value: await token(levels, wrap) }, { nowSec: T0 }))!;
      const [at, past] = [await read(DEEPEST), await read(DEEPEST + 1)];
      expect({ shape, counts: at.counts, problems: at.problems }).toEqual({ shape, counts: true, problems: [] });
      expect({ shape, counts: past.counts, problems: past.problems, claims: past.claims }).toEqual({ shape, counts: false, problems: ["does not check (MALFORMED_SD_JWT)"], claims: null });
    }
  });
});

describe("a packet with such an item in it", () => {
  test("the item is a problem line wherever it nests, and every other item is judged as it was", async () => {
    const wordKey = await party();
    const request = ruleRequest(w.rule, { nonce: "n-0123456789abcdef", responseUri: "https://door.practice.invalid/answer" });
    const entries: PacketEntry[] = [
      ...w.projects.map((a): PacketEntry => ({ kind: "artifact", queryId: "projects", artifact: a as unknown as Record<string, unknown>, signer: w.doer })),
      { kind: "sd-jwt", queryId: "english", held: await englishCert(w.assessor, copy), signer: copy },
      { kind: "own-word", queryId: "availability_word", fields: { availableFrom: "2026-11-15" }, signer: wordKey },
    ];
    const { vp_token } = await buildPacket({ rule: w.rule, request, entries, iatUnix: T0 });
    const check = (token: unknown) => checkPacket({ rule: w.rule, request, vp_token: token as typeof vp_token, ctx: { trustLists: [w.list] }, asOf: AS_OF });
    const counted = (c: Awaited<ReturnType<typeof check>>): readonly (readonly [string, number])[] => Object.entries(c.byCriterion).map(([id, e]) => [id, e.receipts.length]);
    const whole = await check(vp_token);
    expect(whole.problems).toEqual([]);
    const [first, ...rest] = vp_token.projects as readonly ArtifactPresentation[];
    for (const wrap of Object.values(SHAPES)) {
      for (const levels of [DEEPEST, ENDLESS]) {
        const c = await check({ ...vp_token, projects: [{ ...first!, artifact: { ...first!.artifact, more: nested(levels, wrap) } }, ...rest] });
        expect(c.problems).toEqual([{ queryId: "projects", why: "not a receipt this version reads" }]);
        expect(counted(c)).toEqual(counted(await check({ ...vp_token, projects: rest })));
      }
    }
  });
});
