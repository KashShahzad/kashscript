// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// `kash verify` is attest's verifier, and a pack's install checks each approved record with attest's `verifyCountersignBundle`;
// both count only keys somebody is shown to hold. WS-7's three kinds of file (made once, in attest's test/ks-h1/fixtures).

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyCountersignBundle, type CountersignBundle } from "@kashscript/attest";
import { mustCheck } from "../../src/pack";
import { bunSrc, buildBundles, nodeDist } from "../helpers";
import { key, recordAs } from "../../../attest/test/helpers/audit-export";

const FIX = join(import.meta.dir, "..", "..", "..", "attest", "test", "ks-h1", "fixtures");
type Expected = { must: "no" | "both"; ghosts: string[] };
const EXPECTED = JSON.parse(readFileSync(join(FIX, "expected.json"), "utf8")) as Record<string, Expected>;
const file = (name: string): string => join(FIX, `${name}.json`);
const REFUSED = Object.keys(EXPECTED).filter((n) => EXPECTED[n]!.must === "no");

beforeAll(() => buildBundles(), 180_000);

for (const [label, run] of [["bun-src", bunSrc], ["node-dist", nodeDist]] as const) {
  describe(`KS-H1 · kash verify — ${label}`, () => {
    for (const name of REFUSED) {
      it(`${name}: exit 1, one key counted`, () => {
        const r = run(["verify", file(name)]);
        expect(r.status).toBe(1);
        expect(r.stdout).toContain("signatures on it   : 1 distinct key(s) over the same bytes");
        expect(r.stdout).toContain("RESULT: FAIL");
      }, 120_000);
    }
    it("two-parties-and-keys-nobody-holds: exit 0, two keys counted", () => {
      const r = run(["verify", file("two-parties-and-keys-nobody-holds")]);
      expect(r.status).toBe(0);
      expect(r.stdout).toContain("signatures on it   : 2 distinct key(s) over the same bytes");
    }, 120_000);
  });
}

describe("KS-H1 · a pack's install", () => {
  it("gates both approved records on attest's verdict — ok and a two-signature proof", () => {
    const src = readFileSync(join(import.meta.dir, "..", "..", "src", "pack.ts"), "utf8");
    // One gate since KS-B3, and both records go through it.
    const gates = src.match(/const verdict = await verifyCountersignBundle\(bundle\);\s*stopIfNotJudged\(verdict\.reason\);\s*if \(!verdict\.ok \|\| !verdict\.twoSignatureProof\) \{\s*throw new KashCliError/g) ?? [];
    expect(gates).toHaveLength(1);
    expect(src.match(/\bverifyCountersignBundle\(/g) ?? []).toHaveLength(1);
    expect(src.match(/\bawait mustCheck\((?:bundle|weekBundle), /g) ?? []).toHaveLength(2);
    expect(src).toMatch(/import {[^}]*\bverifyCountersignBundle\b[^}]*} from "@kashscript\/attest";/);
  });

  it("and that verdict refuses the two made to look signed by two, and so does the gate", async () => {
    expect(REFUSED).toHaveLength(2);
    for (const name of REFUSED) {
      const bundle = JSON.parse(readFileSync(file(name), "utf8")) as CountersignBundle;
      const verdict = await verifyCountersignBundle(bundle);
      expect(!verdict.ok || !verdict.twoSignatureProof).toBe(true);
      await expect(mustCheck(bundle, "the approved record")).rejects.toThrow("Offline verification of the approved record failed: ");
    }
  });
});

// WS-7's F4 (Indorania, 2026-12-04), ruled into KS-H1: an audit export that lists somebody's did:kash beside another key is
// refused by the checker kash carries, and nobody is named as its signer (attest's test/ks-h1/misnamed.test.ts).
describe("KS-H1 · kash verify — a did:kash listed beside another key", () => {
  let dir = "";
  let misnamed = "";
  let somebodyDid = "";
  beforeAll(async () => {
    const [somebody, forger] = await Promise.all([key(), key()]);
    somebodyDid = somebody.did;
    dir = mkdtempSync(join(tmpdir(), "kash-misnamed-"));
    misnamed = join(dir, "misnamed.json");
    writeFileSync(misnamed, JSON.stringify(await recordAs({ name: somebody.did, by: forger })));
  });
  afterAll(() => {
    if (dir !== "") rmSync(dir, { recursive: true, force: true });
  });

  for (const [label, run] of [["bun-src", bunSrc], ["node-dist", nodeDist]] as const) {
    it(`${label}: exit 1, SIGNER_MISNAMED, named as nobody`, () => {
      const r = run(["verify", misnamed]);
      expect(r.status).toBe(1);
      expect(r.stdout).toContain("reason             : SIGNER_MISNAMED");
      expect(r.stdout).toContain("RESULT: FAIL");
      expect(r.stdout).not.toContain(somebodyDid);
    }, 120_000);
  }
});
