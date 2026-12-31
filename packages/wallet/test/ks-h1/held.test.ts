// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// The wallet draws "signed by both" only from attest's report, so it follows what attest counts: only keys somebody is shown
// to hold. WS-7's three kinds of file (made once, in attest's test/ks-h1/fixtures).

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { makeKeyResolver } from "@kashscript/attest/holder";
import { hardFailures, probeArtifact } from "../../src/records";
import { practiceWorld } from "../helpers";

const FIX = join(import.meta.dir, "..", "..", "..", "attest", "test", "ks-h1", "fixtures");
type Expected = { must: "no" | "both"; requester: string; signed: string[]; ghosts: string[]; countersigner: string | null };
const EXPECTED = JSON.parse(readFileSync(join(FIX, "expected.json"), "utf8")) as Record<string, Expected>;
const fixture = (name: string): unknown => JSON.parse(readFileSync(join(FIX, `${name}.json`), "utf8"));
const NOW = Math.floor(Date.UTC(2026, 8, 26, 13) / 1000);
const ctx = () => ({ resolveKey: makeKeyResolver(new Map(), new Map()), trustLists: [], statusLists: [], revocations: [], nowSec: NOW, exportedAtUnix: null });

describe("KS-H1 · the wallet's checker", () => {
  for (const name of Object.keys(EXPECTED)) {
    it(`${name}: ${EXPECTED[name]!.must === "no" ? "doesn't match, never signed by both" : "signed by both"}`, async () => {
      const { wallet } = await practiceWorld(`ks-h1-${name}`);
      const r = await wallet.check(fixture(name));
      if (EXPECTED[name]!.must === "no") {
        expect(r.state).toBe("doesnt-match");
        expect(r.report.attestation).not.toBe("countersigned");
      } else {
        expect(r.state).toBe("signed-by-both");
        for (const g of EXPECTED[name]!.ghosts) expect(r.report.keySources.map((k) => k.keyid)).not.toContain(g);
      }
    });
  }
});

describe("KS-H1 · keeping a record", () => {
  it("the two made to look signed by two fail attest's probe, so the wallet refuses to keep them", async () => {
    for (const name of Object.keys(EXPECTED).filter((n) => EXPECTED[n]!.must === "no")) {
      const probe = await probeArtifact({ kind: "countersign-bundle", value: fixture(name) } as never, ctx());
      expect(hardFailures(probe).length).toBeGreaterThan(0);
      expect(probe.attestation).not.toBe("countersigned");
    }
  });
});
