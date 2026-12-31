// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// A desk reads receipts through attest, so it counts what attest counts: only keys somebody is shown to hold. WS-7's three
// kinds of file (made once, in attest's test/ks-h1/fixtures) — two made to look signed by two, one signed by two with keys
// nobody holds written beside them.

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { readReceipts } from "../../src/receipts";

const FIX = join(import.meta.dir, "..", "..", "..", "attest", "test", "ks-h1", "fixtures");
type Expected = { must: "no" | "both"; requester: string; signed: string[]; ghosts: string[]; countersigner: string | null };
const EXPECTED = JSON.parse(readFileSync(join(FIX, "expected.json"), "utf8")) as Record<string, Expected>;
const fixture = (name: string): unknown => JSON.parse(readFileSync(join(FIX, `${name}.json`), "utf8"));
const NOW = Math.floor(Date.UTC(2026, 8, 26, 13) / 1000);

describe("KS-H1 · a desk counts a receipt only when two holders signed it", () => {
  it("the two made to look signed by two do not count, and are not countersigned", async () => {
    const names = Object.keys(EXPECTED).filter((n) => EXPECTED[n]!.must === "no");
    expect(names).toHaveLength(2);
    const views = await readReceipts(names.map((n) => ({ ref: n, value: fixture(n) })), { nowSec: NOW });
    expect(views).toHaveLength(2);
    for (const v of views) {
      expect(v.counts).toBe(false);
      expect(v.attestation).not.toBe("countersigned");
      expect(v.problems.join(" ")).toContain("does not check");
    }
  });

  it("the one two parties signed counts as countersigned, by its one countersigner", async () => {
    const name = "two-parties-and-keys-nobody-holds";
    const [v] = await readReceipts([{ ref: name, value: fixture(name) }], { nowSec: NOW });
    expect(v!.attestation).toBe("countersigned");
    expect(v!.counts).toBe(true);
    expect(v!.countersigners).toEqual([EXPECTED[name]!.countersigner!]);
    for (const g of EXPECTED[name]!.ghosts) expect(v!.countersigners).not.toContain(g);
  });
});
