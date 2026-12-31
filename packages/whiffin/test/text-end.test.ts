/**
 * KS-B2 (ADR-0052's note of 2026-12-26, step 9): a text that ends in half a character has the bytes the Encoding standard
 * gives it, on every runtime. JSON can carry such a text, so a report's genesis label can be one.
 *
 * Each function is asked in a process of its own (`text-end/entry.ts`), since a runtime's own encoder may not answer:
 * Bun's, on Windows, ends the process.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { encodersUnder } from "../../attest/test/helpers/encoders";
import { computeChainSummary } from "../src/report";
import { ASKED, LEDGER } from "./text-end/entry";

function asked(name: string): unknown {
  const r = spawnSync(process.execPath, [join(import.meta.dir, "text-end", "entry.ts"), name], { encoding: "utf8", timeout: 60_000 });
  return r.status === 0 ? (JSON.parse(r.stdout) as unknown) : `no answer: ${r.status}`;
}

test("a chain whose genesis label ends in half a character starts from the bytes of the whole one", async () => {
  const { links } = await computeChainSummary(LEDGER, "abc\ufffd");
  expect(Object.fromEntries(Object.keys(ASKED).map((name) => [name, asked(name)]))).toEqual({ "a chain's genesis label": links.map((l) => [l.prevHashHex, l.rowHashHex]) });
}, 120_000);

describe("the source", () => {
  test("makes no encoder of its own: every text becomes bytes through identity-core's `encodeUtf8`", () => {
    expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
