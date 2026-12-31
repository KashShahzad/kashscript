/**
 * KS-A1d (ADR-0050's note *KS-A1d* of 2026-12-24): a condition that ends in half a character is one that does not parse,
 * on every runtime. Each check runs in a process of its own (`text-end/entry.ts`), as `packages/attest/test/text-end.test.ts`
 * says and why.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { encodersUnder } from "../../attest/test/helpers/encoders";
import { ASKED } from "./text-end/entry";

function asked(name: string): unknown {
  const r = spawnSync(process.execPath, [join(import.meta.dir, "text-end", "entry.ts"), name], { encoding: "utf8", timeout: 60_000 });
  if (r.status !== 0) return `no answer: ${r.status}`;
  return JSON.parse(r.stdout) as unknown;
}

test("a rule's condition that ends in half a character does not parse, and the rule is refused for it", () => {
  expect(Object.fromEntries(Object.keys(ASKED).map((name) => [name, asked(name)]))).toEqual({
    "a condition": { ok: false, problems: 1 },
    "a published rule's condition": { ok: false, codes: ["FEEL_OUTSIDE_SUBSET"] },
  });
}, 120_000);

describe("the source (KS-B2, step 9)", () => {
  test("makes no encoder of its own: every text becomes bytes through identity-core's `encodeUtf8`", () => {
    expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
