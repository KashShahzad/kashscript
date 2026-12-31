/**
 * KS-B2 (ADR-0052's note of 2026-12-26 in the kernel, step 9): a text that ends in half a character has the bytes the
 * Encoding standard gives it, on every runtime. JSON can carry such a text, so a stranger can send one.
 *
 * Each function is asked in a process of its own (`text-end/entry.ts`), since a runtime's own encoder may not answer:
 * Bun's, on Windows, ends the process.
 */
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { encodersUnder } from "../../attest/test/helpers/encoders.ts";
import { sha256Hex } from "../src/index.ts";
import { ASKED } from "./text-end/entry.ts";

function asked(name: string): unknown {
  const r = spawnSync(process.execPath, [join(import.meta.dir, "text-end", "entry.ts"), name], { encoding: "utf8", timeout: 60_000 });
  return r.status === 0 ? (JSON.parse(r.stdout) as unknown) : `no answer: ${r.status}`;
}

test("a text that ends in half a character is read by the bytes of the whole one", async () => {
  const said: Readonly<Record<keyof typeof ASKED, unknown>> = {
    "a text's bytes": "616263efbfbd",
    "a text's hash": await sha256Hex("abc\ufffd"),
    // Canonical JSON writes the half as an escape, so its bytes never held one.
    "a body's hash": await sha256Hex('{"a":"abc\\ud800"}'),
    "the address a passkey belongs to": "PASSKEY_RP",
  };
  expect(Object.fromEntries(Object.keys(ASKED).map((name) => [name, asked(name)]))).toEqual({ ...said });
}, 120_000);

describe("the source", () => {
  test("makes no encoder of its own: every text becomes bytes through identity-core's `encodeUtf8`", () => {
    expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
