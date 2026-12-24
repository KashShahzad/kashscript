/**
 * The conformance cases for reading an SD-JWT VC (`specs/tck/presentation@1/cases.json`; `specs/presentation.md` §3,
 * §3.1 and §3.2), read by attest: how deep a token may nest, a digest named twice, the claims never disclosed, a member
 * of a header that is no text, and a part written in another spelling than its own.
 *
 * Each was written once by `make-cases.mjs`, beside them, which uses Node's built-ins and none of attest's code, and
 * which threw its keys away.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hexToBytes } from "../src/chain";
import { makeKeyResolver } from "../src/holder";
import { verifySdJwt } from "../src/sd-jwt";

interface Cases {
  readonly at: number;
  readonly audience: string;
  readonly nonce: string;
  readonly keys: Readonly<Record<string, string>>;
  readonly cases: readonly { readonly name: string; readonly presented: boolean; readonly ok: boolean; readonly reason: string | null; readonly token: string }[];
}
const { at, audience, nonce, keys, cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "specs", "tck", "presentation@1", "cases.json"), "utf8")) as Cases;
const resolveKey = makeKeyResolver(new Map(), new Map(Object.entries(keys).map(([id, hex]) => [id, hexToBytes(hex)])));

describe("each case is taken or refused as the specification says, and refused with attest's own code", () => {
  for (const { name, presented, ok, reason, token } of cases) {
    test(name, async () => {
      const options = { resolveKey, nowSec: at };
      const r = await verifySdJwt(token, presented ? { ...options, requireKeyBinding: true, audience, nonce } : { ...options, requireKeyBinding: false });
      expect({ ok: r.ok, reason: r.reason }).toEqual({ ok, reason: reason as typeof r.reason });
    });
  }
});

test("no case holds key material: the file and every part of every token are read as text", () => {
  expect(cases.length).toBe(102);
  const parts = cases.flatMap(({ token }) => token.split(/[.~]/).map((part) => Buffer.from(part, "base64url").toString("utf8")));
  expect(parts.filter((part) => part.includes('"cnf"')).length).toBeGreaterThan(0);
  for (const text of [JSON.stringify({ keys, cases }), ...parts]) expect(text).not.toMatch(/private|secret|"d"\s*:|pkcs8|seed/i);
});
