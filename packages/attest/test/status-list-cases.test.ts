/**
 * The conformance cases for reading a status list (`specs/tck/status-list@1/cases.json`; `specs/holder-contract.md` §4),
 * read by attest: how long a list may be, and how its `encodedList` is written.
 *
 * Each was written once by `make-cases.mjs`, beside them, which uses Node's built-ins and none of attest's code, and
 * which threw its key away.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hexToBytes } from "../src/chain";
import type { DsseEnvelope } from "../src/dsse";
import { STATUS_LIST_MAX_ENTRIES, STATUS_LIST_MIN_ENTRIES, makeKeyResolver, verifyStatusList } from "../src/holder";

interface Cases {
  readonly at: number;
  readonly keys: Readonly<Record<string, string>>;
  readonly cases: readonly { readonly name: string; readonly ok: boolean; readonly reason: string | null; readonly entries: number | null; readonly list: DsseEnvelope }[];
}
const { at, keys, cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "specs", "tck", "status-list@1", "cases.json"), "utf8")) as Cases;
const resolveKey = makeKeyResolver(new Map(), new Map(Object.entries(keys).map(([id, hex]) => [id, hexToBytes(hex)])));

describe("each list is taken or refused as the specification says, and refused with attest's own code", () => {
  for (const { name, ok, reason, entries, list } of cases) {
    test(name, async () => {
      const r = await verifyStatusList(list, { resolveKey, nowSec: at });
      expect({ ok: r.ok, reason: r.reason, entries: r.ok ? r.entries : null }).toEqual({ ok, reason: reason as typeof r.reason, entries });
    });
  }
});

test("the cases stand at this reader's two bounds, and hold no key material", () => {
  expect(cases.length).toBe(13);
  expect(cases.flatMap((c) => c.entries ?? []).sort((a, b) => a - b)).toEqual([STATUS_LIST_MIN_ENTRIES, STATUS_LIST_MIN_ENTRIES, STATUS_LIST_MAX_ENTRIES]);
  for (const text of [JSON.stringify({ keys, cases }), ...cases.map((c) => Buffer.from(c.list.payload, "base64").toString("utf8"))]) expect(text).not.toMatch(/private|secret|"d"\s*:|pkcs8|seed/i);
});
