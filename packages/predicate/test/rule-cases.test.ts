/**
 * The conformance cases for a rule that counts receipts (`specs/tck/rule@1/cases.json`; `specs/rule.md` §2.1, §4.1 and
 * §7), read by predicate: which rules are taken, and what counts as one receipt under those that are.
 *
 * Each was written once by `make-cases.mjs`, beside them, which uses Node's built-ins and none of our packages, and
 * which threw its keys away.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { DsseEnvelope } from "@kashscript/attest";
import { checklist } from "../src/checklist";
import { readRule, RuleError } from "../src/rule";

type Case =
  | { readonly kind: "rule"; readonly name: string; readonly ok: boolean; readonly refusals: readonly string[]; readonly rule: DsseEnvelope }
  | { readonly kind: "count"; readonly name: string; readonly under: string; readonly receipts: readonly string[]; readonly answered: Readonly<Record<string, boolean>> };
const { asOf, cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "specs", "tck", "rule@1", "cases.json"), "utf8")) as { readonly asOf: string; readonly cases: readonly Case[] };
const rules = cases.filter((c) => c.kind === "rule");
const counts = cases.filter((c) => c.kind === "count");

describe("a rule that counts receipts is taken or refused as the specification says", () => {
  for (const { name, ok, refusals, rule } of rules) {
    test(name, async () => {
      const answer = await readRule(rule).then(
        () => ({ ok: true, refusals: [] as string[] }),
        (err: unknown) => {
          if (!(err instanceof RuleError) || err.code !== "RULE_INVALID") throw err;
          return { ok: false, refusals: [...new Set((err.refusals ?? []).map((r) => r.code as string))].sort() };
        },
      );
      expect(answer).toEqual({ ok, refusals: [...refusals] });
    });
  }
});

describe("what counts as one receipt", () => {
  for (const { name, under, receipts, answered } of counts) {
    test(name, async () => {
      const rule = await readRule(rules.find((r) => r.name === under)!.rule);
      const { rows } = await checklist(rule, receipts.map((value, i) => ({ ref: `r${i}`, value })), { asOf });
      expect(Object.fromEntries(rows.map((r) => [r.criterion, r.state === "answered"]))).toEqual({ ...answered });
    });
  }
});

test("no case holds key material: the file, every rule and every part of every receipt are read as text", () => {
  expect({ rules: rules.length, counts: counts.length }).toEqual({ rules: 13, counts: 12 });
  const parts = [
    ...rules.map((r) => Buffer.from(r.rule.payload, "base64").toString("utf8")),
    ...counts.flatMap((c) => c.receipts.flatMap((token) => token.split(/[.~]/).map((part) => Buffer.from(part, "base64url").toString("utf8")))),
  ];
  expect(parts.filter((part) => part.includes('"cnf"')).length).toBeGreaterThan(0);
  for (const text of [JSON.stringify(cases), ...parts]) expect(text).not.toMatch(/private|secret|"d"\s*:|pkcs8|seed/i);
});
