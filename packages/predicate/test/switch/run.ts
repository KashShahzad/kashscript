/**
 * KS-B1 — predicate's rule cases (`specs/tck/rule@1`), its conditions' cases (`../tck`, extracted from the DMN TCK) and
 * the decision's shape (`specs/attestation/tck/kash.decision@1.2.0`), run through this package's own functions as its
 * case tests run them, with each answer kept whole. `switch.test.ts` bundles this file both ways.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { validate } from "@kashscript/lexicons/schema";
import { answers, plain } from "../../../attest/test/switch/compare";
import { checklist } from "../../src/checklist";
import { KASH_DECISION_1_2_BODY_SCHEMA, KASH_DECISION_BODY_SCHEMA } from "../../src/decision";
import { readRule } from "../../src/rule";
import { loadTck, runCase } from "../tck/run";

/** A case file's members are read as each kind's own test reads them; nothing here judges them. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Loose = any;

export async function run(specs: string): Promise<Record<string, unknown>> {
  const read = (...p: string[]): Loose => JSON.parse(readFileSync(join(specs, ...p, "cases.json"), "utf8"));
  const { all, keep } = answers();

  const { asOf, cases } = read("tck", "rule@1");
  const rules = (cases as Loose[]).filter((c) => c.kind === "rule");
  for (const c of rules) await keep(`rule@1 · ${c.name}`, () => readRule(c.rule));
  for (const c of (cases as Loose[]).filter((x) => x.kind === "count")) {
    await keep(`rule@1 · ${c.name}`, async () => {
      const rule = await readRule(rules.find((r) => r.name === c.under).rule);
      return checklist(rule, (c.receipts as string[]).map((value, i) => ({ ref: `r${i}`, value })), { asOf });
    });
  }

  // A condition that does not parse is a refusal that carries the parser's own words, which is what a release drops.
  for (const [i, c] of loadTck().cases.entries()) {
    await keep(`feel · ${i} ${c.folder} ${c.id}`, () => {
      const verdict = runCase(c);
      return verdict.kind === "refused" ? { kind: verdict.kind, why: plain(verdict.why) } : { kind: verdict.kind };
    });
  }

  for (const c of read("attestation", "tck", "kash.decision@1.2.0").cases) {
    await keep(`kash.decision@1.2.0 · ${c.name}`, () => ({ "1.1.0": validate(KASH_DECISION_BODY_SCHEMA, c.body), "1.2.0": validate(KASH_DECISION_1_2_BODY_SCHEMA, c.body) }));
  }
  return all;
}
