/** One check a process, asked by `../text-end.test.ts`: a rule's condition that ends in half a character. It prints what the reader says, as JSON. */

import { checkFeel } from "../../src/feel";
import { hiringRule } from "../../src/fixtures";
import { validateRule, type RuleBody } from "../../src/rule";

const HALF = "\ud800";
const AUTHOR = "did:kash:Fo2oRa6tb9NTaQGtiHDjHAR7n6cNZMuCQqeFUkzQDgZ5";

export const ASKED: Readonly<Record<string, () => unknown>> = {
  "a condition": () => {
    const r = checkFeel(`count(receipts) >= 1${HALF}`, {});
    return { ok: r.ok, problems: r.problems.length };
  },
  "a published rule's condition": () => {
    const rule = structuredClone(hiringRule({ author: AUTHOR, predicateIssuer: AUTHOR, assessorList: `${AUTHOR}#assessors` })) as unknown as { criteria: { condition?: { feel: string } }[] };
    const condition = rule.criteria.find((c) => c.condition !== undefined)!.condition!;
    condition.feel = `${condition.feel}${HALF}`;
    const r = validateRule(rule as unknown as RuleBody);
    return { ok: r.ok, codes: [...new Set(r.refusals.map((f) => f.code))] };
  },
};

if (import.meta.main) console.log(JSON.stringify(await ASKED[process.argv[2]!]!()));
