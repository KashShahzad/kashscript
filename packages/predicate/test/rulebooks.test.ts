/**
 * Every rulebook in `docs/rulebooks/` (ecosystem decision 87(b): open data, CC BY 4.0), read here as
 * content, never exported. Each version has its own folder, `<rule>/v<n>/` or `<set>/<rule>/v<n>/`, and
 * its `rule.json`:
 * - passes the floor: `validateRule` refuses nothing;
 * - names its own version, the folder's `n`, and its own slug, the folder above: its id ends `/rule/<rule>`;
 * - has a `rule.md` beside it, saying in plain words what it decides.
 *
 * Where a signed copy, `rule.dsse.json`, sits beside it, the copy must read back offline under the rule's
 * own author and carry exactly this rule.
 *
 * A published rule is read for ever. A change to the format that stops one of these reading fails here.
 */

import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import type { RuleBody1_1 as RuleBody } from "@kashscript/lexicons/extensions/door";
import { readRule, ruleHash, validateRule } from "../src/rule";

const ROOT = join(import.meta.dir, "..", "..", "..", "docs", "rulebooks");

interface Version {
  readonly dir: string;
  readonly slug: string;
  readonly n: number;
}

/** Every folder named `v<n>` that holds a `rule.json`, at any depth below `dir`. */
function versions(dir: string): Version[] {
  const out: Version[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const abs = join(dir, e.name);
    const m = /^v(\d+)$/.exec(e.name);
    if (m && existsSync(join(abs, "rule.json"))) out.push({ dir: abs, slug: basename(dir), n: Number(m[1]) });
    else out.push(...versions(abs));
  }
  return out;
}

const found = versions(ROOT);

describe("the rulebooks in docs/rulebooks", () => {
  test("there are some, each in a version folder", () => {
    expect(found.length).toBeGreaterThan(0);
  });

  for (const v of found) {
    const where = relative(ROOT, v.dir).split(sep).join("/");
    const rule = JSON.parse(readFileSync(join(v.dir, "rule.json"), "utf8")) as RuleBody;

    test(`${where}: passes the floor, names its own version and slug, and has its page`, () => {
      expect(validateRule(rule).refusals).toEqual([]);
      expect(rule.version).toBe(v.n);
      expect(rule.id.endsWith(`/rule/${v.slug}`)).toBe(true);
      expect(existsSync(join(v.dir, "rule.md"))).toBe(true);
    });

    if (existsSync(join(v.dir, "rule.dsse.json"))) {
      test(`${where}: its signed copy reads back under its author and carries this rule`, async () => {
        const envelope = JSON.parse(readFileSync(join(v.dir, "rule.dsse.json"), "utf8")) as DsseEnvelope;
        const read = await readRule(envelope);
        expect(read.body.author).toBe(rule.author);
        expect(read.hash).toBe(await ruleHash(rule));
      });
    }
  }
});
