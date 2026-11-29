/**
 * PD-3 (ECOSYSTEM d101(e)): the rule format's `spaces` given takes INDORANIA.md §14.1's twelve kinds of what a
 * place is for (`kash.rule@1.4.0`), and the nine rulebooks written before it validate as they did — no refusal, no
 * warning, and for the signed ones the hash they were published with. The eight earlier kinds are a setting, and nothing
 * translates them: a rule names one list or the other, never both. Nothing checks which list a new rule names. The
 * givens are context, so the six fixtures ask for the same receipts in either list, and the hiring fixture's two
 * forms are checked and routed alike.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { validate } from "@kashscript/lexicons/schema";
import { KASH_RULE_1_2_BODY_SCHEMA, SPACE_KINDS, SPACE_KINDS_1_1, type RuleBody1_1 as RuleBody } from "@kashscript/lexicons/extensions/door";
import { checklist } from "../src/checklist";
import { ruleToDcql } from "../src/dcql";
import { bookingReviewRule, cpdRule, hiringRule, incomeRule, internshipRule, productOriginRule } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketEntry } from "../src/packet";
import { route } from "../src/route";
import { openRuleRequest, readRule, ruleHash, ruleRequest, signRule, validateRule, type ReadRule } from "../src/rule";
import { AS_OF, englishCert, hiringWorld, party, T0 } from "./world";

const RULEBOOKS = join(import.meta.dir, "..", "..", "..", "docs", "rulebooks");
const A = "did:kash:21UhTqUdjZYWvw3jPz5emqdYskRqdQBLofo3MupZN3Jt";
const B = "did:kash:DnaeU6DTGVNs3fgcy5XkzHLfCtuEB7Fo7B76ugLp3YxV5LQ7";

/** The same rule with its spaces named in another list; nothing else changes. */
function withKinds(rule: RuleBody, kinds: readonly string[]): RuleBody {
  const a = rule.address!;
  return { ...rule, address: { ...a, givens: { ...a.givens, spaces: { ...a.givens.spaces!, kinds } } } } as unknown as RuleBody;
}

/**
 * The nine rulebook versions that were there when the spaces changed, and the hash each has. A published version never
 * changes, so neither does this list: a later rulebook, or a later version of one of these, is PD-1's test's to read
 * (`rulebooks.test.ts`), and this one asks nothing of it.
 */
const BEFORE_PD3: Readonly<Record<string, string | null>> = {
  "host-standards/host-eat/v1": "0346f730f21f86f4fa9d4c8409289e0242b6e838125bbede89010165e5694d8e",
  "host-standards/host-guide/v1": "7820f0b73a64657bd80aa7744411e46563c2847d68df4472d69b89f56fb4b598",
  "host-standards/host-learn/v1": "2ad1226ad70da3efcd7af17d8133d08ffcbfcf99b83826da8cf44ffbb472b5b3",
  "host-standards/host-ride/v1": "6ca66366d4c2d61a16374f2f3bbf422ed66e8d6c1637ab559513218e1ab78f03",
  "host-standards/host-shop/v1": "7bcd428b1859b94e2c32e314056f85930fa4c5993dce596776218bd17c93c36b",
  "host-standards/host-show/v1": "b557d744b33b8c981e132791d02f1188cc66a04af9e51a8218f286bfcaca0969",
  "host-standards/host-stay/v1": "071edcde73660ad881adc4a163c85729fdfac9553c59bbb0ae038a88789644ea",
  "host-standards/host-wellness/v1": "6e5e9ed3bb4d10fd514f5d0f55d38b5405026e94a82077e7ebb40745ecd7a50e",
  // Unsigned, with a placeholder author that its first adopter replaces: no hash to hold.
  "signed-down-the-chain/v1": null,
};

describe("every rulebook written before the spaces changed validates as it did, and each signed one keeps its hash", () => {
  for (const [where, hash] of Object.entries(BEFORE_PD3)) {
    const dir = join(RULEBOOKS, ...where.split("/"));
    const rule = JSON.parse(readFileSync(join(dir, "rule.json"), "utf8")) as RuleBody;

    test(`${where}: no refusal, no warning, every given answered, its spaces in the eight`, () => {
      const r = validateRule(rule);
      expect(r.refusals).toEqual([]);
      expect(r.warnings).toEqual([]);
      expect(r.completeness).toEqual({ addressed: true, complete: true, missing: [] });
      const kinds: readonly string[] = rule.address?.givens.spaces?.kinds ?? [];
      expect(kinds.length).toBeGreaterThan(0);
      for (const k of kinds) expect(SPACE_KINDS_1_1 as readonly string[]).toContain(k);
    });

    if (hash !== null) {
      test(`${where}: the rule and its signed copy have the hash it was published with`, async () => {
        const read = await readRule(JSON.parse(readFileSync(join(dir, "rule.dsse.json"), "utf8")) as DsseEnvelope);
        expect(await ruleHash(rule)).toBe(hash);
        expect(read.hash).toBe(hash);
      });
    }
  }
});

describe("§14.1's kinds in the spaces given (kash.rule@1.4.0)", () => {
  const FIXTURES: readonly (readonly [string, RuleBody, readonly string[]])[] = [
    ["hiring", hiringRule({ author: A, predicateIssuer: B, assessorList: `${B}#assessors` }), ["virtual"]],
    ["internship", internshipRule({ campus: A }), ["second"]],
    ["CPD", cpdRule({ body: A, providerList: `${B}#providers` }), ["second", "virtual"]],
    ["income", incomeRule({ lender: A, predicateIssuer: B }), ["virtual", "second"]],
    ["product origin", productOriginRule({ importer: A, chamberList: `${B}#chambers` }), ["second", "liminal"]],
    ["booking review", bookingReviewRule({ author: A }), ["liminal", "third", "virtual"]],
  ];

  for (const [name, body, kinds] of FIXTURES) {
    test(`${name}: in §14.1's kinds it validates exactly as with the eight, and asks for exactly the same`, () => {
      const twin = withKinds(body, kinds);
      const [before, after] = [validateRule(body), validateRule(twin)];
      expect(before.ok).toBe(true);
      expect(after.refusals).toEqual(before.refusals);
      expect(after.warnings).toEqual(before.warnings);
      expect(after.completeness).toEqual(before.completeness);
      const h = "0".repeat(64);
      expect(ruleToDcql(twin, h)).toEqual(ruleToDcql(body, h));
    });
  }

  test("every kind of either list, alone, in threes and all together, draws no refusal and no warning", () => {
    for (const [, body] of FIXTURES) {
      const before = validateRule(body);
      for (const list of [SPACE_KINDS, SPACE_KINDS_1_1] as readonly (readonly string[])[]) {
        for (const kinds of [...list.map((k) => [k]), ...list.map((_k, i) => [0, 1, 2].map((d) => list[(i + d) % list.length]!)), [...list]]) {
          const v = validateRule(withKinds(body, kinds));
          expect({ kinds, refusals: v.refusals, warnings: v.warnings }).toEqual({ kinds, refusals: before.refusals, warnings: before.warnings });
          expect(v.ok).toBe(true);
        }
      }
    }
  });

  test("a rule whose spaces name no kinds, or that has no address, reads as it did", () => {
    const base = FIXTURES[0]![1];
    const { kinds: _kinds, ...noKinds } = base.address!.givens.spaces!;
    const bare = { ...base, address: { ...base.address!, givens: { ...base.address!.givens, spaces: noKinds } } } as RuleBody;
    expect(validateRule(bare)).toEqual(validateRule(base));
    const { address: _address, ...unaddressed } = base;
    const v = validateRule(unaddressed);
    expect(v.refusals).toEqual([]);
    expect(v.completeness.addressed).toBe(false);
  });

  test("one list or the other: a mix of any size is refused by the shape, and so is a kind outside both", () => {
    const base = FIXTURES[0]![1];
    const mixes = SPACE_KINDS.flatMap((a) => SPACE_KINDS_1_1.map((b): readonly string[] => [a, b]));
    const long: readonly (readonly string[])[] = [[...SPACE_KINDS, "premises"], ["first", ...SPACE_KINDS_1_1], ["first", "second", "third", "home"], [...SPACE_KINDS, "first"], [...SPACE_KINDS_1_1, "home"]];
    for (const kinds of [...mixes, ...long, ["kasbah"], ["First"], []]) {
      const v = validateRule(withKinds(base, kinds));
      expect(v.ok).toBe(false);
      expect(v.refusals.map((r) => [r.code, r.path])).toEqual([["SHAPE", "$.address.givens.spaces.kinds"]]);
    }
  });

  test("the 1.2.0 and 1.3.0 shape, which predicate 0.3.0-alpha.7 validates against, refuses a rule in §14.1's kinds and reads its twin in the eight", () => {
    const base = FIXTURES[0]![1];
    expect(validate(KASH_RULE_1_2_BODY_SCHEMA, base).ok).toBe(true);
    expect(validate(KASH_RULE_1_2_BODY_SCHEMA, withKinds(base, ["virtual"])).ok).toBe(false);
  });
});

describe("the hiring rule and its twin in the other list are checked and routed alike", async () => {
  const w = await hiringWorld();
  const twin = await readRule(await signRule(withKinds(w.body, ["virtual"]), w.door));
  const copy = await party();
  const cert = await englishCert(w.assessor, copy);
  const held = [...w.projects.map((v, i) => ({ ref: `p${i}`, value: v })), { ref: "cert", value: cert }];
  const opts = { asOf: AS_OF, trustLists: [w.list], ownWord: { availability: { availableFrom: "2026-11-15" } } };

  test("the twin signs and reads back under its author, with a hash of its own", () => {
    expect(twin.validation.ok).toBe(true);
    expect(twin.body.address?.givens.spaces?.kinds).toEqual(["virtual"]);
    expect(w.body.address?.givens.spaces?.kinds).toEqual(["online"]);
    expect(twin.hash).not.toBe(w.rule.hash);
  });

  test("the person's side: the same rows over the same receipts", async () => {
    for (const h of [held, held.slice(0, 1), []]) {
      const [a, b] = [await checklist(w.rule, h, opts), await checklist(twin, h, opts)];
      expect(b.rows).toEqual(a.rows);
      expect(b.ready).toBe(a.ready);
    }
  });

  test("the door: each request opens on the person's side, and the same packet routes the same", async () => {
    const wordSigner = await party();
    const outcome = async (rule: ReadRule) => {
      const request = ruleRequest(rule, { nonce: "pd3-spaces-nonce-0123456789", responseUri: "https://door.practice.invalid/a" });
      await openRuleRequest(request, T0);
      const entries: PacketEntry[] = [
        ...w.projects.map((a): PacketEntry => ({ kind: "artifact", queryId: "projects", artifact: a as unknown as Record<string, unknown>, signer: w.doer })),
        { kind: "sd-jwt", queryId: "english", held: cert, signer: copy },
        { kind: "own-word", queryId: "availability_word", fields: { availableFrom: "2026-11-15" }, signer: wordSigner },
      ];
      const packet = await buildPacket({ rule, request, entries, iatUnix: T0 });
      const check = await checkPacket({ rule, request, vp_token: packet.vp_token, ctx: { trustLists: [w.list] }, asOf: AS_OF });
      const r = await route(rule, check, { asOf: AS_OF, askedForPerson: false });
      return { route: r.route, fired: r.fired, missing: r.missing, reasons: r.reasons };
    };
    const [a, b] = [await outcome(w.rule), await outcome(twin)];
    expect(b).toEqual(a);
    expect(a.route).toBe("automatic-yes");
  });
});
