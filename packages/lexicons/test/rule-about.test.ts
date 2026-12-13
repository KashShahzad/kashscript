/**
 * TM-29 (step 1, failing tests): `kash.rule@1.5.0` — a rule may declare `about`,
 * naming the public, organisation-authored record kind, criterion and scalar
 * claim path its decisions are about.
 *
 * Written from the adopted plan (`docs/adr/tm-29-plan.md`, §2.1, §3.1, §4.3,
 * §7, §8 dated note of 2026-12-09). No source, schema or format was changed in
 * step 1; the build session makes these pass.
 */

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getSchemaDefinition, validateBody } from "../src/engine";
import { LexiconRegistry, type LexiconDef } from "../src/registry";
import { validate, type ObjectSchema } from "../src/schema";
import * as door from "../src/extensions/door";
import { PUBLIC_RECORD_LEXICONS } from "../src/extensions/public";

const SPECS = join(import.meta.dir, "..", "..", "..", "specs", "schemas");
const DID = "did:kash:21UhTqUdjZYWvw3jPz5emqdYskRqdQBLofo3MupZN3Jt";
const DID_WEB = "did:web:desk.example";
const DID_KEY = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

// Dynamic lookups keep `tsc --noEmit -p tsconfig.test.json` clean during step 1
// before `kash.rule@1.5.0` is added to `src/extensions/door.ts`.
const doorExports = door as Record<string, unknown>;
const getAboutRecordKinds = () => doorExports.ABOUT_RECORD_KINDS as readonly string[] | undefined;
const getRule15Id = () => doorExports.KASH_RULE_1_5_ID as string | undefined;
const getRuleAboutSchema = () => doorExports.RULE_ABOUT_SCHEMA as ObjectSchema | undefined;
const getRule15BodySchema = () => doorExports.KASH_RULE_1_5_BODY_SCHEMA as ObjectSchema | undefined;
const getRule15Lexicon = () => doorExports.KASH_RULE_1_5_LEXICON as LexiconDef | undefined;

const baseRule = {
  id: `${DID}/rule/review-right`,
  version: 1,
  author: DID,
  title: "Write a review of a delivered booking",
  purpose: "Only someone a host delivered a booking to may review that listing.",
  visibility: "public",
  dates: { published: "2026-10-01T00:00:00Z", renewBy: "2027-09-30T00:00:00Z", endsAt: "2028-09-30T00:00:00Z" },
  decider: { role: "Reviews desk" },
  outcome: { grants: "The right to write one review of this listing.", binds: false, sensitive: false, automaticYes: true },
  reasons: [
    { code: "met", outcome: "yes", text: "A delivered booking you accepted was shown." },
    { code: "missing", outcome: "not-yet", text: "No delivered booking you accepted was shown." },
  ],
  contest: { windowDays: 30, answerDays: 14, how: "Reply to the decision receipt." },
  anotherWay: "Paper confirmation, read by a person at the desk.",
  criteria: [
    {
      id: "delivered",
      label: "A delivered booking you accepted",
      purpose: "Only someone the booking was delivered to may review the listing.",
      answer: {
        by: "receipts",
        query: [
          {
            id: "delivered",
            format: "kash-artifact",
            meta: { dst_values: ["application/vnd.oreoasis.work-record+json"], attestation: "countersigned", holder: "countersigner" },
            claims: [{ id: "listing", path: ["meta", "listing"] }],
          },
        ],
      },
      condition: { feel: "count(receipts) >= 1", types: {} },
    },
  ],
};

const ownWordRule = {
  ...baseRule,
  id: `${DID}/rule/host-stay`,
  criteria: [
    {
      id: "what-it-is",
      label: "What the place is",
      purpose: "The host states what the place is and names the listing.",
      answer: {
        by: "own-word",
        statement: "I describe this place and name the listing it belongs to.",
        fields: { listing: "string", places: "string" },
      },
    },
  ],
};

const shapeHash = (schema: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(schema, (_key, v: unknown) => (v instanceof RegExp ? { re: v.source, flags: v.flags } : v)))
    .digest("hex");

/** Frozen hashes from `frozen.test.ts` (published through 0.9.0-alpha.0). */
const FROZEN_RULE_HASHES: Readonly<Record<string, string>> = {
  "kash.rule@1.0.0": "5c8f3d034c6000e3225020cea35dd1be59fd48eeb3767986ae2d2494eb018f17",
  "kash.rule@1.1.0": "7a3da0612a92d26dd7997d45c7ab8378481c11800bf2ac46b1244f05196f95e0",
  "kash.rule@1.2.0": "c7347d655c08e190688180b6869b6dbea4b519f51ebba6d8e551394366d8444a",
  "kash.rule@1.3.0": "c7347d655c08e190688180b6869b6dbea4b519f51ebba6d8e551394366d8444a",
  "kash.rule@1.4.0": "191a50dea14b94ba852bf1efb2b051a7dd131008e119c5ce30d6d16cd9f0fa3a",
};

describe("TM-29 step 1 · kash.rule@1.5.0 exports and registration", () => {
  test("exports ABOUT_RECORD_KINDS, KASH_RULE_1_5_ID, RULE_ABOUT_SCHEMA, KASH_RULE_1_5_BODY_SCHEMA and KASH_RULE_1_5_LEXICON", () => {
    expect(getAboutRecordKinds()).toEqual(["listing"]);
    expect(getRule15Id()).toBe("kash.rule@1.5.0");
    expect(getRuleAboutSchema()).toBeDefined();
    expect(getRule15BodySchema()).toBeDefined();
    const lex = getRule15Lexicon();
    expect(lex).toBeDefined();
    expect(lex?.id).toBe("kash.rule@1.5.0");
    expect(lex?.nsid).toBe("kash.rule");
    expect(lex?.semver).toEqual({ major: 1, minor: 5, patch: 0 });
    expect(lex?.bodySchema).toBe(getRule15BodySchema());
  });

  test("DOOR_LEXICONS and PUBLIC_RECORD_LEXICONS include kash.rule@1.5.0", () => {
    expect(door.DOOR_LEXICONS.map((d) => d.id)).toContain("kash.rule@1.5.0");
    expect(PUBLIC_RECORD_LEXICONS.map((d) => d.id)).toContain("kash.rule@1.5.0");
  });
});

describe("TM-29 step 1 · kash.rule@1.5.0 accepts valid about and every 1.4.0 body", () => {
  test("every 1.4.0 body without about is a valid 1.5.0 body (did:kash, did:web, did:key)", () => {
    const schema = getRule15BodySchema();
    const id = getRule15Id();
    expect(schema).toBeDefined();
    expect(id).toBe("kash.rule@1.5.0");
    const registry = new LexiconRegistry().registerAll(door.DOOR_LEXICONS);

    for (const author of [DID, DID_WEB, DID_KEY]) {
      const body = { ...baseRule, author, id: `${author}/rule/review-right` };
      expect(validate(schema!, body).ok).toBe(true);
      expect(validateBody(id!, body, registry).ok).toBe(true);
    }
  });

  test("accepts valid about for receipts (meta.listing), own-word (word.fields.listing), and integer path index", () => {
    const schema = getRule15BodySchema();
    const id = getRule15Id();
    expect(schema).toBeDefined();
    expect(id).toBe("kash.rule@1.5.0");
    const registry = new LexiconRegistry().registerAll(door.DOOR_LEXICONS);

    const receiptsAbout = { ...baseRule, about: { kind: "listing", criterion: "delivered", path: ["meta", "listing"] } };
    expect(validate(schema!, receiptsAbout).ok).toBe(true);
    expect(validateBody(id!, receiptsAbout, registry).ok).toBe(true);

    const ownWordAbout = { ...ownWordRule, about: { kind: "listing", criterion: "what-it-is", path: ["word", "fields", "listing"] } };
    expect(validate(schema!, ownWordAbout).ok).toBe(true);
    expect(validateBody(id!, ownWordAbout, registry).ok).toBe(true);

    const indexedPath = { ...baseRule, about: { kind: "listing", criterion: "delivered", path: ["meta", 0, "listing"] } };
    expect(validate(schema!, indexedPath).ok).toBe(true);
  });
});

describe("TM-29 step 1 · kash.rule@1.5.0 refuses invalid about shapes", () => {
  const checkRefused = (about: unknown) => {
    const schema = getRule15BodySchema();
    expect(schema).toBeDefined();
    expect(validate(schema!, { ...baseRule, about }).ok).toBe(false);
  };

  test("refuses unknown kind (only closed ABOUT_RECORD_KINDS = ['listing'] is allowed)", () => {
    for (const kind of ["place", "guide", "rule", "adoption", "person", "account", "booking", "review", ""]) {
      checkRefused({ kind, criterion: "delivered", path: ["meta", "listing"] });
    }
  });

  test("refuses bare string path, empty path, null wildcard, negative or non-integer index, and overly long path", () => {
    for (const path of [
      "meta.listing",
      [],
      ["meta", null, "listing"],
      [null],
      ["meta", -1],
      ["meta", 1.5],
      [""],
      [true],
      [{}],
      Array.from({ length: 17 }, (_, i) => `k${i}`),
    ]) {
      checkRefused({ kind: "listing", criterion: "delivered", path });
    }
  });

  test("refuses invalid criterion slug and missing required fields", () => {
    for (const criterion of ["", "Delivered", "-delivered", "a/b", "has space", "a".repeat(64)]) {
      checkRefused({ kind: "listing", criterion, path: ["meta", "listing"] });
    }
    checkRefused({ criterion: "delivered", path: ["meta", "listing"] });
    checkRefused({ kind: "listing", path: ["meta", "listing"] });
    checkRefused({ kind: "listing", criterion: "delivered" });
  });

  test("about is closed — refuses extra fields, including omitted hashPath and hashFrom (§8 adopted decision 2)", () => {
    checkRefused({ kind: "listing", criterion: "delivered", path: ["meta", "listing"], extra: true });
    checkRefused({ kind: "listing", criterion: "delivered", path: ["meta", "listing"], hashPath: ["meta", "hash"] });
    checkRefused({ kind: "listing", criterion: "delivered", path: ["meta", "listing"], hashFrom: "artifact" });
  });
});

describe("TM-29 step 1 · older readers (§4.3), frozen hashes, and published rule.schema.json", () => {
  test("1.0.0 to 1.4.0 stay frozen: every older schema refuses about, while 1.5.0 accepts it", () => {
    const withAbout = { ...baseRule, about: { kind: "listing", criterion: "delivered", path: ["meta", "listing"] } };
    for (const older of [
      door.KASH_RULE_BODY_SCHEMA,
      door.KASH_RULE_1_1_BODY_SCHEMA,
      door.KASH_RULE_1_2_BODY_SCHEMA,
      door.KASH_RULE_1_4_BODY_SCHEMA,
    ]) {
      expect(validate(older, withAbout).ok).toBe(false);
    }
    // A 1.5.0 body without about stays accepted by 1.4.0 (and 1.2.0/1.3.0).
    expect(validate(door.KASH_RULE_1_4_BODY_SCHEMA, baseRule).ok).toBe(true);
    expect(validate(door.KASH_RULE_1_2_BODY_SCHEMA, baseRule).ok).toBe(true);

    // Every older rule lexicon keeps its exact published shape hash, and 1.5.0 has its own.
    for (const [id, expected] of Object.entries(FROZEN_RULE_HASHES)) {
      const def = door.DOOR_LEXICONS.find((d) => d.id === id);
      expect(def).toBeDefined();
      expect(shapeHash(def!.bodySchema)).toBe(expected);
    }
    const schema15 = getRule15BodySchema();
    expect(schema15).toBeDefined();
    expect(validate(schema15!, withAbout).ok).toBe(true);
    expect(shapeHash(schema15!)).not.toBe(FROZEN_RULE_HASHES["kash.rule@1.4.0"]);
  });

  test("specs/schemas/rule.schema.json matches kash.rule@1.5.0", () => {
    const id = getRule15Id();
    expect(id).toBe("kash.rule@1.5.0");
    const registry = new LexiconRegistry().registerAll(door.DOOR_LEXICONS);
    const generated = getSchemaDefinition(id!, registry);
    const published = JSON.parse(readFileSync(join(SPECS, "rule.schema.json"), "utf8"));
    expect(published).toEqual(JSON.parse(JSON.stringify(generated)));
  });
});
