/**
 * TM-29 (step 1, failing tests): `kash.decision@1.3.0` and `kash.rule@1.5.0`
 * in `@kashscript/predicate` — deterministic derivation of `about` from
 * packet evidence, publisher-equals-issuer binding (`samePublisher`), Option R2
 * routing (`not-yet` on missing or conflicting records, never `automatic-yes`),
 * validation (`ABOUT_INVALID`, `ABOUT_MISMATCH`, `SEAT_SIGNATURE`), adoptions
 * both ways, older-reader compatibility (§4.3), and disclosure-shadowing guard.
 *
 * Written from the adopted plan (`docs/adr/tm-29-plan.md`, §2–§4, §6–§8 with
 * the 2026-12-09 adoption note). No source, schema, registry entry, version or
 * format was changed in step 1; the build session makes these pass.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { toDidKey } from "@kashscript/identity-core";
import type { CountersignBundle } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { isRegisteredDst, registerDst } from "@kashscript/attest/dst";
import { makeKeyResolver } from "@kashscript/attest/holder";
import { decodeJws, issueSdJwt, jwkOf, parseSdJwt, presentSdJwt } from "@kashscript/attest/sd-jwt";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { getSchemaDefinition } from "@kashscript/lexicons/engine";
import { LexiconRegistry, type LexiconDef } from "@kashscript/lexicons/registry";
import { validate, type ObjectSchema } from "@kashscript/lexicons/schema";
import { readAdoption, signAdoption } from "../src/adoption";
import { DECISION_VCT, OWN_WORD_VCT } from "../src/constants";
import * as decisionMod from "../src/decision";
import * as decisionSchemaMod from "../src/decision-schema";
import {
  DECISION_SD_SLOTS,
  KASH_DECISION_1_2_BODY_SCHEMA,
  KASH_DECISION_BODY_SCHEMA,
  decidePerson,
  decisionFromRoute,
  issueDecision,
  readDecision,
  validateDecision,
  type DecisionBody,
} from "../src/decision";
import {
  BOOKING_DELIVERED_PROFILE,
  PRACTICE_ENDS,
  PRACTICE_PUBLISHED,
  PRACTICE_RENEW,
  WORK_RECORD_TYPE,
  bookingReviewRule,
  hiringRule,
  practiceAdoption,
  registerPracticeTypes,
} from "../src/fixtures";
import { buildPacket, checkPacket, type PacketCheck, type PacketEntry } from "../src/packet";
import { route, type RouteResult } from "../src/route";
import { readRule, ruleRequest, signRule, validateRule, type ReadRule, type RuleBody } from "../src/rule";
import { AS_OF, DAY, T0, countersigned, iso, party, trustList, type Party } from "./world";

const SPECS = join(import.meta.dir, "..", "..", "..", "specs");
const readJson = <T = unknown>(...p: string[]): T => JSON.parse(readFileSync(join(...p), "utf8")) as T;
const shapeHash = (schema: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(schema, (_key, v: unknown) => (v instanceof RegExp ? { re: v.source, flags: v.flags } : v)))
    .digest("hex");

/** Ground-truth frozen hashes of `kash.decision@1.1.0` and `1.2.0` before TM-29. */
const FROZEN_DECISION_1_1_HASH = "3eb3af75a9b03c82eb2cc426e8f7ed10d74e06962bdb85c7761f477fa7890a9d";
const FROZEN_DECISION_1_2_HASH = "0084335a0b2364f788d95b6f71c49f970b89caa583e5be952d9e487c00474ef2";

// Dynamic lookups keep `tsc --noEmit -p tsconfig.test.json` clean during step 1
// before `kash.decision@1.3.0` and `about` fields are added to `src/`.
interface DecisionAboutLike {
  readonly id: string;
  readonly hash?: string;
}
type PacketAboutLike =
  | { readonly state: "none" }
  | { readonly state: "resolved"; readonly about: DecisionAboutLike }
  | { readonly state: "missing"; readonly why: string }
  | { readonly state: "conflict"; readonly why: string };

const decExports = decisionMod as Record<string, unknown>;
const decSchemaExports = decisionSchemaMod as Record<string, unknown>;
const getDecision13Id = () => decExports.KASH_DECISION_1_3_ID as string | undefined;
const getAboutIdPattern = () => decExports.ABOUT_ID_PATTERN as RegExp | undefined;
const getDecisionAboutSchema = () => decExports.DECISION_ABOUT_SCHEMA as ObjectSchema | undefined;
const getDecision13BodySchema = () => decExports.KASH_DECISION_1_3_BODY_SCHEMA as ObjectSchema | undefined;
const getDecision13Lexicon = () => decExports.KASH_DECISION_1_3_LEXICON as LexiconDef | undefined;

const checkAboutOf = (check: PacketCheck): PacketAboutLike | undefined => (check as unknown as { about?: PacketAboutLike }).about;
const routeAboutOf = (r: RouteResult): DecisionAboutLike | null | undefined => (r as unknown as { about?: DecisionAboutLike | null }).about;
const routeAboutStateOf = (r: RouteResult): string | undefined => (r as unknown as { aboutState?: string }).aboutState;
const decisionAboutOf = (d: unknown): DecisionAboutLike | undefined => (d as { about?: DecisionAboutLike } | undefined)?.about;

const validateDecisionWithAbout = (
  body: unknown,
  rule: ReadRule,
  adoption?: Parameters<typeof validateDecision>[2],
  opts?: { readonly mandate?: DsseEnvelope; readonly about?: PacketAboutLike | undefined },
) => validateDecision(body, rule, adoption, opts as Parameters<typeof validateDecision>[3]);

// TM-29f (1): decidePerson takes the packet's derivation, never a typed about. TM-29g (1): and only the one checkPacket
// made — so an `about` handed to this shim becomes a derivation built by hand, which decidePerson refuses. A test
// that signs a yes passes `packetAbout`, the check's own (see `derivationOf`).
const decidePersonWithAbout = ({ about, ...input }: Parameters<typeof decidePerson>[0] & { readonly about?: DecisionAboutLike }) =>
  decidePerson({ ...input, ...(about !== undefined ? { packetAbout: { state: "resolved" as const, about } } : {}) });

const codesOf = (list: readonly { readonly code: string }[]): readonly string[] => list.map((r) => r.code);
const nonce = (tag: string): string => `tm29-nonce-${tag}`.padEnd(20, "0");

const H = "e".repeat(64);
const WEB_HOST_DID = "did:web:inn.example";
const WEB_VISIT_VCT = "https://practice.invalid/vct/visit/1";

type Artifact = Record<string, unknown>;
const asArtifact = (b: CountersignBundle): Artifact => b as unknown as Artifact;

let desk: Party;
let seat: Party;
let anchor: Party;
let hostA: Party;
let hostB: Party;
let guest: Party;
/** TM-29h (5): the fresh key a copy binds for the door it is shown at — never the guest's key the packet showed. */
let doorKey: Party;
let webHost: Party;
/** TM-29h (finding 4): the hosts this desk recognises, on a list it pinned — hostA and hostB for their work records, the inn for its visits by its key (listed under its `iss`, the id attest resolves an SD-JWT issuer's key by). */
let knownHosts: Awaited<ReturnType<typeof trustList>>;
let otherIssuer: Party;
let plainBookingRule: ReadRule;

let bookingSeq = 0;

/** TM-29g (1): a derivation checkPacket made — hostA's booking receipt naming `listingId`, checked under `rule`. */
async function derivationOf(rule: ReadRule, listingId: string): Promise<PacketCheck["about"]> {
  const req = ruleRequest(rule, { nonce: nonce(`derive-${++bookingSeq}`), responseUri: "https://desk.practice.invalid/in" });
  const b = await bookingWithListing(hostA, guest, { listing: listingId });
  const packet = await buildPacket({ rule, request: req, entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest }], iatUnix: T0 });
  const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
  expect(check.about).toEqual({ state: "resolved", about: { id: listingId } });
  return check.about;
}

/** A `booking.delivered/1` countersigned receipt with configurable `meta.listing` (or omitted). */
async function bookingWithListing(
  host: Party,
  accepter: Party,
  opts: { readonly listing?: unknown; readonly start?: number; readonly end?: number } = {},
): Promise<CountersignBundle> {
  const start = opts.start ?? T0 - 5 * DAY - bookingSeq * 60;
  const end = opts.end ?? T0 - 2 * DAY;
  const seq = (++bookingSeq).toString().padStart(4, "0");
  const meta: Record<string, unknown> = {
    profile: BOOKING_DELIVERED_PROFILE,
    reference: `kash-trade:0x${seq.repeat(16)}`,
    door: "sabaat",
    window: { start: iso(start), end: iso(end) },
  };
  if ("listing" in opts) {
    if (opts.listing !== undefined) meta.listing = opts.listing;
  } else {
    meta.listing = `${host.did}/listing/room-a`;
  }
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: `01JCPRACT1CE0TM29B00K${seq}`,
    org: "practice-host",
    actor: { class: "organisation", id: host.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(start + 3600),
    meta,
  };
  return countersigned(host, accepter, payload, start + 3600);
}

/** A `kash.rule@1.5.0` booking review rule body declaring `about` over `meta.listing`. */
function bookingAboutRuleBody(
  author: string,
  opts: {
    readonly multiple?: boolean;
    readonly automaticYes?: boolean;
    readonly includeListingClaim?: boolean;
    readonly claimSets?: readonly (readonly string[])[];
    readonly about?: unknown;
    readonly addPredicate?: boolean;
  } = {},
): Record<string, unknown> {
  const base = bookingReviewRule({ author });
  const c = base.criteria[0]!;
  if (c.answer.by !== "receipts") throw new Error("expected receipts");
  const baseQuery = c.answer.query[0]!;
  const claims = [
    ...(baseQuery.claims ?? []),
    ...(opts.includeListingClaim === false ? [] : [{ id: "listing", path: ["meta", "listing"] }]),
  ];
  const query = [
    {
      ...baseQuery,
      ...(opts.multiple === true ? { multiple: true } : {}),
      claims,
      ...(opts.claimSets !== undefined ? { claim_sets: opts.claimSets } : {}),
    },
  ];
  const reasons = [
    ...base.reasons,
    { code: "partial-ok", outcome: "partial" as const, text: "A person granted review access in part." },
  ];
  const criteria = [
    {
      ...c,
      answer: { ...c.answer, query },
      ...(opts.addPredicate === true ? { predicate: { issuers: [{ id: otherIssuer.did, name: "Practice predicate" }], freshDays: 30 } } : {}),
    },
  ];
  const out: Record<string, unknown> = {
    ...base,
    outcome: { ...base.outcome, automaticYes: opts.automaticYes ?? true },
    reasons,
    criteria,
  };
  if ("about" in opts) {
    if (opts.about !== undefined) out.about = opts.about;
  } else {
    out.about = { kind: "listing", criterion: "delivered", path: ["meta", "listing"] };
  }
  return out;
}

/** A `kash.rule@1.5.0` listing-door rule body using Choice 1 (host-signed `own-word` carrying `listing`). */
function ownWordListingRuleBody(
  author: string,
  opts: {
    readonly automaticYes?: boolean;
    readonly fields?: Readonly<Record<string, string>>;
    readonly about?: unknown;
  } = {},
): Record<string, unknown> {
  const out: Record<string, unknown> = {
    id: `${author}/rule/host-stay-listing`,
    version: 1,
    author,
    title: "Admit a stay listing",
    purpose: "A host states what the place offers and names the listing this decision covers, so a person at the desk reads each new listing.",
    visibility: "public",
    dates: { published: PRACTICE_PUBLISHED, renewBy: PRACTICE_RENEW, endsAt: PRACTICE_ENDS },
    decider: { role: "Listing desk" },
    outcome: { grants: "The listing is admitted to the place directory.", binds: false, sensitive: false, automaticYes: opts.automaticYes ?? false },
    reasons: [
      { code: "admitted", outcome: "yes", text: "The host's statement and listing were read and admitted." },
      { code: "partial-admit", outcome: "partial", text: "Admitted in part after review by the desk." },
      { code: "missing-details", outcome: "not-yet", text: "The listing statement is missing or names a listing that does not match." },
      { code: "declined", outcome: "no", text: "The listing desk explains why this listing was not admitted." },
    ],
    contest: { windowDays: 30, answerDays: 14, how: "Reply to the decision receipt, or write to the listing desk." },
    anotherWay: "Send the listing details on paper to the listing desk for a person to read.",
    criteria: [
      {
        id: "what-it-is",
        subject: "place",
        label: "What the place is and which listing it is",
        purpose: "The host states in plain words what the place offers and names the listing this decision covers.",
        answer: {
          by: "own-word",
          statement: "I describe the place I offer and name the listing identifier it belongs to.",
          fields: opts.fields ?? { listing: "string", places: "string" },
        },
      },
    ],
    practice: true,
  };
  if ("about" in opts) {
    if (opts.about !== undefined) out.about = opts.about;
  } else {
    out.about = { kind: "listing", criterion: "what-it-is", path: ["word", "fields", "listing"] };
  }
  return out;
}

/** A `kash.rule@1.5.0` `dc+sd-jwt` rule body used to test `did:web` issuer matching via `samePublisher`. */
function webVisitAboutRuleBody(author: string): Record<string, unknown> {
  const base = bookingReviewRule({ author });
  const c = base.criteria[0]!;
  return {
    ...base,
    id: `${author}/rule/web-visit-review`,
    parameters: {},
    criteria: [
      {
        ...c,
        id: "visit",
        answer: {
          by: "receipts",
          query: [
            {
              id: "visit",
              format: "dc+sd-jwt",
              meta: { vct_values: [WEB_VISIT_VCT] },
              claims: [{ id: "listing", path: ["listing"] }],
            },
          ],
        },
        condition: { feel: "count(receipts) >= 1", types: {} },
      },
    ],
    about: { kind: "listing", criterion: "visit", path: ["listing"] },
  };
}

function automaticDecision(rule: ReadRule, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash },
    outcome: "yes",
    reasons: [rule.body.reasons.find((r) => r.outcome === "yes")!.code],
    rows: { fired: rule.body.criteria.map((c) => c.id), missing: [] },
    reliedOn: [H],
    decidedBy: { kind: "standing", standing: `standing:${rule.body.author}` },
    automatic: true,
    decidedAt: AS_OF,
    contestUntil: new Date(Date.parse(AS_OF) + rule.body.contest.windowDays * DAY * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    practice: true,
    ...over,
  };
}

async function signAboutRule(body: Record<string, unknown>, author: Party = desk): Promise<ReadRule> {
  return readRule(await signRule(body as unknown as RuleBody, author));
}

beforeAll(async () => {
  registerPracticeTypes();
  doorKey = await party();
  [desk, seat, anchor, hostA, hostB, guest, webHost, otherIssuer] = await Promise.all([
    party(),
    party(),
    party(),
    party(),
    party(),
    party(),
    party(),
    party(),
  ]);
  plainBookingRule = await readRule(await signRule(bookingReviewRule({ author: desk.did }), desk));
  if (!isRegisteredDst(WEB_VISIT_VCT)) registerDst({ tag: WEB_VISIT_VCT, owner: "@kashscript/predicate (tests)", family: "sd-jwt-vct", kind: "PRACTICE ONLY — the did:web inn's visit receipt these tests read" });
  knownHosts = await trustList(desk, "about-hosts", [
    { did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE] },
    { did: hostB.did, label: "Host B (practice)", dsts: [WORK_RECORD_TYPE] },
    { did: WEB_HOST_DID, label: "The inn (practice)", dsts: [WEB_VISIT_VCT], keys: [{ keyid: WEB_HOST_DID, alg: "Ed25519", publicKeyHex: Buffer.from(webHost.publicKey).toString("hex") }] },
  ]);
});

/* ── 1. kash.decision@1.3.0 schema, publisher grammar, and older readers (§3.2, §4.3, §7 #3-#5, #9) ── */

describe("TM-29 step 1 · kash.decision@1.3.0 schema, publisher grammar, and older readers (§4.3)", () => {
  test("exports KASH_DECISION_1_3_ID, ABOUT_ID_PATTERN, DECISION_ABOUT_SCHEMA, KASH_DECISION_1_3_BODY_SCHEMA and KASH_DECISION_1_3_LEXICON", () => {
    expect(getDecision13Id()).toBe("kash.decision@1.3.0");
    expect(decSchemaExports.KASH_DECISION_1_3_ID).toBe("kash.decision@1.3.0");
    expect(getAboutIdPattern()).toBeInstanceOf(RegExp);
    expect(getDecisionAboutSchema()).toBeDefined();
    expect(getDecision13BodySchema()).toBeDefined();
    const lex = getDecision13Lexicon();
    expect(lex).toBeDefined();
    expect(lex?.id).toBe("kash.decision@1.3.0");
    expect(lex?.nsid).toBe("kash.decision");
    expect(lex?.semver).toEqual({ major: 1, minor: 3, patch: 0 });
    expect(lex?.bodySchema).toBe(getDecision13BodySchema());
  });

  test("publisher grammar accepts did:kash, did:key and did:web listings (§8 adopted decision 3) and optional 64-hex hash", () => {
    const schema = getDecision13BodySchema();
    const pattern = getAboutIdPattern();
    expect(schema).toBeDefined();
    expect(pattern).toBeInstanceOf(RegExp);

    const validIds = [
      `${hostA.did}/listing/practice-room`,
      `${toDidKey(hostA.did)}/listing/practice-room`,
      "did:web:tours.example/listing/hunza-circuit",
      "did:web:host.example:org:north/listing/room-1",
      "did:web:localhost%3A8080/listing/test-1",
    ];
    for (const id of validIds) {
      expect(pattern!.test(id)).toBe(true);
      expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id } })).ok).toBe(true);
      expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id, hash: "a".repeat(64) } })).ok).toBe(true);
    }

    // Invalid hash values and extra properties are refused by the closed schema.
    const validId = validIds[0]!;
    for (const badHash of ["A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64), "", null, 123]) {
      expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id: validId, hash: badHash } })).ok).toBe(false);
    }
    expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id: validId, extra: 1 } })).ok).toBe(false);
    expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id: validId, kind: "listing" } })).ok).toBe(false);
  });

  test("schema refuses a bare DID (§7 #3), a person's record (§7 #4), a kind not on the list (§7 #5), and malformed ids", async () => {
    const schema = getDecision13BodySchema();
    const pattern = getAboutIdPattern();
    expect(schema).toBeDefined();
    expect(pattern).toBeInstanceOf(RegExp);

    const refusedIds = [
      // §7 #3: bare DIDs
      hostA.did,
      toDidKey(hostA.did),
      "did:web:tours.example",
      // §7 #4: person's records and identifiers
      "kash.id.profile",
      `${hostA.did}/person/alice`,
      `${hostA.did}/account/acct-1`,
      `${hostA.did}/booking/bk-1`,
      `${hostA.did}/seat/seat-1`,
      "mailto:alice@example.com",
      "alice@example.com",
      // §7 #5: public record kinds not on ABOUT_RECORD_KINDS
      `${hostA.did}/place/hunza`,
      `${hostA.did}/guide/skardu`,
      `${hostA.did}/rule/review-right`,
      `${hostA.did}/adoption/local`,
      `${hostA.did}/mandate/desk-seat`,
      `${hostA.did}/review/rev-1`,
      // Fragments, queries, uppercase/invalid slugs, trailing slashes
      `${hostA.did}/listing/room#key-1`,
      `${hostA.did}/listing/room?v=1`,
      `${hostA.did}/listing/room/`,
      `${hostA.did}/listing/`,
      `${hostA.did}/listing/Room-1`,
      `${hostA.did}/listing/-room`,
      `${hostA.did}/listing/room_1`,
      `${hostA.did}/listing/${"a".repeat(64)}`,
      "",
    ];

    for (const id of refusedIds) {
      expect(pattern!.test(id)).toBe(false);
      expect(validate(schema!, automaticDecision(plainBookingRule, { about: { id } })).ok).toBe(false);
      const v = await validateDecision(automaticDecision(plainBookingRule, { about: { id } }), plainBookingRule);
      expect(v.ok).toBe(false);
      expect(v.refusals.map((r) => r.code)).toContain("SHAPE");
    }
  });

  test("older readers (§4.3): frozen 1.1.0 and 1.2.0 schemas refuse about while accepting 1.3.0 bodies without about", () => {
    // Frozen schema hashes must never drift.
    expect(shapeHash(KASH_DECISION_BODY_SCHEMA)).toBe(FROZEN_DECISION_1_1_HASH);
    expect(shapeHash(KASH_DECISION_1_2_BODY_SCHEMA)).toBe(FROZEN_DECISION_1_2_HASH);

    const withoutAbout = automaticDecision(plainBookingRule);
    const withAbout = automaticDecision(plainBookingRule, { about: { id: `${hostA.did}/listing/room-a` } });

    expect(validate(KASH_DECISION_BODY_SCHEMA, withoutAbout).ok).toBe(true);
    expect(validate(KASH_DECISION_1_2_BODY_SCHEMA, withoutAbout).ok).toBe(true);
    expect(validate(KASH_DECISION_BODY_SCHEMA, withAbout).ok).toBe(false);
    expect(validate(KASH_DECISION_1_2_BODY_SCHEMA, withAbout).ok).toBe(false);

    // 1.3.0 accepts both and has a distinct shape hash.
    const schema13 = getDecision13BodySchema();
    expect(schema13).toBeDefined();
    expect(validate(schema13!, withoutAbout).ok).toBe(true);
    expect(validate(schema13!, withAbout).ok).toBe(true);
    expect(shapeHash(schema13!)).not.toBe(FROZEN_DECISION_1_2_HASH);
  });

  test("specs/schemas/decision.schema.json matches kash.decision@1.3.0", () => {
    const id = getDecision13Id();
    const lex = getDecision13Lexicon();
    expect(id).toBe("kash.decision@1.3.0");
    expect(lex).toBeDefined();
    const generated = getSchemaDefinition(id!, new LexiconRegistry().register(lex!));
    const published = readJson(SPECS, "schemas", "decision.schema.json");
    expect(published).toEqual(JSON.parse(JSON.stringify(generated)));
  });

  test("readDecision surfaces visible about and refuses/ignores a disclosure attempting to shadow visible head keys (§2.4, §4.3, §7 #12)", async () => {
    const visibleListing = `${hostA.did}/listing/honest-room`;
    const forgedListing = `${hostB.did}/listing/forged-room`;

    // Craft a decision SD-JWT carrying visible claims.decision.about AND a malicious
    // selective disclosure named "about" (plus "outcome") attempting to overwrite head keys.
    const sdJwt = await issueSdJwt({
      header: { kid: desk.did },
      claims: {
        iss: desk.did,
        iat: T0 - (T0 % DAY),
        exp: T0 + 365 * DAY,
        vct: DECISION_VCT,
        cnf: { jwk: jwkOf(guest.publicKey) },
        decision: {
          rule: { id: plainBookingRule.body.id, version: plainBookingRule.body.version, hash: plainBookingRule.hash },
          about: { id: visibleListing },
          outcome: "yes",
          automatic: true,
          practice: true,
        },
      },
      sdProperties: {
        about: { id: forgedListing },
        outcome: "no",
        reasons: ["delivered-and-accepted"],
        rows: { fired: ["delivered"], missing: [] },
        reliedOn: [H],
        decidedBy: { kind: "standing", standing: `standing:${desk.did}` },
        decidedAt: AS_OF,
        contestUntil: iso(T0 + 30 * DAY),
      },
      decoys: 1,
      signer: desk,
    });

    const read = await readDecision(sdJwt, { nowSec: T0 });
    // Either the copy is refused (null or ok: false) OR the visible head keys remain untouched.
    const aboutShadowed = read !== null && read.ok && decisionAboutOf(read.decision)?.id === forgedListing;
    const outcomeShadowed = read !== null && read.ok && read.decision.outcome === "no";
    expect(aboutShadowed).toBe(false);
    expect(outcomeShadowed).toBe(false);
  });
});

/* ── 2. validateRule checks on rule.about (§2.1, §7 #12) ─────────────────────────────────────────────── */

describe("TM-29 step 1 · validateRule enforces kash.rule@1.5.0 about invariants (§2.1, §7 #12)", () => {
  test("accepts a valid 1.5.0 receipts rule and a valid 1.5.0 own-word rule, and signs + reads back", async () => {
    const receiptsBody = bookingAboutRuleBody(desk.did);
    expect(validateRule(receiptsBody).refusals).toEqual([]);
    const receiptsRule = await signAboutRule(receiptsBody, desk);
    expect((receiptsRule.body as unknown as { about?: unknown }).about).toEqual({
      kind: "listing",
      criterion: "delivered",
      path: ["meta", "listing"],
    });

    const ownWordBody = ownWordListingRuleBody(desk.did);
    expect(validateRule(ownWordBody).refusals).toEqual([]);
    const ownWordRule = await signAboutRule(ownWordBody, desk);
    expect((ownWordRule.body as unknown as { about?: unknown }).about).toEqual({
      kind: "listing",
      criterion: "what-it-is",
      path: ["word", "fields", "listing"],
    });
  });

  test("refuses ABOUT_INVALID when about.criterion does not exist or allows predicate", () => {
    const missingCriterion = bookingAboutRuleBody(desk.did, {
      about: { kind: "listing", criterion: "no-such-criterion", path: ["meta", "listing"] },
    });
    expect(codesOf(validateRule(missingCriterion).refusals)).toContain("ABOUT_INVALID");

    const withPredicate = bookingAboutRuleBody(desk.did, { addPredicate: true });
    expect(codesOf(validateRule(withPredicate).refusals)).toContain("ABOUT_INVALID");
  });

  test("refuses ABOUT_INVALID when a receipts query omits about.path from claims or from any claim_sets option", () => {
    const omittedClaim = bookingAboutRuleBody(desk.did, { includeListingClaim: false });
    expect(codesOf(validateRule(omittedClaim).refusals)).toContain("ABOUT_INVALID");

    const missingFromClaimSet = bookingAboutRuleBody(desk.did, {
      claimSets: [
        ["profile", "shape", "windowEnd", "listing"],
        ["profile", "shape", "windowEnd"],
      ],
    });
    expect(codesOf(validateRule(missingFromClaimSet).refusals)).toContain("ABOUT_INVALID");
  });

  test("refuses ABOUT_INVALID when an own-word about.path does not point to a declared string field", () => {
    const wrongPrefix = ownWordListingRuleBody(desk.did, {
      about: { kind: "listing", criterion: "what-it-is", path: ["meta", "listing"] },
    });
    expect(codesOf(validateRule(wrongPrefix).refusals)).toContain("ABOUT_INVALID");

    const missingField = ownWordListingRuleBody(desk.did, {
      about: { kind: "listing", criterion: "what-it-is", path: ["word", "fields", "absent"] },
    });
    expect(codesOf(validateRule(missingField).refusals)).toContain("ABOUT_INVALID");

    const nonStringField = ownWordListingRuleBody(desk.did, {
      fields: { listing: "number", places: "string" },
    });
    expect(codesOf(validateRule(nonStringField).refusals)).toContain("ABOUT_INVALID");
  });

  test("refuses SHAPE for unknown kind, null wildcard path, or omitted hashPath/hashFrom", () => {
    for (const [badAbout, expectedPath] of [
      [{ kind: "place", criterion: "delivered", path: ["meta", "listing"] }, "$.about.kind"],
      [{ kind: "listing", criterion: "delivered", path: ["meta", null] }, "$.about.path"],
      [{ kind: "listing", criterion: "delivered", path: ["meta", "listing"], hashPath: ["meta", "hash"] }, "$.about.hashPath"],
      [{ kind: "listing", criterion: "delivered", path: ["meta", "listing"], hashFrom: "artifact" }, "$.about.hashFrom"],
    ] as const) {
      const v = validateRule(bookingAboutRuleBody(desk.did, { about: badAbout }));
      expect(v.ok).toBe(false);
      expect(codesOf(v.refusals)).toContain("SHAPE");
      expect(v.refusals.some((r) => r.path.startsWith(expectedPath))).toBe(true);
    }
  });
});

/* ── 3. checkPacket & route — derivation, samePublisher, missing, conflict (Option R2) (§2.2, §2.3) ── */

describe("TM-29 step 1 · checkPacket and route: derivation, publisher binding, missing and conflict", () => {
  test("a rule without about reports check.about = { state: 'none' } and route.about = null", async () => {
    const b = await bookingWithListing(hostA, guest, { listing: `${hostA.did}/listing/room-a` });
    const req = ruleRequest(plainBookingRule, { nonce: nonce("none-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule: plainBookingRule,
      request: req,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest }],
      iatUnix: T0,
    });
    const check = await checkPacket({ rule: plainBookingRule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(check)).toEqual({ state: "none" });
    const routed = await route(plainBookingRule, check, { asOf: AS_OF });
    expect(routed.route).toBe("automatic-yes");
    expect(routeAboutOf(routed)).toBeNull();
    expect(routeAboutStateOf(routed)).toBe("none");
  });

  test("review door happy path: checkPacket derives about, route carries it, decisionFromRoute copies it, issueDecision keeps it visible with _sd = 8", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did));
    const listingId = `${hostA.did}/listing/room-a`;
    const b = await bookingWithListing(hostA, guest, { listing: listingId });
    const req = ruleRequest(rule, { nonce: nonce("happy-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest }],
      iatUnix: T0,
    });

    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(check.problems).toEqual([]);
    expect(checkAboutOf(check)).toEqual({ state: "resolved", about: { id: listingId } });

    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("automatic-yes");
    expect(routeAboutOf(routed)).toEqual({ id: listingId });
    expect(routeAboutStateOf(routed)).toBe("resolved");

    const d = decisionFromRoute(routed, rule, { decidedAt: AS_OF });
    expect(decisionAboutOf(d)).toEqual({ id: listingId });
    const v = await validateDecisionWithAbout(d, rule, undefined, { about: checkAboutOf(check) });
    expect(v).toEqual({ ok: true, refusals: [] });

    const held = await issueDecision({
      body: d,
      rule,
      issuer: desk,
      holderPublicKey: doorKey.publicKey,
      iatUnix: T0,
      expUnix: T0 + 365 * DAY,
      packetAbout: check.about, // TM-29f (1)
      forAskingDoor: true, // TM-29h (6): the asking door's copy names the record
    });
    const payload = decodeJws(parseSdJwt(held)!.issuerJwt)!.payload;
    expect((payload._sd as string[]).length).toBe(DECISION_SD_SLOTS);
    expect(DECISION_SD_SLOTS).toBe(8);
    expect((payload.decision as Record<string, unknown>).about).toEqual({ id: listingId });

    // Even when presented with ZERO disclosures, `about` stays visible and cannot be stripped.
    const pres = await presentSdJwt(held, () => false, doorKey, { aud: "did:web:verifier.example", nonce: "n-zero-disc", iatUnix: T0 });
    const read = await readDecision(pres, { nowSec: T0, rule, presentedTo: { audience: "did:web:verifier.example", nonce: "n-zero-disc" } });
    expect(read?.ok).toBe(true);
    expect(read?.disclosed).toEqual([]);
    expect(decisionAboutOf(read?.decision)).toEqual({ id: listingId });
  });

  test("listing door Choice 1 (host-signed own-word carrying listing): derives about and routes to a person", async () => {
    const rule = await signAboutRule(ownWordListingRuleBody(desk.did, { automaticYes: false }));
    const listingId = `${hostA.did}/listing/hunza-house`;
    const req = ruleRequest(rule, { nonce: nonce("ownword-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [{ kind: "own-word", queryId: "what-it-is_word", fields: { listing: listingId, places: "A quiet stone guesthouse in Hunza." }, signer: hostA }],
      iatUnix: T0,
    });

    // TM-29g (8), the founder's ruling of 2026-12-12: the desk recognises the host's book key — listed for its own word on a
    // list the desk pinned — or the own word names nothing.
    const hosts = await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [OWN_WORD_VCT] }]);
    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [hosts] }, asOf: AS_OF });
    expect(check.problems).toEqual([]);
    expect(checkAboutOf(check)).toEqual({ state: "resolved", about: { id: listingId } });

    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("to-a-person");
    expect(routeAboutOf(routed)).toEqual({ id: listingId });
    expect(routeAboutStateOf(routed)).toBe("resolved");

    const signed = await decidePersonWithAbout({
      rule,
      outcome: "yes",
      reasons: ["admitted"],
      fired: routed.fired,
      missing: [],
      reliedOn: routed.reliedOn,
      packetAbout: check.about, // TM-29g (1): the check's own derivation, never one rebuilt from the route
      seat: { role: "Listing desk", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    expect(decisionAboutOf(signed)).toEqual({ id: listingId });
    const v = await validateDecisionWithAbout(signed, rule, undefined, { about: checkAboutOf(check) });
    expect(v).toEqual({ ok: true, refusals: [] });
  });

  test("another host's listing (§7 #2): Host B signing a booking naming Host A's listing conflicts and routes not-yet, never automatic-yes", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { automaticYes: true }));
    const stolenListing = `${hostA.did}/listing/room-a`;
    const forgedBooking = await bookingWithListing(hostB, guest, { listing: stolenListing });
    const req = ruleRequest(rule, { nonce: nonce("foreign-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(forgedBooking), signer: guest }],
      iatUnix: T0,
    });

    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(check)?.state).toBe("conflict");
    expect(check.problems.length).toBeGreaterThan(0);

    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("not-yet");
    expect(routeAboutOf(routed)).toBeNull();
    expect(routeAboutStateOf(routed)).toBe("conflict");
    expect(routed.fired).not.toContain("delivered");
    expect(routed.missing.map((m) => m.criterion)).toContain("delivered");

    // Automatic not-yet from route satisfies NOT_YET_NAMES_NOTHING and validates cleanly.
    const d = decisionFromRoute(routed, rule, { decidedAt: AS_OF });
    expect(d.outcome).toBe("not-yet");
    expect(decisionAboutOf(d)).toBeUndefined();
    expect((await validateDecisionWithAbout(d, rule, undefined, { about: checkAboutOf(check) })).refusals).toEqual([]);
  });

  test("another host's listing (§7 #2) via own-word: Host B naming Host A's listing conflicts and routes not-yet", async () => {
    const rule = await signAboutRule(ownWordListingRuleBody(desk.did, { automaticYes: true }));
    const req = ruleRequest(rule, { nonce: nonce("foreign-ow-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [{ kind: "own-word", queryId: "what-it-is_word", fields: { listing: `${hostA.did}/listing/hunza-house`, places: "Claimed by another host." }, signer: hostB }],
      iatUnix: T0,
    });

    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(check)?.state).toBe("conflict");

    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("not-yet");
    expect(routeAboutOf(routed)).toBeNull();
    expect(routed.missing.map((m) => m.criterion)).toContain("what-it-is");
  });

  test("another host's listing beside a valid receipt in the same packet still conflicts (never silently picks the valid one)", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { multiple: true, automaticYes: true }));
    const validB = await bookingWithListing(hostA, guest, { listing: `${hostA.did}/listing/room-a` });
    const foreignB = await bookingWithListing(hostB, guest, { listing: `${hostA.did}/listing/room-a` });
    const req = ruleRequest(rule, { nonce: nonce("foreign-mix-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [
        { kind: "artifact", queryId: "delivered", artifact: asArtifact(validB), signer: guest },
        { kind: "artifact", queryId: "delivered", artifact: asArtifact(foreignB), signer: guest },
      ],
      iatUnix: T0,
    });

    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(check)?.state).toBe("conflict");
    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("not-yet");
    expect(routeAboutOf(routed)).toBeNull();
  });

  test("two records in one packet (§7 #6): two distinct listings (same host or different hosts) conflict and route not-yet; askedForPerson stays un-grantable", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { multiple: true, automaticYes: true }));
    const b1 = await bookingWithListing(hostA, guest, { listing: `${hostA.did}/listing/room-a` });
    const b2 = await bookingWithListing(hostA, guest, { listing: `${hostA.did}/listing/room-b` });
    const b3 = await bookingWithListing(hostB, guest, { listing: `${hostB.did}/listing/room-c` });

    for (const [label, pair] of [
      ["same-host-two-listings", [b1, b2]],
      ["two-hosts-two-listings", [b1, b3]],
    ] as const) {
      const req = ruleRequest(rule, { nonce: nonce(`two-${label}`), responseUri: "https://desk.practice.invalid/in" });
      const packet = await buildPacket({
        rule,
        request: req,
        entries: pair.map((b): PacketEntry => ({ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest })),
        iatUnix: T0,
      });

      const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
      expect(checkAboutOf(check)?.state).toBe("conflict");

      const routed = await route(rule, check, { asOf: AS_OF });
      expect(routed.route).toBe("not-yet");
      expect(routeAboutOf(routed)).toBeNull();
      expect(routeAboutStateOf(routed)).toBe("conflict");
      expect(routed.missing.map((m) => m.criterion)).toContain("delivered");

      const toPerson = await route(rule, check, { asOf: AS_OF, askedForPerson: true });
      expect(toPerson.route).toBe("to-a-person");
      expect(routeAboutOf(toPerson)).toBeNull();
      expect(toPerson.missing.map((m) => m.criterion)).toContain("delivered");

      // A desk cannot hand-pick one of the two listings to issue a yes or partial. TM-29g (1): decidePerson refuses the
      // hand-built derivation itself, so nothing is signed; with the check's own (a conflict) a yes is refused too.
      const handPicked = {
        rule,
        outcome: "yes" as const,
        reasons: ["delivered-and-accepted"],
        fired: ["delivered"],
        missing: [],
        reliedOn: routed.reliedOn,
        seat: { role: "Reviews desk", did: seat.did, signer: seat },
        decidedAt: AS_OF,
      };
      await expect(decidePersonWithAbout({ ...handPicked, about: { id: `${hostA.did}/listing/room-a` } })).rejects.toThrow();
      await expect(decidePerson({ ...handPicked, packetAbout: check.about })).rejects.toThrow();

      // A person can answer not-yet or no without about (no deadlock).
      const personNo = await decidePersonWithAbout({
        rule,
        outcome: "no",
        reasons: ["not-met"],
        fired: [],
        missing: ["delivered"],
        reliedOn: routed.reliedOn,
        refusal: { unmet: ["delivered"], receiptsRead: true },
        seat: { role: "Reviews desk", did: seat.did, signer: seat },
        decidedAt: AS_OF,
      });
      expect((await validateDecisionWithAbout(personNo, rule, undefined, { about: checkAboutOf(check) })).refusals).toEqual([]);
    }
  });

  test("two distinct valid receipts naming the SAME listing agree and resolve cleanly", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { multiple: true, automaticYes: true }));
    const listingId = `${hostA.did}/listing/room-a`;
    const b1 = await bookingWithListing(hostA, guest, { listing: listingId });
    const b2 = await bookingWithListing(hostA, guest, { listing: listingId });
    const req = ruleRequest(rule, { nonce: nonce("same-twice-1"), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [
        { kind: "artifact", queryId: "delivered", artifact: asArtifact(b1), signer: guest },
        { kind: "artifact", queryId: "delivered", artifact: asArtifact(b2), signer: guest },
      ],
      iatUnix: T0,
    });

    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(check.problems).toEqual([]);
    expect(checkAboutOf(check)).toEqual({ state: "resolved", about: { id: listingId } });
    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("automatic-yes");
    expect(routeAboutOf(routed)).toEqual({ id: listingId });
  });

  test("a rule that asks for about and gets none (§7 #8): empty packet or receipt lacking/invalid meta.listing routes not-yet, never automatic-yes", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { automaticYes: true }));

    // Case A: empty packet -> state "missing", route "not-yet"
    const reqEmpty = ruleRequest(rule, { nonce: nonce("empty-1"), responseUri: "https://desk.practice.invalid/in" });
    const checkEmpty = await checkPacket({ rule, request: reqEmpty, vp_token: {}, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(checkEmpty)?.state).toBe("missing");
    const routedEmpty = await route(rule, checkEmpty, { asOf: AS_OF });
    expect(routedEmpty.route).toBe("not-yet");
    expect(routeAboutOf(routedEmpty)).toBeNull();
    expect(routeAboutStateOf(routedEmpty)).toBe("missing");

    // Case B: receipt matches FEEL condition, but meta.listing is absent or malformed (bare DID / wrong kind)
    for (const [idx, badListing] of [undefined, hostA.did, `${hostA.did}/place/hunza`, `${hostA.did}/booking/bk-1`].entries()) {
      const b = await bookingWithListing(hostA, guest, { listing: badListing });
      const req = ruleRequest(rule, { nonce: nonce(`bad-${idx}`), responseUri: "https://desk.practice.invalid/in" });
      const packet = await buildPacket({
        rule,
        request: req,
        entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest }],
        iatUnix: T0,
      });
      const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
      expect(["missing", "conflict"]).toContain(checkAboutOf(check)?.state ?? "");
      const routed = await route(rule, check, { asOf: AS_OF });
      expect(routed.route).toBe("not-yet");
      expect(routeAboutOf(routed)).toBeNull();
      expect(routed.missing.map((m) => m.criterion)).toContain("delivered");
    }
  });

  test("samePublisher across did:kash and did:key spellings (ADR-0035, §7 #12)", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { automaticYes: true }));

    // Same key: signed as did:kash, listing named under did:key -> matches
    const sameKeyListing = `${toDidKey(hostA.did)}/listing/room-a`;
    const bSame = await bookingWithListing(hostA, guest, { listing: sameKeyListing });
    const reqSame = ruleRequest(rule, { nonce: nonce("didkey-same"), responseUri: "https://desk.practice.invalid/in" });
    const pktSame = await buildPacket({
      rule,
      request: reqSame,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(bSame), signer: guest }],
      iatUnix: T0,
    });
    const chkSame = await checkPacket({ rule, request: reqSame, vp_token: pktSame.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(chkSame)).toEqual({ state: "resolved", about: { id: sameKeyListing } });
    expect((await route(rule, chkSame, { asOf: AS_OF })).route).toBe("automatic-yes");

    // Different key: signed by hostA (did:kash), listing named under hostB's did:key -> conflict
    const otherKeyListing = `${toDidKey(hostB.did)}/listing/room-a`;
    const bOther = await bookingWithListing(hostA, guest, { listing: otherKeyListing });
    const reqOther = ruleRequest(rule, { nonce: nonce("didkey-other"), responseUri: "https://desk.practice.invalid/in" });
    const pktOther = await buildPacket({
      rule,
      request: reqOther,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(bOther), signer: guest }],
      iatUnix: T0,
    });
    const chkOther = await checkPacket({ rule, request: reqOther, vp_token: pktOther.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(chkOther)?.state).toBe("conflict");
    expect((await route(rule, chkOther, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("samePublisher for did:web issuers (§7 #12): exact domain match resolves, another did:web conflicts", async () => {
    const rule = await signAboutRule(webVisitAboutRuleBody(desk.did));
    const resolveKey = makeKeyResolver(new Map(), new Map([[WEB_HOST_DID, webHost.publicKey]]));

    const issueVisit = (listing: string) =>
      issueSdJwt({
        header: { kid: `${WEB_HOST_DID}#key-1` },
        claims: {
          iss: WEB_HOST_DID,
          iat: T0 - (T0 % DAY),
          exp: T0 + 365 * DAY,
          vct: WEB_VISIT_VCT,
          cnf: { jwk: jwkOf(guest.publicKey) },
        },
        sdProperties: { listing },
        decoys: 1,
        signer: webHost,
      });

    // Own did:web listing -> resolves
    const ownListing = `${WEB_HOST_DID}/listing/terrace`;
    const reqOwn = ruleRequest(rule, { nonce: nonce("web-own"), responseUri: "https://desk.practice.invalid/in" });
    const pktOwn = await buildPacket({
      rule,
      request: reqOwn,
      entries: [{ kind: "sd-jwt", queryId: "visit", held: await issueVisit(ownListing), signer: guest }],
      iatUnix: T0,
    });
    const chkOwn = await checkPacket({ rule, request: reqOwn, vp_token: pktOwn.vp_token, ctx: { resolveKey, trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(chkOwn)).toEqual({ state: "resolved", about: { id: ownListing } });
    expect((await route(rule, chkOwn, { asOf: AS_OF })).route).toBe("automatic-yes");

    // Another did:web listing -> conflict, routes not-yet
    const otherListing = "did:web:other.example/listing/terrace";
    const reqOther = ruleRequest(rule, { nonce: nonce("web-other"), responseUri: "https://desk.practice.invalid/in" });
    const pktOther = await buildPacket({
      rule,
      request: reqOther,
      entries: [{ kind: "sd-jwt", queryId: "visit", held: await issueVisit(otherListing), signer: guest }],
      iatUnix: T0,
    });
    const chkOther = await checkPacket({ rule, request: reqOther, vp_token: pktOther.vp_token, ctx: { resolveKey, trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(chkOther)?.state).toBe("conflict");
    expect((await route(rule, chkOther, { asOf: AS_OF })).route).toBe("not-yet");
  });
});

/* ── 4. validateDecision, decisionFromRoute, decidePerson, seat signature (§2.4, §7 #1, #7, #8, #11) ── */

describe("TM-29 step 1 · validateDecision, decidePerson, decisionFromRoute and seat signature", () => {
  test("an about the evidence does not hold is refused with ABOUT_MISMATCH (§7 #1)", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did));
    const actual: PacketAboutLike = { state: "resolved", about: { id: `${hostA.did}/listing/room-a` } };

    // Forged different listing id
    const forged = automaticDecision(rule, { about: { id: `${hostA.did}/listing/room-b` } });
    const vForged = await validateDecisionWithAbout(forged, rule, undefined, { about: actual });
    expect(vForged.ok).toBe(false);
    expect(codesOf(vForged.refusals)).toContain("ABOUT_MISMATCH");

    // Omitting about when packet resolved one: a yes is refused; a not-yet names none (TM-29h (7): a refusal names no record)
    const omitted = automaticDecision(rule, {});
    const vOmitted = await validateDecisionWithAbout(omitted, rule, undefined, { about: actual });
    expect(vOmitted.ok).toBe(false);
    expect(codesOf(vOmitted.refusals)).toContain("ABOUT_MISMATCH");
    const notYet = automaticDecision(rule, { outcome: "not-yet", reasons: ["no-receipt"], rows: { fired: [], missing: ["delivered"] } });
    expect((await validateDecisionWithAbout(notYet, rule, undefined, { about: actual })).ok).toBe(true);
  });

  test("a rule with no about refuses any decision carrying about with ABOUT_MISMATCH (§7 #7)", async () => {
    const withAbout = automaticDecision(plainBookingRule, { about: { id: `${hostA.did}/listing/room-a` } });
    const vNoOpts = await validateDecision(withAbout, plainBookingRule);
    expect(vNoOpts.ok).toBe(false);
    expect(codesOf(vNoOpts.refusals)).toContain("ABOUT_MISMATCH");

    const vWithOpts = await validateDecisionWithAbout(withAbout, plainBookingRule, undefined, { about: { state: "none" } });
    expect(vWithOpts.ok).toBe(false);
    expect(codesOf(vWithOpts.refusals)).toContain("ABOUT_MISMATCH");

    // decidePerson also refuses about on a rule with no about
    await expect(
      decidePersonWithAbout({
        rule: plainBookingRule,
        outcome: "yes",
        reasons: ["delivered-and-accepted"],
        fired: ["delivered"],
        missing: [],
        reliedOn: [H],
        about: { id: `${hostA.did}/listing/room-a` },
        seat: { role: "Reviews desk", did: seat.did, signer: seat },
        decidedAt: AS_OF,
      }),
    ).rejects.toThrow();
  });

  test("rule with about: structural checks without opts.about (d91(b) issue-role path) + notChecked + invented hash refused (§2.4, §7 #8)", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did));
    const listingId = `${hostA.did}/listing/room-a`;

    // yes without about -> refused even without opts.about
    const yesNoAbout = automaticDecision(rule);
    expect(codesOf((await validateDecision(yesNoAbout, rule)).refusals)).toContain("ABOUT_MISMATCH");

    // partial without about -> refused even without opts.about
    await expect(
      decidePersonWithAbout({
        rule,
        outcome: "partial",
        reasons: ["partial-ok"],
        fired: [],
        missing: ["delivered"],
        reliedOn: [H],
        refusal: { unmet: ["delivered"], receiptsRead: true },
        seat: { role: "Reviews desk", did: seat.did, signer: seat },
        decidedAt: AS_OF,
      }),
    ).rejects.toThrow();

    // yes WITH valid about, opts.about omitted -> ok: true, and notChecked notes packet was not presented
    const yesWithAbout = automaticDecision(rule, { about: { id: listingId } });
    const vUnchecked = await validateDecision(yesWithAbout, rule);
    expect(vUnchecked.ok).toBe(true);
    expect(vUnchecked.refusals).toEqual([]);
    expect(vUnchecked.notChecked?.join(" ").toLowerCase()).toContain("about");

    // Inventing about.hash when the 1.5.0 rule asks for no hash -> ABOUT_MISMATCH
    const yesWithHash = automaticDecision(rule, { about: { id: listingId, hash: "a".repeat(64) } });
    expect(codesOf((await validateDecision(yesWithHash, rule)).refusals)).toContain("ABOUT_MISMATCH");

    // Missing packet about allows not-yet/no without about, refuses any decision carrying about
    const missingAbout: PacketAboutLike = { state: "missing", why: "no verified evidence" };
    const notYetNone = automaticDecision(rule, { outcome: "not-yet", reasons: ["no-receipt"], rows: { fired: [], missing: ["delivered"] } });
    expect((await validateDecisionWithAbout(notYetNone, rule, undefined, { about: missingAbout })).refusals).toEqual([]);
    const notYetWithAbout = { ...notYetNone, about: { id: listingId } };
    expect(codesOf((await validateDecisionWithAbout(notYetWithAbout, rule, undefined, { about: missingAbout })).refusals)).toContain("ABOUT_MISMATCH");

    // decisionFromRoute belt-and-suspenders guard: refuses automatic-yes with about === null on a rule with about
    const bogusRoute = {
      route: "automatic-yes",
      rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash },
      rows: [],
      fired: ["delivered"],
      missing: [],
      unread: [],
      reasons: ["delivered-and-accepted"],
      why: "synthetic",
      told: "automatic",
      mayAskForPerson: true,
      contestWithinDays: 30,
      reliedOn: [H],
      adoption: null,
      about: null,
      aboutState: "missing",
    } as unknown as RouteResult;
    expect(() => decisionFromRoute(bogusRoute, rule, { decidedAt: AS_OF })).toThrow();
  });

  test("the seat's signature fails if about is mutated, hashed, deleted or added after signing (§7 #11)", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { automaticYes: false }));
    const listingA = `${hostA.did}/listing/room-a`;
    const listingB = `${hostA.did}/listing/room-b`;

    const signedYes = await decidePersonWithAbout({
      rule,
      outcome: "yes",
      reasons: ["delivered-and-accepted"],
      fired: ["delivered"],
      missing: [],
      reliedOn: [H],
      packetAbout: await derivationOf(rule, listingA), // TM-29g (1): a real packet's derivation
      seat: { role: "Reviews desk", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    expect((await validateDecisionWithAbout(signedYes, rule, undefined, { about: { state: "resolved", about: { id: listingA } } })).refusals).toEqual([]);

    // Mutate about.id
    const mutatedId = { ...signedYes, about: { id: listingB } };
    expect((await validateDecision(mutatedId, rule)).refusals.map((r) => r.code)).toContain("SEAT_SIGNATURE");

    // Add/mutate about.hash
    const mutatedHash = { ...signedYes, about: { id: listingA, hash: "b".repeat(64) } };
    expect((await validateDecision(mutatedHash, rule)).refusals.map((r) => r.code)).toContain("SEAT_SIGNATURE");

    // Delete about
    const { about: _drop, ...deletedAbout } = signedYes as DecisionBody & { about?: unknown };
    expect((await validateDecision(deletedAbout, rule)).refusals.map((r) => r.code)).toContain("SEAT_SIGNATURE");

    // Sign a person 'no' without about, then add about after signing
    const signedNo = await decidePersonWithAbout({
      rule,
      outcome: "no",
      reasons: ["not-met"],
      fired: [],
      missing: ["delivered"],
      reliedOn: [],
      refusal: { unmet: ["delivered"], receiptsRead: true },
      seat: { role: "Reviews desk", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    expect((await validateDecisionWithAbout(signedNo, rule, undefined, { about: { state: "missing", why: "none" } })).refusals).toEqual([]);
    const addedAbout = { ...signedNo, about: { id: listingA } };
    expect((await validateDecision(addedAbout, rule)).refusals.map((r) => r.code)).toContain("SEAT_SIGNATURE");
  });
});

/* ── 5. Under an adoption, both ways (§2.5, §7 #10) ─────────────────────────────────────────────────── */

describe("TM-29 step 1 · under an adoption, both ways (§2.5, §7 #10)", () => {
  test("adopted 1.5.0 rule with about carries both adoption and about through routing, validation, issuance and reading", async () => {
    const rule = await signAboutRule(bookingAboutRuleBody(desk.did, { automaticYes: true }));
    const adoptionBody = practiceAdoption(anchor.did, rule, "review-local", { writeWindow: "P14D" });
    const adoption = await readAdoption(await signAdoption(adoptionBody, rule, anchor), rule);

    const listingId = `${hostA.did}/listing/adopted-room`;
    const b = await bookingWithListing(hostA, guest, { listing: listingId });
    const req = ruleRequest(rule, { nonce: nonce("adopt-1"), responseUri: "https://anchor.practice.invalid/in", adoption });
    const packet = await buildPacket({
      rule,
      request: req,
      entries: [{ kind: "artifact", queryId: "delivered", artifact: asArtifact(b), signer: guest }],
      iatUnix: T0,
    });
    const check = await checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
    expect(checkAboutOf(check)).toEqual({ state: "resolved", about: { id: listingId } });

    const routed = await route(rule, check, { asOf: AS_OF, adoption });
    expect(routed.route).toBe("automatic-yes");
    expect(routed.adoption).toEqual({ id: adoption.body.id, anchor: anchor.did, hash: adoption.hash });
    expect(routeAboutOf(routed)).toEqual({ id: listingId });

    const d = decisionFromRoute(routed, rule, { decidedAt: AS_OF });
    expect(d.adoption).toEqual({ id: adoption.body.id, hash: adoption.hash });
    expect(decisionAboutOf(d)).toEqual({ id: listingId });
    expect((await validateDecisionWithAbout(d, rule, adoption, { about: checkAboutOf(check) })).refusals).toEqual([]);

    // Tampering with or omitting about under the adoption is refused
    const swapped = { ...d, about: { id: `${hostA.did}/listing/other-room` } };
    expect(codesOf((await validateDecisionWithAbout(swapped, rule, adoption, { about: checkAboutOf(check) })).refusals)).toContain("ABOUT_MISMATCH");
    const { about: _drop, ...omitted } = d as DecisionBody & { about?: unknown };
    expect(codesOf((await validateDecisionWithAbout(omitted, rule, adoption, { about: checkAboutOf(check) })).refusals)).toContain("ABOUT_MISMATCH");

    // Anchor issues SD-JWT with both adoption and about visible, _sd = 8
    const held = await issueDecision({
      body: d,
      rule,
      adoption,
      issuer: anchor,
      holderPublicKey: doorKey.publicKey,
      iatUnix: T0,
      expUnix: T0 + 365 * DAY,
      packetAbout: check.about, // TM-29f (1)
      forAskingDoor: true, // TM-29h (6): the asking door's copy names the record
    });
    const payload = decodeJws(parseSdJwt(held)!.issuerJwt)!.payload;
    expect((payload._sd as string[]).length).toBe(DECISION_SD_SLOTS);
    const read = await readDecision(held, { nowSec: T0, rule, adoption });
    expect(read?.ok).toBe(true);
    expect(read?.decision.adoption).toEqual({ id: adoption.body.id, hash: adoption.hash });
    expect(decisionAboutOf(read?.decision)).toEqual({ id: listingId });
  });

  test("adopted rule without about refuses any decision carrying about with ABOUT_MISMATCH", async () => {
    const adoptionBody = practiceAdoption(anchor.did, plainBookingRule, "plain-review-local", { writeWindow: "P14D" });
    const adoption = await readAdoption(await signAdoption(adoptionBody, plainBookingRule, anchor), plainBookingRule);

    const withAbout = automaticDecision(plainBookingRule, {
      adoption: { id: adoption.body.id, hash: adoption.hash },
      decidedBy: { kind: "standing", standing: `standing:${anchor.did}` },
      about: { id: `${hostA.did}/listing/room-a` },
    });
    const v = await validateDecision(withAbout, plainBookingRule, adoption);
    expect(v.ok).toBe(false);
    expect(codesOf(v.refusals)).toContain("ABOUT_MISMATCH");
  });
});

/* ── 6. 1.1.0 and 1.2.0 decisions read byte for byte as before (§7 #9) ──────────────────────────────── */

describe("TM-29 step 1 · 1.1.0 and 1.2.0 decisions read byte for byte as before (§7 #9)", () => {
  test("worked 1.2.0 example (decision-person-mandate) and freshly signed 1.1.0/1.2.0 decisions keep exact fields, _sd = 8, and no about", async () => {
    const dir = join(SPECS, "attestation", "examples", "decision-person-mandate");
    const rule = await readRule(readJson<DsseEnvelope>(dir, "rule.dsse.json"));
    const mandateEnvelope = readJson<DsseEnvelope>(dir, "mandate.dsse.json");
    const body = readJson<DecisionBody>(dir, "decision.body.json");
    const copy = readFileSync(join(dir, "copy.sd-jwt.txt"), "utf8").trim();
    const context = readJson<{ checkAt: number; lender: string }>(dir, "context.json");

    expect(await validateDecision(body, rule, undefined, { mandate: mandateEnvelope })).toEqual({ ok: true, refusals: [] });
    const schema13 = getDecision13BodySchema();
    expect(schema13).toBeDefined();
    expect(validate(schema13!, body).ok).toBe(true);

    const readExample = await readDecision(copy, { nowSec: context.checkAt, rule });
    expect(readExample?.ok).toBe(true);
    expect(readExample?.issuer).toBe(context.lender);
    expect(decisionAboutOf(readExample?.decision)).toBeUndefined();

    // Fresh 1.1.0 person decision without about validates under 1.1.0, 1.2.0, and 1.3.0, and issues with _sd = 8.
    const hiring = await readRule(await signRule(hiringRule({ author: desk.did, predicateIssuer: otherIssuer.did, assessorList: `${otherIssuer.did}#assessors` }), desk));
    const person = await decidePerson({
      rule: hiring,
      outcome: "yes",
      reasons: ["meets-all"],
      fired: hiring.body.criteria.map((c) => c.id),
      missing: [],
      reliedOn: [H],
      seat: { role: "Hiring lead", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    expect("about" in person).toBe(false);
    expect(validate(KASH_DECISION_BODY_SCHEMA, person).ok).toBe(true);
    expect(validate(KASH_DECISION_1_2_BODY_SCHEMA, person).ok).toBe(true);
    expect(validate(schema13!, person).ok).toBe(true);
    const held = await issueDecision({
      body: person,
      rule: hiring,
      issuer: desk,
      holderPublicKey: guest.publicKey,
      iatUnix: T0,
      expUnix: T0 + 365 * DAY,
    });
    expect((decodeJws(parseSdJwt(held)!.issuerJwt)!.payload._sd as string[]).length).toBe(DECISION_SD_SLOTS);
    const readFresh = await readDecision(held, { nowSec: T0, rule: hiring });
    expect(readFresh?.ok).toBe(true);
    expect(decisionAboutOf(readFresh?.decision)).toBeUndefined();
  });
});
