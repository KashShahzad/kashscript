/**
 * `kash.decision@1.1.0` — the decision receipt's shape (moved here from
 * `@kashscript/lexicons` in KS-Q1b).
 *
 * **Why here.** A decision is the person's own record: a credential they hold,
 * issued to them and shown by their choice. d59 makes lexicons the home of
 * public, organisation-authored records — so the decision's shape lives with
 * the package that issues and checks it, as attest owns the predicate
 * credential's. It is built with the lexicons' schema DSL, and never published
 * as a record.
 *
 * 1.1.0 adds `adoption`: the anchor's adoption the decision was made under
 * (d85(d)). A 1.0.0 decision is a 1.1.0 decision without one.
 *
 * 1.2.0 (RW-14) lets `decidedBy` cite the mandate its signature was made under
 * (d91(a)). A 1.1.0 decision is a 1.2.0 decision without one.
 *
 * 1.3.0 (TM-29; ADR-0042) lets a decision name the public record it is about
 * (`about`), when its rule (`kash.rule@1.5.0`) declares one. The id is derived
 * from the packet's verified evidence — never typed by the desk — and sits in
 * the copy's visible head, so no presentation can strip it. A 1.2.0 decision
 * is a 1.3.0 decision without one.
 */

import type { LexiconDef } from "@kashscript/lexicons/registry";
import { S, type ObjectSchema } from "@kashscript/lexicons/schema";
import { ABOUT_RECORD_KINDS, DECISION_OUTCOMES, type DecisionOutcome } from "@kashscript/lexicons/extensions/door";
import { PUBLISHER_DID_SOURCE, SLUG_SOURCE } from "@kashscript/lexicons/extensions/refs";

export const KASH_DECISION_NSID = "kash.decision" as const;
/** The 1.1.0 id, frozen. The newest is {@link KASH_DECISION_1_2_ID}. */
export const KASH_DECISION_ID = "kash.decision@1.1.0" as const;

/** A citation of the mandate a signature was made under (1.2.0). */
export interface MandateCitation {
  /** `<principal DID>/mandate/<slug>`. */
  readonly id: string;
  /** SHA-256 hex of the mandate envelope's signed payload bytes. */
  readonly hash: string;
}

/** `mandate` is 1.2.0's, and only a person's decision carries one; a 1.1.0 body never does. */
export type DecidedBy =
  | { readonly kind: "standing"; readonly standing: string }
  | { readonly kind: "person"; readonly role: string; readonly seat: string; readonly signature: string; readonly mandate?: MandateCitation };

export interface DecisionBody {
  readonly rule: { readonly id: string; readonly version: number; readonly hash: string };
  /** The anchor's adoption the door decided under. Absent at the rule author's own door. */
  readonly adoption?: { readonly id: string; readonly hash: string };
  /** The public record this decision is about (1.3.0, TM-29) — derived from the packet, only under a rule that declares `about`. */
  readonly about?: DecisionAbout;
  readonly outcome: DecisionOutcome;
  /** Codes from the rule's reasons. At least one — node rule 11. */
  readonly reasons: readonly string[];
  readonly rows: { readonly fired: readonly string[]; readonly missing: readonly string[] };
  /** SHA-256 hex of each receipt relied on. Never the receipt. */
  readonly reliedOn: readonly string[];
  readonly decidedBy: DecidedBy;
  readonly automatic: boolean;
  /** A refusal or a partial grant names the unmet criterion and that the receipts were read (P3). */
  readonly refusal?: { readonly unmet: readonly string[]; readonly receiptsRead: true };
  readonly decidedAt: string;
  readonly contestUntil: string;
  readonly practice?: boolean;
}

const B58_DID = "did:kash:[1-9A-HJ-NP-Za-km-z]{32,48}";
const HEX64 = S.string({ pattern: /^[0-9a-f]{64}$/ });
const SLUG = S.string({ pattern: /^[a-z0-9][a-z0-9-]{0,62}$/ });
const ISO = S.string({ format: "iso8601" });

export const KASH_DECISION_BODY_SCHEMA: ObjectSchema = S.object(
  {
    rule: S.object({ id: S.string({ pattern: new RegExp(`^${B58_DID}/rule/[a-z0-9][a-z0-9-]{0,62}$`) }), version: S.number({ integer: true, min: 1 }), hash: HEX64 }, ["id", "version", "hash"]),
    adoption: S.optional(S.object({ id: S.string({ pattern: new RegExp(`^${B58_DID}/adoption/[a-z0-9][a-z0-9-]{0,62}$`) }), hash: HEX64 }, ["id", "hash"])),
    outcome: S.enum(...DECISION_OUTCOMES),
    reasons: S.array(SLUG, { minItems: 1, maxItems: 32 }),
    rows: S.object({ fired: S.array(SLUG, { maxItems: 32 }), missing: S.array(SLUG, { maxItems: 32 }) }, ["fired", "missing"]),
    reliedOn: S.array(HEX64, { maxItems: 256 }),
    decidedBy: S.union(
      S.object({ kind: S.literal("standing"), standing: S.string({ pattern: new RegExp(`^standing:${B58_DID}$`) }) }, ["kind", "standing"]),
      S.object(
        { kind: S.literal("person"), role: S.string({ minLength: 1, maxLength: 64 }), seat: S.string({ format: "did-ks" }), signature: S.string({ pattern: /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/, maxLength: 1024 }) },
        ["kind", "role", "seat", "signature"],
      ),
    ),
    automatic: S.boolean(),
    refusal: S.optional(S.object({ unmet: S.array(SLUG, { minItems: 1, maxItems: 32 }), receiptsRead: S.literal(true) }, ["unmet", "receiptsRead"])),
    decidedAt: ISO,
    contestUntil: ISO,
    practice: S.optional(S.boolean()),
  },
  ["rule", "outcome", "reasons", "rows", "reliedOn", "decidedBy", "automatic", "decidedAt", "contestUntil"],
);

/** For JSON Schema export and tooling only — a decision is never registered for publishing. */
export const KASH_DECISION_LEXICON: LexiconDef = {
  id: KASH_DECISION_ID,
  nsid: KASH_DECISION_NSID,
  semver: { major: 1, minor: 1, patch: 0 },
  bodySchema: KASH_DECISION_BODY_SCHEMA,
  title: "A decision receipt",
  description:
    "The outcome under one version of a rule (and the anchor's adoption it was made under), its reasons, the rows that fired and the hashes of the receipts relied on — never their content. The person's own record: signed to them, never published.",
};

/* ── kash.decision@1.2.0 — the mandate a signature was made under (RW-14) ── */

/**
 * d91(a): *every signature that is not the principal's own cites its mandate, with scope and expiry.*
 * A person's decision carries two signatures — the deciding organisation's on the copy, and the seat's
 * over the body — and the seat's is not the organisation's own. 1.2.0 lets it cite the mandate it signed
 * under, by id and by the SHA-256 of the mandate's signed bytes (`kash.mandate@1.0.0`,
 * `@kashscript/attest/attestation`; `specs/attestation/README.md` §1.6). A standing decision carries no
 * citation: its copy is signed by the deciding organisation's own key (`issueDecision`), so nothing signs
 * under a mandate there — a desk signing with a key of its own is open (§4). A 1.1.0 body is a 1.2.0 body;
 * 1.1.0 stays frozen and refuses the field.
 */
export const KASH_DECISION_1_2_ID = "kash.decision@1.2.0" as const;

/** A mandate's id: its principal's DID, then `/mandate/<slug>` — a `did:kash`, or a `did:web` (d91(e), d97(h)). */
export const MANDATE_ID_PATTERN = /^(?:did:kash:[1-9A-HJ-NP-Za-km-z]{32,48}|did:web:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?:%3A[0-9]{1,5})?(?::[A-Za-z0-9._-]{1,64}){0,8})\/mandate\/[a-z0-9][a-z0-9-]{0,62}$/;

const MANDATE_CITATION = S.object({ id: S.string({ pattern: MANDATE_ID_PATTERN }), hash: HEX64 }, ["id", "hash"]);

export const KASH_DECISION_1_2_BODY_SCHEMA: ObjectSchema = S.object(
  {
    ...KASH_DECISION_BODY_SCHEMA.properties,
    decidedBy: S.union(
      S.object({ kind: S.literal("standing"), standing: S.string({ pattern: new RegExp(`^standing:${B58_DID}$`) }) }, ["kind", "standing"]),
      S.object(
        {
          kind: S.literal("person"),
          role: S.string({ minLength: 1, maxLength: 64 }),
          seat: S.string({ format: "did-ks" }),
          signature: S.string({ pattern: /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/, maxLength: 1024 }),
          mandate: S.optional(MANDATE_CITATION),
        },
        ["kind", "role", "seat", "signature"],
      ),
    ),
  },
  KASH_DECISION_BODY_SCHEMA.required,
);

/** For JSON Schema export and tooling only — a decision is never registered for publishing. */
export const KASH_DECISION_1_2_LEXICON: LexiconDef = {
  id: KASH_DECISION_1_2_ID,
  nsid: KASH_DECISION_NSID,
  semver: { major: 1, minor: 2, patch: 0 },
  bodySchema: KASH_DECISION_1_2_BODY_SCHEMA,
  title: "A decision receipt, citing the mandate its signature was made under",
  description:
    "kash.decision@1.1.0, whose person's decidedBy may cite the mandate the seat signed under (d91(a)), by id and by the SHA-256 of its signed bytes. A 1.1.0 body is a 1.2.0 body. The person's own record: signed to them, never published.",
};

/* ── kash.decision@1.3.0 — what the decision is about (TM-29) ─────────── */

/**
 * TM-29 (ADR-0042): a decision at a door whose rule declares `about`
 * (`kash.rule@1.5.0`) names the one public record its packet's verified
 * evidence named — a reviews desk's yes says *which listing* the review right
 * is for, so the host it concerns can read the decision without reading the
 * person's evidence. The id is **derived, never typed**: `checkPacket` reads it
 * at the rule's path from every verified receipt of the rule's criterion,
 * refuses an id its signer does not publish (publisher equals issuer), and
 * resolves exactly one or none. It sits in the copy's **visible head**, beside
 * the rule and the outcome, so no presentation can strip it (RW-15's shape).
 * A 1.2.0 body is a 1.3.0 body; 1.1.0 and 1.2.0 stay frozen and refuse it.
 */
export const KASH_DECISION_1_3_ID = "kash.decision@1.3.0" as const;

/** The public record a decision is about (TM-29): derived from the packet's verified evidence, never typed by the desk. */
export interface DecisionAbout {
  /** `<publisher DID>/<kind>/<slug>` — a kind in `ABOUT_RECORD_KINDS` (only a listing today). Never a person, an account or a booking. */
  readonly id: string;
  /** SHA-256 hex of the record's signed bytes, when a rule version that derives one exists. `kash.rule@1.5.0` derives none (ADR-0042 §8, adopted decision 2). */
  readonly hash?: string;
}

/**
 * A record id a decision may be about: a publisher under a standard method — `did:web`, `did:key`,
 * or the `did:kash` house spelling, `kash.listing@1.1.0`'s grammar (ADR-0035; d97(h)) — then one
 * allowed kind, then a slug. Never a bare DID, never a fragment or query.
 */
export const ABOUT_ID_PATTERN = new RegExp(`^${PUBLISHER_DID_SOURCE}\\/(?:${ABOUT_RECORD_KINDS.join("|")})\\/${SLUG_SOURCE}$`);

export const DECISION_ABOUT_SCHEMA: ObjectSchema = S.object(
  { id: S.string({ pattern: ABOUT_ID_PATTERN }), hash: S.optional(HEX64) },
  ["id"],
);

export const KASH_DECISION_1_3_BODY_SCHEMA: ObjectSchema = S.object(
  { ...KASH_DECISION_1_2_BODY_SCHEMA.properties, about: S.optional(DECISION_ABOUT_SCHEMA) },
  KASH_DECISION_1_2_BODY_SCHEMA.required,
);

/**
 * TM-29f (3): the copy's visible head, closed — `rule`, `adoption`, `about`, `outcome`, `automatic`, `practice`
 * and nothing else, each in the 1.3.0 body's own shape. `readDecision` reads a copy whose head is outside it as
 * not ok: a head key a reader does not know is never carried through as if it were understood (§4.3's soft edge).
 */
export const KASH_DECISION_HEAD_SCHEMA: ObjectSchema = S.object(
  {
    rule: KASH_DECISION_1_3_BODY_SCHEMA.properties.rule!,
    adoption: KASH_DECISION_1_3_BODY_SCHEMA.properties.adoption!,
    about: KASH_DECISION_1_3_BODY_SCHEMA.properties.about!,
    outcome: KASH_DECISION_1_3_BODY_SCHEMA.properties.outcome!,
    automatic: KASH_DECISION_1_3_BODY_SCHEMA.properties.automatic!,
    practice: KASH_DECISION_1_3_BODY_SCHEMA.properties.practice!,
  },
  ["rule", "outcome", "automatic"],
);

/** For JSON Schema export and tooling only — a decision is never registered for publishing. */
export const KASH_DECISION_1_3_LEXICON: LexiconDef = {
  id: KASH_DECISION_1_3_ID,
  nsid: KASH_DECISION_NSID,
  semver: { major: 1, minor: 3, patch: 0 },
  bodySchema: KASH_DECISION_1_3_BODY_SCHEMA,
  title: "A decision receipt, naming the public record it is about",
  description:
    "kash.decision@1.2.0 plus an optional about: the one public record the packet's verified evidence named (kash.rule@1.5.0's about), derived by the engine and never typed by the desk, visible in the copy's head. A 1.2.0 body is a 1.3.0 body. The person's own record: signed to them, never published.",
};
