/**
 * A declared decision — `decision.declared/1` (KS-A1; ADR-0050 §2; `specs/attestation/README.md` §2.6a).
 *
 * An organisation's own word that it decided on one receipt it was given, under no published rule. It is a
 * `kash.attestation` record of truth under the tag the record already has, whose `profile` is
 * `decision.declared/1`: a profile of the one record type, never a new tag, and no registry row changed (d59(e)).
 * It is an **assurance** — the one kind a single party signs against another attestation, with its own liability
 * — it names **one receipt by its content address**, it says *accepted*, it carries pinned words saying no
 * published rule is cited, and the organisation alone signs it, as itself.
 *
 * **Organisations only.** The format cannot tell a person's key from an organisation's, so the declarer must be
 * shown to be one: a `did:web` (an organisation signing as itself on its own domain: the format's convention,
 * d62(d)2–3), or a `did:kash` that a pinned, current trust list lists for the attestation tag (d91(f)). No other key
 * signs it, it names no second party, and no field it carries can name or describe a person: the statement is
 * pinned, there are no reasons, and the reference is a hash alone.
 *
 * **Two values.** The reader gives back the declarer and, when the receipt is presented beside it, the receipt's
 * issuer, each as one name. A declaration is by someone other than the receipt's producer when it is `ok` and the
 * two differ; whether two names are one party is not something a signature can show (d26), and it is said so.
 *
 * Pure and offline: a `did:web`'s key is the caller's to fetch, and a trust list is the caller's, already checked.
 */

import { isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { findPersonIdentity } from "@kashscript/lexicons/extensions/public";
import { parseEnvelope, verifyEnvelope, type DsseEnvelope, type DsseSignature } from "../dsse";
import { askedOnce, heldToItsName, namedKey } from "../check-keys";
import { base64ToBytes } from "../ed25519";
import { AttestError } from "../errors";
import { currentTrustLists, lookupListing, type TrustListReport } from "../holder/trust-list";
import { canonicalSignerOf, resolveVerificationKey, type VerifyKey } from "../signing";
import { checkAttestation, type AttestationFaultCode, type Checked, type Fault } from "./faults";
import { ATTESTATION_DST, payloadSha256, verifyAttestationRecord, type RecordProblemCode } from "./forms";
import { KASH_ATTESTATION_1_1_BODY_SCHEMA, type AttestationBody, type AttestationOutcome } from "./lexicon";
import { validate } from "@kashscript/lexicons/schema";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** The profile's name: given by RW-22's note, written by the kernel lane before any real one is made. */
export const DECLARED_DECISION_PROFILE = "decision.declared/1" as const;
/** The statement, pinned: version 1 cites no rule, and says so in these words alone (ADR-0050 §2.4). */
export const DECLARED_DECISION_STATEMENT = "Decided on the receipt this record names, under no published rule." as const;

export type DeclaredDecisionFaultCode =
  | "DECLARED_PROFILE"
  | "DECLARED_KIND"
  | "DECLARED_OUTCOME"
  | "DECLARED_REFERENCE"
  | "DECLARED_STATEMENT"
  | "DECLARED_REASONS"
  | "DECLARED_SUBJECT"
  | "DECLARED_MANDATE"
  | "DECLARED_PERSON_IDENTITY"
  | "DECLARER_NOT_AN_ORGANISATION";

const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** One name for a signer: the did:kash of a key a keyid names, else the keyid without its fragment (a did:web). */
const nameOf = (keyid: string): string => canonicalSignerOf(keyid) ?? keyid.split("#")[0]!;
const isDidWeb = (did: string): boolean => did.startsWith("did:web:");

/**
 * The profile's rules, on a body whose shape validates (`kash.attestation@1.1.0`). Pure: no clock, no key, no
 * network. `listed`: a pinned, current trust list lists the body's `did:kash` issuer for the attestation tag —
 * the caller's reading, which `verifyDeclaredDecision` makes from the lists it is given.
 */
export function declaredDecisionFaults(body: AttestationBody, opts: { readonly listed?: boolean } = {}): readonly Fault<DeclaredDecisionFaultCode>[] {
  const out: Fault<DeclaredDecisionFaultCode>[] = [];
  const add = (code: DeclaredDecisionFaultCode, message: string): void => {
    out.push({ code, message });
  };
  if (body.profile !== DECLARED_DECISION_PROFILE) {
    add("DECLARED_PROFILE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a declared decision's profile is ${DECLARED_DECISION_PROFILE}${body.profile === undefined ? ", and this body names none" : `, not ${body.profile}`}`) : "");
  }
  if (body.kind !== "assurance") {
    add("DECLARED_KIND", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a declared decision is an assurance — one organisation's own word, with its own liability, against another attestation — never a receipt, a finding or a contest (d91(a))") : "");
  }
  if (body.outcome !== "accepted") {
    add(
      "DECLARED_OUTCOME",
      (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("version 1 declares accepted alone: refused is a person's no or a contest's (d84 P3; d91(a)), a finding is countersigned by the doer (d43), and a not yet would need reasons and keep a trace of someone's not being accepted (d49)") : "",
    );
  }
  const ref = body.reference;
  if (ref.kind !== "attestation" || ref.id !== undefined || ref.version !== undefined) {
    add("DECLARED_REFERENCE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a declared decision names one receipt and nothing else — {kind: attestation, sha256}, with no id and no version — and version 1 cites no rule (ADR-0050 §2.4)") : "");
  }
  if (body.statement !== DECLARED_DECISION_STATEMENT) {
    add("DECLARED_STATEMENT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`its statement is the pinned words, exactly: "${DECLARED_DECISION_STATEMENT}" — free words could name or describe a person, and a format cannot read a name`) : "");
  }
  if (body.reasons !== undefined) {
    add("DECLARED_REASONS", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a declared decision carries no reasons: a code can describe a person without naming one, and the format cannot tell which") : "");
  }
  if (body.counterparty !== undefined || body.counterpartyMandate !== undefined || body.grade !== undefined) {
    add("DECLARED_SUBJECT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a declared decision names no party but its declarer: a counterparty, its mandate or its grade would name someone the decision is about") : "");
  }
  if (body.mandate !== undefined) {
    add("DECLARED_MANDATE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an organisation signs its declaration as itself, under no mandate: a delegate's key may be a person's, as a seat's is") : "");
  }
  if (body.credentialStatus !== undefined) {
    // A URL is read for an email address only, as everywhere in the kernel (findPersonIdentity).
    const hit = findPersonIdentity(body.credentialStatus.statusListCredential);
    if (hit !== null) add("DECLARED_PERSON_IDENTITY", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`its status list's address holds ${hit.what} — the list is the declarer's own, and no address of it names a person`) : "");
  }
  if (!isDidWeb(body.issuer) && opts.listed !== true) {
    add(
      "DECLARER_NOT_AN_ORGANISATION",
      (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("nothing shows this declarer is an organisation: a did:kash is a key, which anyone can make — a declarer is a did:web, or a did:kash that a pinned, current trust list lists for the attestation tag (d91(f))") : "",
    );
  }
  return out;
}

/**
 * The shape (`kash.attestation@1.1.0`, of which every 1.0.0 body is one), the one record type's rules (§2.2),
 * then the profile's. The conformance cases' reference (`specs/attestation/tck/decision.declared@1`).
 */
export function checkDeclaredDecision(value: unknown, opts: { readonly listed?: boolean } = {}): Checked<AttestationBody, AttestationFaultCode | DeclaredDecisionFaultCode> {
  const base = checkAttestation(value);
  if (base.body === null) return base;
  const faults = [...base.faults, ...declaredDecisionFaults(base.body, opts)];
  return { ok: faults.length === 0, body: base.body, faults };
}

/** The body a record of truth's payload holds, when it reads and its shape validates; else null. Throws nothing but the runtime's own failure to make room (KS-B2). */
function shapedBody(value: unknown): AttestationBody | null {
  if (!isPlainObject(value) || value.payloadType !== ATTESTATION_DST || typeof value.payload !== "string") return null;
  try {
    const v = validate<AttestationBody>(KASH_ATTESTATION_1_1_BODY_SCHEMA, JSON.parse(new TextDecoder().decode(base64ToBytes(value.payload))) as unknown);
    return v.ok ? v.value : null;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}

/** Whether a value is a record of truth whose payload names `decision.declared/1` — the CLI's dispatch. Throws nothing but the runtime's own failure to make room (KS-B2). */
export function isDeclaredDecision(value: unknown): boolean {
  if (!isPlainObject(value) || value.payloadType !== ATTESTATION_DST || typeof value.payload !== "string" || !Array.isArray(value.signatures)) return false;
  try {
    const json: unknown = JSON.parse(new TextDecoder().decode(base64ToBytes(value.payload)));
    return isPlainObject(json) && json.profile === DECLARED_DECISION_PROFILE;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return false;
  }
}

export interface DeclaredDecisionOptions {
  /**
   * As `verifyAttestationRecord`'s: a `did:web` declarer's key comes from here — the caller fetches its DID document;
   * this never does. It is asked once for each keyid. A self-certifying keyid resolves as itself wherever this has no
   * answer for it, so a receipt's own parties check with no lookup. Default: self-certifying keys only.
   *
   * **Answer a keyid with a fragment only when the DID document lists that very id** (KS-A1b): a declaration may be
   * signed under its declarer's bare DID, or under a fragment this answers for, and a fragment can carry free words.
   */
  readonly resolveKey?: (keyid: string) => VerifyKey | null;
  /** Trust lists already checked (`verifyTrustList`). A `did:kash` declarer must be listed by a pinned, current one for the attestation tag. */
  readonly trustLists?: readonly TrustListReport[];
  /** The time a listing is read at, unix seconds. Default: the clock. */
  readonly nowSec?: number;
  /** The declaration this one corrects, when the checker holds it. */
  readonly superseded?: DsseEnvelope;
  /**
   * The receipt it names, presented beside it, with any mandate the receipt's own check needs. `record` is the envelope
   * or its JSON text, as the declaration's is. `resolveKey` gives a `did:web` party of the receipt its key: it is asked
   * for the receipt alone, and never for the declaration (KS-A1b). Without one, the resolver above answers for both.
   */
  readonly receipt?: {
    readonly record: DsseEnvelope | string;
    readonly mandate?: DsseEnvelope;
    readonly counterpartyMandate?: DsseEnvelope;
    readonly resolveKey?: (keyid: string) => VerifyKey | null;
  };
}

export type DeclaredDecisionProblemCode =
  | RecordProblemCode
  | DeclaredDecisionFaultCode
  | "DECLARED_SIGNERS"
  /** A declaration not marked practice, on a receipt that is (KS-A1b). The receipt itself is right: the three below say it is not. */
  | "DECLARED_ON_PRACTICE"
  | "RECEIPT_NOT_A_RECEIPT"
  | "RECEIPT_MISMATCH"
  | "RECEIPT_DOES_NOT_CHECK";

export interface DeclaredDecisionProblem {
  readonly code: DeclaredDecisionProblemCode;
  readonly message: string;
}

export interface DeclaredDecisionCheck {
  readonly ok: boolean;
  /** The body the payload holds, when its shape validates — what the record says, whether or not it checks. */
  readonly body: AttestationBody | null;
  /** SHA-256 hex of the payload bytes, when they read. */
  readonly contentId: string | null;
  /** The organisation that declares: the record's issuer, as one name. Given only when the check is ok. */
  readonly declarer: string | null;
  /** How the declarer was shown to be an organisation: by being a did:web, or by a pinned listing. Null when neither. */
  readonly declarerShownBy: "did:web" | "trust-list" | null;
  /** The receipt it was made on: the SHA-256 its reference names. */
  readonly receipt: string | null;
  /** The receipt's issuer, its producer, as one name: when the receipt was presented beside it, is the one named, checks, and is a receipt. Else null. */
  readonly receiptIssuer: string | null;
  readonly outcome: AttestationOutcome | null;
  /** Every problem found; none hides another. */
  readonly problems: readonly DeclaredDecisionProblem[];
  /** What this check could not decide, in words — never a pass by silence. */
  readonly notChecked: readonly string[];
}

const NOT_A_RECORD_OF_TRUTH =
  (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("what was presented as the receipt is not a record of truth under application/vnd.kash.attestation+json — version 1 reads no countersigned record as the receipt (ADR-0050 §2.5)") : "";

/** Why a text is not one envelope, in `parseEnvelope`'s words, which repeat nothing the text holds. */
const whyNotOneEnvelope = (err: unknown): string => (err instanceof AttestError ? err.message.replace(/^\[[A-Z_]+\]\s*/, "") : (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the text does not read as an envelope") : "");

/** A caller's keys, and a self-certifying keyid as itself wherever they have no answer for it. */
const orItself =
  (given: ((keyid: string) => VerifyKey | null) | undefined): ((keyid: string) => VerifyKey | null) =>
  (keyid) =>
    given?.(keyid) ?? resolveVerificationKey(keyid);

/**
 * The receipt beside a declaration: the one named, a record of truth that checks, and a receipt. Its issuer's one
 * name, or null with the problem said. A real declaration on a practice receipt is refused (KS-A1b), and the
 * receipt's issuer still given: the receipt is right, and the declaration is not.
 */
async function readReceipt(
  declaration: AttestationBody,
  presented: NonNullable<DeclaredDecisionOptions["receipt"]>,
  resolveKey: (keyid: string) => VerifyKey | null,
  problems: DeclaredDecisionProblem[],
  notChecked: string[],
): Promise<string | null> {
  let r: unknown = presented.record;
  if (typeof r === "string") {
    try {
      r = parseEnvelope(r);
    } catch (err) {
      rethrowIfOutOfRoom(err);
      problems.push({ code: "RECEIPT_NOT_A_RECEIPT", message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${NOT_A_RECORD_OF_TRUTH}; its text is not one envelope — ${whyNotOneEnvelope(err)}`) : "" });
      return null;
    }
  }
  if (!isPlainObject(r) || r.payloadType !== ATTESTATION_DST || typeof r.payload !== "string" || !Array.isArray(r.signatures)) {
    problems.push({ code: "RECEIPT_NOT_A_RECEIPT", message: NOT_A_RECORD_OF_TRUTH });
    return null;
  }
  const envelope = r as unknown as DsseEnvelope;
  let sha: string;
  try {
    sha = await payloadSha256(envelope);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    problems.push({ code: "RECEIPT_NOT_A_RECEIPT", message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("what was presented as the receipt has a payload that does not read") : "" });
    return null;
  }
  if (sha !== declaration.reference.sha256) {
    problems.push({ code: "RECEIPT_MISMATCH", message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the receipt presented is not the one this declaration names: the SHA-256 of its payload differs") : "" });
    return null;
  }
  const check = await verifyAttestationRecord(envelope, {
    resolveKey,
    ...(presented.mandate !== undefined ? { mandate: presented.mandate } : {}),
    ...(presented.counterpartyMandate !== undefined ? { counterpartyMandate: presented.counterpartyMandate } : {}),
  });
  if (!check.ok || check.body === null) {
    problems.push({ code: "RECEIPT_DOES_NOT_CHECK", message: `the receipt named does not check: ${[...new Set(check.problems.map((p) => p.code))].join(", ")}` });
    return null;
  }
  if (check.body.kind !== "receipt") {
    problems.push({
      code: "RECEIPT_NOT_A_RECEIPT",
      message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the record named is a${check.body.kind === "assurance" ? "n" : ""} ${check.body.kind}, not a receipt: a declaration is made on the other side's acceptance — never on a contest, which is its subject's own word, a finding, or another declaration`) : "",
    });
    return null;
  }
  if (check.body.practice === true && declaration.practice !== true) {
    problems.push({
      code: "DECLARED_ON_PRACTICE",
      message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the receipt is marked practice and this declaration is not: a real declaration never stands on a practice receipt — a practice declaration may name any receipt, and reads as practice") : "",
    });
  }
  if (isDidWeb(check.body.issuer) || (check.body.counterparty !== undefined && isDidWeb(check.body.counterparty))) {
    // The parties are not named: the reader gives back the receipt's issuer, and never who accepted it.
    notChecked.push("that a key given for one of the receipt's did:web parties is the one its domain publishes — this reader fetches nothing");
  }
  return nameOf(check.body.issuer);
}

/** A text that is not one envelope: nothing in it was read, and its words are not repeated. */
const notOneEnvelope = (why: string): DeclaredDecisionCheck => ({
  ok: false,
  body: null,
  contentId: null,
  declarer: null,
  declarerShownBy: null,
  receipt: null,
  receiptIssuer: null,
  outcome: null,
  problems: [{ code: "MALFORMED", message: why }],
  notChecked: ["everything else — the text is not one envelope, so nothing in it was read"],
});

/**
 * The stranger's check of a declared decision, offline (ADR-0050 §2.5). In order, each problem listed and none
 * hiding another: the record of truth's own check (`verifyAttestationRecord`); the profile's rules on the body,
 * when its shape validates, even where the one record type's fail; the signers — every signature is under the
 * declarer's bare name, and checks; and the receipt, when presented: under the attestation tag, the one named, a
 * record of truth that checks with the same keys, or its own where it is given some, and its own mandates, a receipt,
 * and marked practice only where the declaration is.
 *
 * `record` is the envelope, or its JSON text. Give the text where there is one: only it can show that a member was
 * named twice, which is `MALFORMED` (`parseEnvelope`). A member DSSE does not define is ignored in either, and none
 * of it is in what this gives back (KS-A1b).
 */
export async function verifyDeclaredDecision(record: DsseEnvelope | string, opts: DeclaredDecisionOptions = {}): Promise<DeclaredDecisionCheck> {
  if (typeof record === "string") {
    let envelope: DsseEnvelope;
    try {
      envelope = parseEnvelope(record);
    } catch (err) {
      rethrowIfOutOfRoom(err);
      return notOneEnvelope(whyNotOneEnvelope(err));
    }
    return verifyDeclaredDecision(envelope, opts);
  }
  // Asked once for each keyid, so the answer that lets a fragment stand is the one its signature is checked with.
  const given = opts.resolveKey === undefined ? undefined : askedOnce(opts.resolveKey);
  const resolveKey = orItself(given);
  const base = await verifyAttestationRecord(record, { resolveKey, ...(opts.superseded !== undefined ? { superseded: opts.superseded } : {}) });
  const problems: DeclaredDecisionProblem[] = [...base.problems];
  // The one record type names a counterparty's independence; a declaration has none, and names the producer's instead.
  const notChecked = base.notChecked.filter((n) => !n.startsWith("whether the counterparty is independent"));
  const body = shapedBody(record);
  let declarerShownBy: DeclaredDecisionCheck["declarerShownBy"] = null;
  let receiptIssuer: string | null = null;

  if (body !== null) {
    const web = isDidWeb(body.issuer);
    // Listed: a pinned, current entry for the tag whose scope names no references (KS-A1, the fresh read). An entry
    // scoped to references lists its issuer against those alone, and a declaration is made on a receipt, which no
    // such scope names. A sanction anywhere still stands over every listing (lookupListing, over all the lists).
    const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
    const lists = opts.trustLists ?? [];
    const unscoped = (from: readonly TrustListReport[]): boolean => {
      const m = lookupListing(body.issuer, ATTESTATION_DST, from, now).listing;
      return m !== null && m.pinned && m.scope === "unscoped";
    };
    const listed =
      !web && lookupListing(body.issuer, ATTESTATION_DST, lists, now).listing?.pinned === true && (unscoped(lists) || currentTrustLists(lists).some((l) => unscoped([l])));
    declarerShownBy = web ? "did:web" : listed ? "trust-list" : null;
    problems.push(...declaredDecisionFaults(body, { listed }));

    const signatures: readonly unknown[] = Array.isArray(record.signatures) ? record.signatures : [];
    // Under its bare name (KS-A1b): the DID the body names, exactly; or, for a did:web, a fragment of it for which the
    // caller's own resolver answered that exact keyid, as the DID document lists it. A key that names itself has no
    // document to list one in, so a did:kash's fragment names nothing, and could carry free words.
    const itsOwnName = (keyid: string): boolean => {
      if (keyid === body.issuer) return true;
      if (!web || !keyid.startsWith(`${body.issuer}#`)) return false;
      try {
        return (given?.(keyid) ?? null) !== null;
      } catch (err) {
        rethrowIfOutOfRoom(err);
        return false; // a resolver that throws gave no answer; the base check has said so
      }
    };
    // Every signature is the declarer's and checks (KS-A1, the fresh read): one under its name that does not check
    // is another key's, or words — DSSE's "one signature verifies" would let it ride, and its bytes could carry a name.
    const held = (keyid: string): VerifyKey | null => {
      const k = resolveKey(keyid);
      const named = k === null ? null : heldToItsName(keyid, namedKey(k));
      return named === null ? null : named.key;
    };
    const checks = async (s: Record<string, unknown>): Promise<boolean> => {
      try {
        return (await verifyEnvelope({ payloadType: record.payloadType, payload: record.payload, signatures: [s as unknown as DsseSignature] }, held)).verifiedKeyids.length === 1;
      } catch (err) {
        rethrowIfOutOfRoom(err);
        if (isAlgorithmUnsupported(err)) throw err; // as the base check does (KS-B3)
        return false;
      }
    };
    let others = 0;
    let unchecked = 0;
    let checked = 0;
    for (const s of signatures) {
      if (!(isPlainObject(s) && typeof s.keyid === "string" && itsOwnName(s.keyid))) others++;
      else if (await checks(s)) checked++;
      else unchecked++;
    }
    // Where none of the declarer's checks, ISSUER_SIGNATURE says so already.
    if (checked > 0) others += unchecked;
    if (others > 0) {
      problems.push({
        code: "DECLARED_SIGNERS",
        message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${others === 1 ? "a signature is not the declarer's, or does not check" : `${others} signatures are not the declarer's, or do not check`} — an organisation alone signs its declaration, as itself and under its bare name (a did:web's fragment counts only where the resolver given answers for that exact keyid); a second key may be a person's`) : "",
      });
    }

    if (opts.receipt !== undefined) {
      // Its own resolver, when it has one, and never the declaration's beside it: a key is held to the record it was given for.
      const receiptKeys = opts.receipt.resolveKey === undefined ? resolveKey : orItself(opts.receipt.resolveKey);
      receiptIssuer = await readReceipt(body, opts.receipt, receiptKeys, problems, notChecked);
    } else {
      notChecked.push("the receipt's issuer — the receipt was not presented beside the declaration");
      if (body.practice !== true) notChecked.push("whether the receipt it names is a practice record — the receipt was not presented beside the declaration, and a real declaration never stands on a practice receipt");
    }
    notChecked.push(
      "that the decision was made as declared — a declaration is its declarer's own word; the machinery is warranted, never a fact (d91)",
      "whether the declarer and the receipt's producer are independent — two names can be one party, and a signature shows a key, not who holds it (d26)",
      `whether it is still in force — its expiresAt (${body.expiresAt}) is the declarer's own, and is not read against the clock here (KS-A1, the fresh read)`,
    );
    if (web) notChecked.push(`that the key given for ${body.issuer} is the one its domain publishes — this reader fetches nothing`);
  }

  let contentId = base.contentId;
  if (contentId === null && isPlainObject(record) && typeof record.payload === "string") {
    try {
      contentId = await payloadSha256(record);
    } catch (err) {
      rethrowIfOutOfRoom(err);
      contentId = null;
    }
  }
  const ok = problems.length === 0;
  return {
    ok,
    body,
    contentId,
    declarer: ok && body !== null ? nameOf(body.issuer) : null,
    declarerShownBy,
    receipt: body?.reference.sha256 ?? null,
    receiptIssuer,
    outcome: body?.outcome ?? null,
    problems,
    notChecked,
  };
}
