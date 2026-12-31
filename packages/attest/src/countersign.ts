/**
 * Countersign — the two-signature bundle and its free, offline verifier.
 *
 * ECOSYSTEM decision 26: a record signed only by the party it describes is
 * self-attestation. Decision 41 states the consequence as a rule — **two
 * signatures or it is not proof**. This module owns the *artifact* half of that
 * mechanic: the container, the four signed shapes inside it, and the one
 * function a stranger runs to check the whole thing. The *ceremony* half (the
 * request, the one-click signing path, the per-relationship key) lives in
 * `@kashscript/identity-server`, which depends on this package — never the
 * reverse.
 *
 * ── Why the verifier is here ────────────────────────────────────────────────
 * Decision 27 rule 4: verification is free and unmonopolised. attest is the
 * Apache-2.0 package a stranger installs and the home of the standalone CLI, so
 * the check lands here and nothing above it may ever gate it.
 *
 * ── The shape ───────────────────────────────────────────────────────────────
 * The countersignature is an ORDINARY DSSE signature appended to the subject
 * envelope's `signatures[]`, over `PAE(payloadType, payload)` — byte-identical
 * to what the first signer signed. Consequences worth stating:
 *
 *   • **No new envelope format, and no new DST for the thing being signed.** Any
 *     existing DSSE envelope becomes countersignable as it stands.
 *   • **Both keys resolve offline.** A `did:kash` and a `did:key` are
 *     self-certifying (ADR-0003, ADR-0035): two spellings of one key, and each
 *     yields the public key — and its type, Ed25519 or P-256 (ADR-0020) — with
 *     no registry, no lookup and no network: decision 28's "never build
 *     anything whose verification requires us", satisfied structurally rather
 *     than by policy. The algorithm comes from the key.
 *
 * A raw Ed25519 signature carries no time and no context, so the countersigner
 * makes a second signature with the SAME key: an **acceptance** Kash-Event that
 * binds the request, the subject digest, the key's custody class and the moment
 * of signing. One click, two signatures, one key.
 *
 * ── The container is trusted for nothing ────────────────────────────────────
 * `CountersignBundle` is unsigned. Every part inside it carries its own
 * signature and every binding between the parts is checked by digest, so an
 * attacker who rewrites the container can only produce a bundle that fails.
 *
 * ── Signers are keys, not spellings (AU-3, A7-02) ──────────────────────────
 * `did:kash:X`, `did:kash:X#c` and the `did:key` of the same key resolve to one
 * key, so they are one signer: every count and every independence check here
 * compares the canonical `did:kash` of the key a keyid resolves to
 * (`canonicalSignerOf`), and the report names signers in that form. A party
 * named by `did:key` asks, accepts and withdraws as one named by `did:kash`
 * does (KS-B2). The requester's own acceptance is a
 * signature over its own claim — never a countersignature: it is reported as
 * `independent: false`, it never makes the two-signature proof, and a bundle
 * whose only verifying acceptance is the requester's own fails as
 * `COUNTERSIGNER_IS_REQUESTER`. Whether the requester signed the subject at all
 * is a fact in the report (`requesterSignedSubject`), not a rule: a cohort
 * record's requester does; an organisation requesting on its doer's record
 * does not.
 *
 * ── Signers are keys somebody is shown to hold (KS-H1) ─────────────────────
 * A P-256 (ECDSA) signature does not by itself show which key made it. So a
 * key whose signature over the subject verifies is counted only when somebody
 * is shown to hold it: an Ed25519 key; the requester, when the request's own
 * signature verifies under it; a countersigner, when its acceptance's own
 * signature does; or a key the record's own bytes name (`./held`). Every count
 * and every comparison of signers reads that set. When two or more keys verify
 * and fewer than two are shown to be held, the bundle fails as
 * `KEY_NOT_SHOWN_HELD`, and a note names the keys left out. One key alone is
 * counted as it is: with no second key, there is no count to doubt.
 *
 * ── Never a throw (AU-3, A7-04) ─────────────────────────────────────────────
 * Anyone can append a junk sibling signature, or hand over bytes that are not
 * JSON, to a record somebody else signed. `verifyCountersignBundle` returns a
 * report for every input — `MALFORMED_BUNDLE` for what cannot be read — and
 * throws for none. An algorithm the runtime does not have (`ALG_UNAVAILABLE`)
 * is reported as `RUNTIME_CANNOT_CHECK`. The one thing that comes through is the
 * runtime's own failure to make room for a buffer or a text, as itself (KS-B2):
 * it is no answer about the bundle, and `isOutOfRoom` of `@kashscript/identity-core`
 * tells it from one.
 *
 * ── Honest limits, carried in the report rather than in a footnote ──────────
 *   • `signedAtUnix` is the countersigner's own claim about when they signed.
 *     Inside the window it is consistent, not proven; a lie there is a lie under
 *     their own signature. Public-log witnessing (`./witness`) is the hardening
 *     path — this module invents nothing of its own.
 *   • Absence of a withdrawal cannot be proven offline. The report says "none
 *     presented", never "none exists". Revocation without a centre is the open
 *     problem decision 28 names; see ADR-0018 for what this does and does not
 *     answer.
 *   • A key whose custody is `delegated-mint` was generated by somebody other
 *     than its signer. Records signed under one are **not subject-held**, and
 *     the report says so on every run. Custody an acceptance does not state is
 *     `unknown` — never read as subject-held (AU-3, A7-05).
 */

import { canonicalizeBytes, isAlgorithmUnsupported, rethrowIfOutOfRoom, verifyEventForKey } from "@kashscript/identity-core";
import type { KashEventSignature, SignedKashEvent } from "@kashscript/identity-core";
import { sha256Hex } from "./chain";
import { base64ToBytes } from "./ed25519";
import { verifyEnvelope, type DsseEnvelope } from "./dsse";
import { heldSigners } from "./held";
import { artifactNestsTooDeep } from "./holder/record-id";
import { NESTS_TOO_DEEP } from "./json-depth";
import { canonicalSignerOf, resolveVerificationKey } from "./signing";
import { isDateable } from "./unix-time";
import {
  DST_KEY_CLAIM,
  verifyKeyClaim,
  verifySuccessionSet,
  type CountersignKeyClaim,
  type CountersignKeyClaimBody,
  type CountersignKeyClaimReport,
  type KeyClaim,
} from "./succession";

// Key succession moved to ./succession in PL-2 (both paths, any algorithm);
// re-exported here so every name this module published stays where it was.
export { DST_KEY_CLAIM, verifyKeyClaim };
export type { CountersignKeyClaim, CountersignKeyClaimBody, CountersignKeyClaimReport };

/* ── Format + domain-separation tags ───────────────────────────────────── */

/** Format id of the container. Also the CLI's auto-detect discriminant. */
export const COUNTERSIGN_BUNDLE_FORMAT = "kashscript-countersign/1" as const;

/**
 * The longest window a request may give (KS-Q4; d84 P6: short-lived approval
 * links): 90 days. identity-server never mints a longer one; a checker refuses
 * one, whoever made it, so the ceiling holds for every implementation.
 */
export const COUNTERSIGN_MAX_TTL_SECONDS = 90 * 24 * 60 * 60;

/** DST of the holder's request. Registered in `./dst`. */
export const DST_COUNTERSIGN_REQUEST = "kash-countersign-request-v1\n" as const;
/** DST of the counterparty's acceptance. */
export const DST_COUNTERSIGN_ACCEPTANCE = "kash-countersign-v1\n" as const;
/** DST of the holder's withdrawal. */
export const DST_COUNTERSIGN_WITHDRAWAL = "kash-countersign-withdrawal-v1\n" as const;

/**
 * Where the signing key came from — carried INSIDE the signed acceptance so a
 * verifier reads it without asking anyone.
 *
 *   • `subject-generated` — minted on the signer's own device and never
 *     transmitted. Decision 27 rule 1 holds.
 *   • `delegated-mint` — minted by a server, relay or operator and conveyed to
 *     the signer (the `issueGuestDid` path, and the only path open to a
 *     counterparty whose phone cannot hold a key). Whoever minted it may still
 *     hold a copy, so a record signed under one is **not subject-held**. Saying
 *     otherwise would be exactly the unqualified claim decision 11 forbids.
 */
export type KeyCustody = "subject-generated" | "delegated-mint";

/** What a verifier reports: the two words a signer may write, or `unknown` for an acceptance that states none, or anything else (AU-3, A7-05). Only `subject-generated` is subject-held. */
export type ReportedKeyCustody = KeyCustody | "unknown";

/* ── The signed shapes ─────────────────────────────────────────────────── */

/** One line the counterparty reads before deciding. Nothing else is disclosed. */
export interface CountersignDisclosure {
  readonly label: string;
  readonly value: string;
}

/**
 * The holder's request.
 *
 * It names **no counterparty**: possession of the link is the address. A
 * durable recipient identifier here would be a correlation key across every
 * book in the ecosystem, which decision 41's *separate identifiers per
 * relationship* exists to prevent.
 */
export interface CountersignRequestBody {
  /** `csr_<32hex>` — SHA-256 of the capability secret, truncated. Holding the id
   *  does not let you sign; only the secret opens the request. */
  readonly requestId: string;
  readonly requesterDid: string;
  /** The subject envelope's `payloadType`, bound so a request cannot be moved. */
  readonly subjectPayloadType: string;
  /** SHA-256 over the subject envelope's exact payload bytes. */
  readonly subjectDigestSha256: string;
  /** One plain sentence — what the counterparty is being asked to sign. */
  readonly statement: string;
  readonly disclosures: readonly CountersignDisclosure[];
  /** 32 random bytes, base64. Freshness, and part of the request digest. */
  readonly nonceB64: string;
  readonly issuedAtUnix: number;
  readonly expiresAtUnix: number;
  /** An opaque, requester-scoped label. With `requesterDid` it is the salt a
   *  wallet derives its per-relationship signing key from. Never a person. */
  readonly relationshipContext: string;
  /** Optional: an address THE HOLDER controls where withdrawals may be
   *  published. Never ours, never fetched by any verifier here. */
  readonly withdrawalFeed?: string | null;
}

/** A Kash-Event: `{header, body}` canonicalized, DST-prefixed, Ed25519-signed. */
export interface SignedCountersignRequest {
  readonly header: Readonly<Record<string, unknown>>;
  readonly body: CountersignRequestBody;
  readonly signature: KashEventSignature;
}

/** What the counterparty asserts, alongside the DSSE countersignature itself. */
export interface CountersignAcceptanceBody {
  readonly act: "countersign";
  readonly requestId: string;
  /** SHA-256 over JCS(`{header, body}`) of the signed request. Binds the nonce,
   *  the statement, the disclosures and the window in one value — tamper with
   *  any of them and this stops matching. */
  readonly requestDigestSha256: string;
  readonly subjectPayloadType: string;
  readonly subjectDigestSha256: string;
  readonly countersignerDid: string;
  readonly keyCustody: KeyCustody;
  readonly signedAtUnix: number;
}

export interface SignedCountersignAcceptance {
  readonly header: Readonly<Record<string, unknown>>;
  readonly body: CountersignAcceptanceBody;
  readonly signature: KashEventSignature;
}

/** A holder withdrawing a request. Presented, never looked up. */
export interface CountersignWithdrawalBody {
  readonly act: "withdraw";
  readonly requestId: string;
  readonly requestDigestSha256: string;
  readonly withdrawnAtUnix: number;
}

export interface SignedCountersignWithdrawal {
  readonly header: Readonly<Record<string, unknown>>;
  readonly body: CountersignWithdrawalBody;
  readonly signature: KashEventSignature;
}

/* ── The container ─────────────────────────────────────────────────────── */

/**
 * The artifact a stranger verifies. **Unsigned on purpose** — see the module
 * header. `subject` is an ordinary DSSE envelope carrying two or more
 * signatures over the same bytes.
 */
export interface CountersignBundle {
  readonly formatVersion: typeof COUNTERSIGN_BUNDLE_FORMAT;
  readonly subject: DsseEnvelope;
  readonly request: SignedCountersignRequest;
  readonly acceptances: readonly SignedCountersignAcceptance[];
  readonly withdrawal?: SignedCountersignWithdrawal | null;
  /** Key-succession claims, either path (`./succession`). */
  readonly keyClaims?: readonly KeyClaim[];
}

/* ── Verification ──────────────────────────────────────────────────────── */

export type CountersignFailureReason =
  | "MALFORMED_BUNDLE"
  | "REQUEST_DST_MISMATCH"
  | "REQUEST_SIGNATURE_INVALID"
  | "SUBJECT_TYPE_MISMATCH"
  | "SUBJECT_DIGEST_MISMATCH"
  | "SUBJECT_SIGNATURE_INVALID"
  | "NOT_COUNTERSIGNED"
  /** Two or more keys' signatures over the subject verify, but fewer than two of those keys are shown to be held by anyone: a P-256 signature does not by itself show which key made it (KS-H1). */
  | "KEY_NOT_SHOWN_HELD"
  | "ACCEPTANCE_DST_MISMATCH"
  | "ACCEPTANCE_SIGNATURE_INVALID"
  | "ACCEPTANCE_BINDING_MISMATCH"
  | "SIGNED_OUTSIDE_WINDOW"
  /** The request's own window is longer than any approval link may be open (KS-Q4: 90 days). */
  | "REQUEST_WINDOW_TOO_LONG"
  | "COUNTERSIGNER_NOT_IN_ENVELOPE"
  /** Every acceptance that verifies is the requester's own key — a signature over its own claim, never a countersignature (d26; AU-3, A7-02). */
  | "COUNTERSIGNER_IS_REQUESTER"
  /** The request was withdrawn before the acceptance was signed: a status over it. A bundle's `reason` only where nothing else is wrong with the bundle (KS-B2). */
  | "WITHDRAWN_BEFORE_SIGNING"
  | "WITHDRAWAL_SIGNATURE_INVALID"
  | "KEY_CLAIM_INVALID"
  /** This runtime cannot run a key's algorithm (older browsers lack Ed25519). Nothing was judged. */
  | "RUNTIME_CANNOT_CHECK";

/** Per-acceptance verdict. Every field is an independent fact, not a summary. */
export interface CountersignAcceptanceReport {
  /** The signer in canonical form — the `did:kash` of the key its `countersignerDid` resolves to. */
  readonly countersignerDid: string;
  readonly signedAtUnix: number;
  /** `subject-generated`, `delegated-mint`, or `unknown` when the acceptance states neither. */
  readonly keyCustody: ReportedKeyCustody;
  /** True only for `subject-generated`. The honest form of "the subject holds the key". */
  readonly subjectHeldKey: boolean;
  /** This key is not the requester's. Only an independent acceptance is a countersignature; the requester's own is a signature over its own claim (d26). */
  readonly independent: boolean;
  /** The acceptance Kash-Event's own signature verified. */
  readonly acceptanceSignatureOk: boolean;
  /** It binds this request (id + digest) and this subject (type + digest). */
  readonly bindingOk: boolean;
  /** `issuedAtUnix <= signedAtUnix <= expiresAtUnix`, the three of them numbers: a request with anything else at either end was never open (KS-B2). */
  readonly inWindow: boolean;
  /** This key's DSSE signature over the subject's PAE bytes verified, and the key is counted there: one of `subjectVerifiedKeyids` (KS-H1). */
  readonly countersignedSubject: boolean;
  readonly ok: boolean;
  readonly reason: CountersignFailureReason | null;
  /**
   * This acceptance's place in the bundle: it is `bundle.acceptances[index]`. What is no acceptance at all has no report,
   * so its neighbours' places in `report.acceptances` are not the bundle's; this one always is (KS-B2).
   */
  readonly index: number;
}

export interface CountersignVerifyReport {
  readonly ok: boolean;
  readonly formatVersion: string;
  readonly requestId: string | null;
  /** The requester in canonical form. */
  readonly requesterDid: string | null;
  readonly requestSignatureOk: boolean;
  readonly requestDigestSha256: string | null;
  readonly subjectPayloadType: string | null;
  readonly subjectDigestSha256: string | null;
  readonly subjectSignatureOk: boolean;
  /** The distinct keys that signed the subject, each in canonical form — one entry per key, whatever the envelope's spellings. Where two or more keys signed, only those somebody is shown to hold (KS-H1). */
  readonly subjectVerifiedKeyids: readonly string[];
  /** Distinct keys that signed the same bytes, each shown to be held (KS-H1). `< 2` is not proof (d41). */
  readonly independentSignatureCount: number;
  /** Two or more distinct keys over the bytes, each shown to be held, and at least one acceptance that verifies and is not the requester's own. */
  readonly twoSignatureProof: boolean;
  /** The requester's key is among the subject's counted signers (`subjectVerifiedKeyids`). A fact, not a rule: an organisation may request on its doer's record. */
  readonly requesterSignedSubject: boolean;
  /** One for each acceptance that can be read, in the bundle's order. For the bundle's own entry, go by its `index` and never by its place here. */
  readonly acceptances: readonly CountersignAcceptanceReport[];
  readonly withdrawalPresented: boolean;
  readonly withdrawalSignatureOk: boolean | null;
  readonly withdrawnBeforeSigning: boolean;
  readonly keyClaims: readonly CountersignKeyClaimReport[];
  /** Plain-language facts a reader must not have to infer. Always non-empty. */
  readonly notes: readonly string[];
  /**
   * The first fault found, or null when there is none. A withdrawal hides no other (KS-B2): `WITHDRAWN_BEFORE_SIGNING`
   * is the reason only where every other check passes, so a reader that keeps such a bundle as *withdrawn* keeps no
   * acceptance that nobody signed.
   */
  readonly reason: CountersignFailureReason | null;
  /** Every fault found, each once, in the order found; empty exactly when `ok`. */
  readonly reasons: readonly CountersignFailureReason[];
}

/** SHA-256 over JCS(`{header, body}`) — the value an acceptance binds to. */
export async function countersignRequestDigest(
  request: Pick<SignedCountersignRequest, "header" | "body">,
): Promise<string> {
  return sha256Hex(canonicalizeBytes({ header: request.header, body: request.body }));
}

/** Verify one Kash-Event under an expected DST and an expected signer DID.
 *  The DST is asserted, not merely used: a valid signature re-labelled with a
 *  different tag would otherwise sail through (the cross-prefix attack the
 *  Indus token tests already cover). */
async function verifyKashEventAs(
  event: SignedKashEvent,
  expectedDst: string,
  signerDid: string,
): Promise<{ ok: boolean; dstOk: boolean }> {
  const dstOk = event.signature?.dst === expectedDst;
  if (!dstOk) return { ok: false, dstOk: false };
  // Read out of the name itself, offline: a `did:kash` or a `did:key`, Ed25519 or P-256 as it declares. A name that is no key verifies nothing.
  const key = resolveVerificationKey(signerDid);
  if (key === null) return { ok: false, dstOk: true };
  try {
    // The algorithm comes from the signer's own name, never from `signature.alg`.
    return { ok: await verifyEventForKey(event, key), dstOk: true };
  } catch (err) {
    rethrowIfOutOfRoom(err);
    if (isAlgorithmUnsupported(err)) throw err;
    return { ok: false, dstOk: true };
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function malformed(note: string): CountersignVerifyReport {
  return {
    ok: false,
    formatVersion: COUNTERSIGN_BUNDLE_FORMAT,
    requestId: null,
    requesterDid: null,
    requestSignatureOk: false,
    requestDigestSha256: null,
    subjectPayloadType: null,
    subjectDigestSha256: null,
    subjectSignatureOk: false,
    subjectVerifiedKeyids: [],
    independentSignatureCount: 0,
    twoSignatureProof: false,
    requesterSignedSubject: false,
    acceptances: [],
    withdrawalPresented: false,
    withdrawalSignatureOk: null,
    withdrawnBeforeSigning: false,
    keyClaims: [],
    notes: [note],
    reason: "MALFORMED_BUNDLE",
    reasons: ["MALFORMED_BUNDLE"],
  };
}

/**
 * Verify a countersign bundle end to end, offline.
 *
 * No network, no registry, no key material passed in: every public key comes
 * out of a `did:kash` or `did:key` already inside the artifact. Any input returns a
 * report — `MALFORMED_BUNDLE` for what cannot be read, a junk sibling
 * signature or a request body no signer could have signed included — so a
 * caller handling untrusted files has one code path (AU-3, A7-04). A runtime
 * that cannot run a key's algorithm returns `RUNTIME_CANNOT_CHECK` — never
 * invalid, and never a throw; one that has no memory for a moment throws its
 * own error (KS-B2), which says nothing of the bundle.
 */
export async function verifyCountersignBundle(
  bundle: CountersignBundle,
): Promise<CountersignVerifyReport> {
  try {
    return await verifyCountersignBundleInner(bundle);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    if (isAlgorithmUnsupported(err)) {
      return {
        ...malformed("this runtime cannot run a signature algorithm this bundle needs (Ed25519 arrived late in some browsers) — nothing was judged; check it in Node 22+ or a current browser"),
        reason: "RUNTIME_CANNOT_CHECK",
        reasons: ["RUNTIME_CANNOT_CHECK"],
      };
    }
    return malformed(`the bundle cannot be read: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function verifyCountersignBundleInner(
  bundle: CountersignBundle,
): Promise<CountersignVerifyReport> {
  if (!isPlainObject(bundle)) return malformed("bundle is not an object");
  if (artifactNestsTooDeep({ kind: "countersign-bundle", value: bundle })) return malformed(`the bundle ${NESTS_TOO_DEEP}`);
  if (bundle.formatVersion !== COUNTERSIGN_BUNDLE_FORMAT) {
    return malformed(`unknown formatVersion: ${JSON.stringify(bundle.formatVersion)}`);
  }
  const { subject, request } = bundle;
  if (
    !isPlainObject(subject) ||
    typeof subject.payloadType !== "string" ||
    typeof subject.payload !== "string" ||
    !Array.isArray(subject.signatures)
  ) {
    return malformed("bundle.subject is not a DSSE envelope");
  }
  if (!isPlainObject(request) || !isPlainObject(request.body)) {
    return malformed("bundle.request is not a signed request");
  }
  const acceptances = Array.isArray(bundle.acceptances) ? bundle.acceptances : [];

  const notes: string[] = [];
  /** Every fault, each once, in the order found. */
  const faults = new Set<CountersignFailureReason>();
  const fail = (r: CountersignFailureReason): void => {
    faults.add(r);
  };

  /* -- 1. the subject envelope: who signed these exact bytes? ------------ */
  let payloadBytes: Uint8Array;
  try {
    payloadBytes = base64ToBytes(subject.payload);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return malformed("bundle.subject.payload is not valid base64");
  }
  const subjectDigest = await sha256Hex(payloadBytes);
  const dsse = await verifyEnvelope(subject, resolveVerificationKey);
  // Signers are counted by the key they resolve to: `did:kash:X` and `did:kash:X#c` are one (AU-3, A7-02).
  const canonical = (keyid: string): string => canonicalSignerOf(keyid) ?? keyid;
  const verifiedKeys = [...new Set(dsse.verifiedKeyids.map(canonical))];
  const subjectSignatureOk = verifiedKeys.length > 0;
  if (!subjectSignatureOk) fail("SUBJECT_SIGNATURE_INVALID");
  if (dsse.payloadJson === undefined) {
    notes.push("the subject's payload is not JSON — this check judged its bytes only; a wallet or a desk reads no record in it");
  }

  /* -- 2. the request: does the holder stand behind it? ------------------ */
  const body = request.body as CountersignRequestBody;
  const requesterDid = typeof body.requesterDid === "string" ? canonical(body.requesterDid) : null;
  const requestCheck = await verifyKashEventAs(
    request as SignedKashEvent,
    DST_COUNTERSIGN_REQUEST,
    body.requesterDid,
  );
  if (!requestCheck.dstOk) fail("REQUEST_DST_MISMATCH");
  else if (!requestCheck.ok) fail("REQUEST_SIGNATURE_INVALID");

  if (body.subjectPayloadType !== subject.payloadType) fail("SUBJECT_TYPE_MISMATCH");
  if (body.subjectDigestSha256 !== subjectDigest) fail("SUBJECT_DIGEST_MISMATCH");
  // A link open longer than the ceiling is a standing claim on somebody, whoever minted it (KS-Q4).
  if (typeof body.issuedAtUnix === "number" && typeof body.expiresAtUnix === "number" && body.expiresAtUnix - body.issuedAtUnix > COUNTERSIGN_MAX_TTL_SECONDS) {
    fail("REQUEST_WINDOW_TOO_LONG");
    notes.push(`the request was open for ${Math.round((body.expiresAtUnix - body.issuedAtUnix) / 86_400)} days — longer than any approval link may be (${COUNTERSIGN_MAX_TTL_SECONDS / 86_400} days)`);
  }

  // Text, a list and nothing at all compare as numbers do, and would pass the ceiling above unread (KS-B2). So would two
  // numbers no clock reaches, a moment apart: nothing is signed at a time that no date holds (KS-B3).
  const windowReads = isDateable(body.issuedAtUnix) && isDateable(body.expiresAtUnix);

  const requestDigest = await countersignRequestDigest(request);

  /* -- 3. the withdrawal, if one was presented -------------------------- */
  const withdrawal = bundle.withdrawal ?? null;
  let withdrawalSignatureOk: boolean | null = null;
  let withdrawnBeforeSigning = false;
  if (withdrawal !== null) {
    // Whatever stands there was presented: what is no object was signed by nobody, and does not verify (KS-B3).
    const check = await verifyKashEventAs(
      withdrawal as unknown as SignedKashEvent,
      DST_COUNTERSIGN_WITHDRAWAL,
      body.requesterDid,
    );
    const bindsRequest =
      withdrawal.body?.requestId === body.requestId &&
      withdrawal.body?.requestDigestSha256 === requestDigest;
    withdrawalSignatureOk = check.ok && bindsRequest;
    if (!withdrawalSignatureOk) {
      fail("WITHDRAWAL_SIGNATURE_INVALID");
      notes.push("a withdrawal was presented but does not verify against this request");
    } else if (typeof withdrawal.body?.withdrawnAtUnix !== "number") {
      // Its requester's own, and with no time to set against a signing: it withdraws nothing, and that is said (KS-B3).
      notes.push("the withdrawal presented says no time that reads, so nothing shows whether it came before a signing");
    }
  }

  /* -- 4. each acceptance: first its own signature ---------------------- */
  // A malformed acceptance keeps its place (null), so the first fault in bundle order stays the reason.
  const checked: ({ ab: CountersignAcceptanceBody; signerDid: string; check: { ok: boolean; dstOk: boolean } } | null)[] = [];
  for (const acceptance of acceptances) {
    if (!isPlainObject(acceptance) || !isPlainObject(acceptance.body)) {
      checked.push(null);
      continue;
    }
    const ab = acceptance.body as unknown as CountersignAcceptanceBody;
    const signerDid = typeof ab.countersignerDid === "string" ? canonical(ab.countersignerDid) : "";
    const check = await verifyKashEventAs(
      acceptance as unknown as SignedKashEvent,
      DST_COUNTERSIGN_ACCEPTANCE,
      ab.countersignerDid,
    );
    checked.push({ ab, signerDid, check });
  }

  /* -- 4a. which of the subject's signers somebody is shown to hold (KS-H1) -- */
  // A key that signed the request or an acceptance naming it is held by whoever signed that. With fewer than two
  // keys over the bytes nothing is counted twice, and the one is counted as it is.
  const signedTheirName = new Set<string>();
  if (requestCheck.ok && requesterDid !== null) signedTheirName.add(requesterDid);
  for (const c of checked) if (c !== null && c.check.ok && c.signerDid !== "") signedTheirName.add(c.signerDid);
  const held = verifiedKeys.length < 2 ? verifiedKeys : heldSigners(verifiedKeys, { payload: payloadBytes, signedTheirName });
  const requesterSignedSubject = requesterDid !== null && held.includes(requesterDid);

  /* -- 4b. each acceptance's verdict ------------------------------------- */
  const acceptanceReports: CountersignAcceptanceReport[] = [];
  for (const [index, c] of checked.entries()) {
    if (c === null) {
      fail("MALFORMED_BUNDLE");
      continue;
    }
    const { ab, signerDid, check } = c;
    // Custody is what the acceptance states, read exactly; anything else is unknown (AU-3, A7-05).
    const custody: ReportedKeyCustody = ab.keyCustody === "subject-generated" ? "subject-generated" : ab.keyCustody === "delegated-mint" ? "delegated-mint" : "unknown";
    const bindingOk =
      ab.act === "countersign" &&
      ab.requestId === body.requestId &&
      ab.requestDigestSha256 === requestDigest &&
      ab.subjectPayloadType === subject.payloadType &&
      ab.subjectDigestSha256 === subjectDigest;
    const inWindow =
      windowReads &&
      typeof ab.signedAtUnix === "number" &&
      ab.signedAtUnix >= body.issuedAtUnix &&
      ab.signedAtUnix <= body.expiresAtUnix;
    const countersignedSubject = signerDid !== "" && held.includes(signerDid);
    const independent = signerDid !== "" && signerDid !== requesterDid;

    let entryReason: CountersignFailureReason | null = null;
    if (!check.dstOk) entryReason = "ACCEPTANCE_DST_MISMATCH";
    else if (!check.ok) entryReason = "ACCEPTANCE_SIGNATURE_INVALID";
    else if (!bindingOk) entryReason = "ACCEPTANCE_BINDING_MISMATCH";
    else if (!inWindow) entryReason = "SIGNED_OUTSIDE_WINDOW";
    else if (!countersignedSubject) entryReason = "COUNTERSIGNER_NOT_IN_ENVELOPE";

    // A withdrawal only bites when it predates the signing it is set against.
    // Signing a request nobody showed you had been withdrawn is not a fault of
    // the counterparty — but a verifier holding both must still see the order.
    if (
      entryReason === null &&
      withdrawal !== null &&
      withdrawalSignatureOk === true &&
      typeof withdrawal.body?.withdrawnAtUnix === "number" &&
      withdrawal.body.withdrawnAtUnix < ab.signedAtUnix
    ) {
      entryReason = "WITHDRAWN_BEFORE_SIGNING";
      withdrawnBeforeSigning = true;
    }

    if (entryReason !== null) fail(entryReason);
    acceptanceReports.push({
      countersignerDid: signerDid,
      signedAtUnix: typeof ab.signedAtUnix === "number" ? ab.signedAtUnix : 0,
      keyCustody: custody,
      subjectHeldKey: custody === "subject-generated",
      independent,
      acceptanceSignatureOk: check.ok,
      bindingOk,
      inWindow,
      countersignedSubject,
      ok: entryReason === null,
      reason: entryReason,
      index,
    });
  }

  /* -- 4c. the proof: two held keys over the bytes, and a countersignature that is not the requester's own -- */
  // A countersignature was made when an independent key's acceptance verifies — its signature, its
  // binding, its window, its key over the bytes. A withdrawal dated before it is a status over that
  // countersignature (reported on the entry, `WITHDRAWN_BEFORE_SIGNING`), not a defect in it.
  const made = (a: CountersignAcceptanceReport): boolean => a.ok || a.reason === "WITHDRAWN_BEFORE_SIGNING";
  const countersignatures = acceptanceReports.filter((a) => a.independent && made(a));
  const twoSignatureProof = held.length >= 2 && countersignatures.length > 0;
  if (acceptanceReports.length === 0) {
    fail("NOT_COUNTERSIGNED");
    notes.push("no acceptance presented — the envelope's second signature, if any, is uncontextualised");
  } else if (countersignatures.length === 0 && acceptanceReports.some(made)) {
    fail("COUNTERSIGNER_IS_REQUESTER");
    notes.push("the only acceptance that verifies is the requester's own key — a signature over its own claim, never a countersignature (d26)");
  } else if (held.length < 2) {
    fail(verifiedKeys.length >= 2 ? "KEY_NOT_SHOWN_HELD" : "NOT_COUNTERSIGNED");
  }
  const leftOut = verifiedKeys.filter((k) => !held.includes(k));
  if (leftOut.length > 0) {
    notes.push(
      `${leftOut.length} key(s) whose signature over the record verifies are not counted, since nothing shows that anyone holds them: ${leftOut.join(", ")} — ` +
        "a P-256 signature does not by itself show which key made it, so such a key counts only when something it signed (the record, the request or an acceptance) names it",
    );
  }
  if (countersignatures.length > 0 && acceptanceReports.some((a) => !a.independent && made(a))) {
    notes.push("the requester's own acceptance is among the acceptances — a signature, not a countersignature; the proof rests on the independent one(s)");
  }
  if (requesterDid !== null && !requesterSignedSubject) {
    notes.push(`the requester did not sign the subject — its signers are ${held.join(", ") || "none"}; the request stands on its own signature`);
  }

  /* -- 5. key claims, if any — either path, any algorithm --------------- */
  const keyClaimReports: CountersignKeyClaimReport[] = [];
  const claims = (bundle.keyClaims ?? []).filter((claim): claim is KeyClaim => {
    const ok = isPlainObject(claim) && isPlainObject(claim.body) && isPlainObject(claim.signatures);
    if (!ok) fail("KEY_CLAIM_INVALID");
    return ok;
  });
  if (claims.length > 0) {
    const succession = await verifySuccessionSet(claims);
    keyClaimReports.push(...succession.claims);
    if (succession.claims.some((r) => r.reason === "RUNTIME_CANNOT_CHECK")) fail("RUNTIME_CANNOT_CHECK");
    // A claim this runtime could not judge is not one that does not hold (KS-B3).
    const broken = succession.claims.some((r) => !r.ok && r.reason !== "RUNTIME_CANNOT_CHECK");
    if (broken || succession.conflicts.length > 0 || succession.superseded.length > 0) fail("KEY_CLAIM_INVALID");
    for (const c of succession.conflicts) {
      notes.push(`two successors claimed for ${c.priorDid} — neither is trusted for future authority`);
    }
    for (const r of keyClaimReports) {
      const minted = acceptanceReports.find((a) => a.countersignerDid === canonical(r.priorDid) && !a.subjectHeldKey);
      if (minted !== undefined) {
        notes.push(
          `the key claim from ${r.priorDid} moves future authority away from a ${minted.keyCustody === "unknown" ? "key of unknown custody" : "delegated-mint key"} — whoever minted it could have made this claim too${r.path === "helpers" ? ", and named its helpers" : ""}; that acceptance stays ${minted.keyCustody}`,
        );
      }
    }
  }

  /* -- 6. the notes a reader must not have to infer ---------------------- */
  const delegated = acceptanceReports.filter((a) => a.keyCustody === "delegated-mint");
  if (delegated.length > 0) {
    notes.push(
      `${delegated.length} signature(s) use a delegated-mint key: generated by someone other than the signer, ` +
        "so those records are NOT subject-held. A later key claim moves future authority only.",
    );
  }
  const unstated = acceptanceReports.filter((a) => a.keyCustody === "unknown");
  if (unstated.length > 0) {
    notes.push(`${unstated.length} acceptance(s) state no key custody — unknown, so those records are NOT subject-held until the signer says how its key was made`);
  }
  if (withdrawal === null) {
    notes.push("no withdrawal presented — which is not evidence that none exists (offline check, by design)");
  }
  if (body.withdrawalFeed) {
    notes.push(`withdrawal feed named by the requester (never fetched here): ${body.withdrawalFeed}`);
  }
  notes.push("signing times are the signers' own claims; witness with rekor-cli / ots to harden them");

  const reasons = [...faults];
  // A withdrawal is a status over an acceptance that was made. Whatever else is wrong is the reason, wherever it stands:
  // a host can withdraw an acceptance of its own making and put anybody's name behind it (KS-B2).
  const reason = reasons.find((r) => r !== "WITHDRAWN_BEFORE_SIGNING") ?? reasons[0] ?? null;
  return {
    ok: reasons.length === 0,
    formatVersion: COUNTERSIGN_BUNDLE_FORMAT,
    requestId: typeof body.requestId === "string" ? body.requestId : null,
    requesterDid,
    requestSignatureOk: requestCheck.ok,
    requestDigestSha256: requestDigest,
    subjectPayloadType: subject.payloadType,
    subjectDigestSha256: subjectDigest,
    subjectSignatureOk,
    subjectVerifiedKeyids: held,
    independentSignatureCount: held.length,
    twoSignatureProof,
    requesterSignedSubject,
    acceptances: acceptanceReports,
    withdrawalPresented: withdrawal !== null,
    withdrawalSignatureOk,
    withdrawnBeforeSigning,
    keyClaims: keyClaimReports,
    notes,
    reason,
    reasons,
  };
}

/** Structural guard — true when `value` is shaped like a countersign bundle.
 *  Used by the CLI to auto-detect before the generic DSSE branch. */
export function isCountersignBundle(value: unknown): value is CountersignBundle {
  return isPlainObject(value) && value.formatVersion === COUNTERSIGN_BUNDLE_FORMAT;
}
