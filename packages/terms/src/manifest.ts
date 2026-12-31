/**
 * Manifest schema + deterministic compile.
 *
 * The byte-deterministic pipeline from a manifest draft to its sealed
 * `manifestId`. Wraps the identity-core canonical-JSON helper so the resulting
 * bytes are identical across runtimes.
 *
 * Properties:
 *   • compileManifest(draft) → { body, manifestId, jcsBytes } is pure.
 *   • Same draft always produces byte-identical jcsBytes.
 *   • Same body always produces the same manifestId.
 *   • Validates every invariant of the agreement up front, so a draft that
 *     compiles cleanly is a coherent agreement.
 *
 * Hashing note: `manifestId` is keccak-256 (not NIST SHA3-256) from
 * `@noble/hashes`, so it is the same on every runtime and a stranger can
 * recompute it with any keccak library.
 */

import { canonicalize, deriveDidForKey, parseAnyKeyDid, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { keccak_256 } from "@noble/hashes/sha3";

import { fail } from "./errors";
import { validateSplits } from "./splitter";
import {
  BPS_TOTAL,
  MAX_UNIX_SECONDS,
  MIN_LOCKOUT_SECONDS,
  isUnixSeconds,
  type BlueprintType,
  type ManifestId,
  type PartyRef,
  type TermsManifest,
} from "./types";

/* ─────────────────────────────────────────────────────────────────
 *  Hashing
 * ─────────────────────────────────────────────────────────────────
 *
 * `manifestId = "kash-trade:" + "0x" + hexLowerCase(keccak256(JCS(body)))`.
 */

function toHexLower(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) {
    s += b.toString(16).padStart(2, "0");
  }
  return s;
}

/* ─────────────────────────────────────────────────────────────────
 *  Compile pipeline
 * ───────────────────────────────────────────────────────────────── */

/**
 * The `body` is the manifest minus the fields that change after sealing:
 *   • `manifestId`     (computed here)
 *   • `state`          (FSM-managed)
 *   • `committedAt`    (filled when the parties commit)
 *   • `openDisputeAt`  (filled when a dispute opens)
 *   • `signature`      (added by the buyer after compile)
 */
export type ManifestDraft = Omit<
  TermsManifest,
  "manifestId" | "state" | "committedAt" | "openDisputeAt" | "signature"
>;

export interface CompiledManifest {
  readonly body: ManifestDraft;
  readonly manifestId: ManifestId;
  readonly jcsBytes: Uint8Array;
}

const TEXT_ENCODER = new TextEncoder();

/**
 * Validate + JCS-canonicalise + compute `manifestId`. Throws TermsError on any
 * invariant violation.
 */
export async function compileManifest(draft: ManifestDraft): Promise<CompiledManifest> {
  validateManifestStatic(draft);

  const canonical = canonicalize(draft);                       // RFC 8785 JSON canonicalisation
  const bytes     = TEXT_ENCODER.encode(canonical);
  const digest    = keccak_256(bytes);
  const manifestId = `kash-trade:0x${toHexLower(digest)}` as ManifestId;

  return {
    body: draft,
    manifestId,
    jcsBytes: bytes,
  };
}

/* ─────────────────────────────────────────────────────────────────
 *  Static invariants (run BEFORE we touch the hasher)
 * ───────────────────────────────────────────────────────────────── */

const DECIMAL_RE = /^[0-9]+$/;

function validateManifestStatic(d: ManifestDraft): void {
  if (d.v !== 3) {
    fail("WRONG_VERSION", `Manifest.v must be 3 (got ${String(d.v)}).`);
  }
  if (!isBlueprintType(d.blueprint)) {
    fail("UNKNOWN_BLUEPRINT", `blueprint must be one of: otdc, subscription, milestone.`);
  }
  if (d.payload.kind !== d.blueprint) {
    fail("INVALID_BLUEPRINT_PAYLOAD", `payload.kind ("${d.payload.kind}") does not match blueprint ("${d.blueprint}").`);
  }

  /* ── The agreed price ────────────────────────────────────── */
  if (!d.price || typeof d.price.amount !== "string" || !DECIMAL_RE.test(d.price.amount)) {
    fail("INVALID_MANIFEST", "price.amount must be a decimal-stringified non-negative integer.");
  }
  if (typeof d.price.currency !== "string" || d.price.currency.length === 0) {
    fail("INVALID_MANIFEST", "price.currency must be a non-empty string.");
  }

  /* ── Dust-free split ─────────────────────────────────────── */
  validateSplits(d.splits, d.roundingHolder);

  /* ── Timeouts: Unix seconds, and a gap between soft and hard ── */
  for (const [name, at] of [
    ["softTimeoutAt", d.softTimeoutAt],
    ["hardTimeoutAt", d.hardTimeoutAt],
    ["disputeTimeoutAt", d.disputeTimeoutAt],
  ] as const) {
    if (!isUnixSeconds(at)) {
      fail("INVALID_MANIFEST", `${name} must be a Unix timestamp in seconds (an integer in [0, ${MAX_UNIX_SECONDS}]) — milliseconds are refused; got ${String(at)}.`);
    }
  }
  if (d.hardTimeoutAt <= d.softTimeoutAt) {
    fail("PRE_HARD_TIMEOUT", `hardTimeoutAt (${d.hardTimeoutAt}) must be > softTimeoutAt (${d.softTimeoutAt}).`);
  }
  if (d.hardTimeoutAt - d.softTimeoutAt < MIN_LOCKOUT_SECONDS) {
    fail("PRE_HARD_TIMEOUT", `Lockout gap ${d.hardTimeoutAt - d.softTimeoutAt} < MIN_LOCKOUT_SECONDS (${MIN_LOCKOUT_SECONDS}).`);
  }
  // disputeTimeoutAt is checked when a dispute opens (when it opens isn't known yet).

  /* ── One attestor is one signal (KS-H1) ──────────────────── */
  // The strict-majority guards below count these lists, and a signal is tallied under its attestor's commitment. So
  // each list names each signer once, however it is written, each entry's kid is a key of its own did, and each
  // commitment is keccak-256 of its did, as PartyRef says. A party may still attest, and an attestor witness: those
  // are other roles, not a second count.
  for (const [name, v] of [["parties", d.parties], ["validation", d.validation], ["witnesses", d.witnesses]] as const) {
    if (v === null || typeof v !== "object" || Array.isArray(v)) fail("INVALID_MANIFEST", `${name} must be an object.`);
  }
  oneSignalEach("parties.attestors", d.parties.attestors);
  if (d.validation.disputeArbitrators !== undefined) oneSignalEach("validation.disputeArbitrators", d.validation.disputeArbitrators);
  oneSignalEach("witnesses.set", d.witnesses.set);

  /* ── Strict-majority quorum ──────────────────────────────── */
  if (!Number.isInteger(d.validation.threshold) || d.validation.threshold < 1) {
    fail("SUB_MAJORITY_QUORUM", `validation.threshold must be a positive integer.`);
  }
  const n = d.parties.attestors.length;
  if (d.validation.threshold * 2 <= n) {
    fail("SUB_MAJORITY_QUORUM", `attestor threshold ${d.validation.threshold}-of-${n} is sub-majority; needs ≥ ${Math.floor(n / 2) + 1}.`);
  }
  const dN = (d.validation.disputeArbitrators?.length ?? n);
  const dT = (d.validation.disputeThreshold ?? d.validation.threshold);
  if (dT * 2 <= dN) {
    fail("SUB_MAJORITY_QUORUM", `dispute-arbitrator threshold ${dT}-of-${dN} is sub-majority.`);
  }

  /* ── Class assignment cardinality ───────────────────────── */
  if (!Array.isArray(d.validation.priorityClasses)) fail("INVALID_MANIFEST", "validation.priorityClasses must be an array.");
  if (d.validation.priorityClasses.length !== n) {
    fail("INVALID_MANIFEST", `validation.priorityClasses (${d.validation.priorityClasses.length}) must match attestors.length (${n}).`);
  }

  /* ── Each class a quorum of its own (KS-H1) ─────────────── */
  // The state machine resolves when any one class reaches its own threshold, so each class with a threshold is a
  // quorum by itself: a strict majority of the attestors assigned to it, and never more than all of them. `threshold`
  // is their sum, as it says, so the strict-majority guard above reads what the classes declare.
  quorumEachClass(d.validation.classThresholds, d.validation.priorityClasses, d.validation.threshold);

  /* ── Witness set sanity ─────────────────────────────────── */
  if (d.witnesses.threshold * 2 <= d.witnesses.set.length) {
    fail("SUB_MAJORITY_QUORUM", `witness threshold ${d.witnesses.threshold}-of-${d.witnesses.set.length} is sub-majority.`);
  }

  /* ── Subscription: periodRevertPolicy consistency ────────── */
  if (d.blueprint === "subscription" && d.payload.kind === "subscription") {
    const s = d.payload.subscription;
    if (s.periodRevertPolicy === "cascade-on-N-failures") {
      if (typeof s.maxSequentialFailedPeriods !== "number" || s.maxSequentialFailedPeriods < 1) {
        fail(
          "INVALID_BLUEPRINT_PAYLOAD",
          `subscription.maxSequentialFailedPeriods MUST be a positive integer when periodRevertPolicy="cascade-on-N-failures".`,
        );
      }
    }
  }

  /* ── Milestone: schedule integrity ───────────────────────── */
  if (d.blueprint === "milestone" && d.payload.kind === "milestone") {
    const steps = d.payload.milestone.steps;
    if (!Array.isArray(steps) || steps.length === 0) {
      fail("INVALID_BLUEPRINT_PAYLOAD", "milestone.steps MUST be a non-empty array.");
    }
    let stepBpsSum = 0;
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i]!;
      if (!Number.isInteger(step.bps) || step.bps < 1 || step.bps > BPS_TOTAL) {
        fail("INVALID_BLUEPRINT_PAYLOAD", `milestone.steps[${i}].bps must be an integer in [1, ${BPS_TOTAL}], got ${step.bps}.`);
      }
      stepBpsSum += step.bps;
      // Each step's own shares must be dust-free in their own right.
      validateSplits(step.recipients);
    }
    if (stepBpsSum !== BPS_TOTAL) {
      fail("BPS_SUM", `Σ milestone step bps = ${stepBpsSum}, expected ${BPS_TOTAL}.`);
    }
  }
}

/** W3C DID syntax (DID Core §3.1): `did:`, a lower-case method, `:`, and its method-specific id — no space, query, path or fragment. */
const DID_SYNTAX = /^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$/;
/** Far longer than any signer's DID, and short enough that reading one costs nothing. */
const MAX_DID_LENGTH = 1024;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;

/**
 * The one name of the signer a listed did is, however it is written, or null when terms cannot name it: a `did:kash`
 * or a `did:key` is the key it names; a `did:web` is its domain, in lower case, without a trailing dot or the default
 * port, and its path, each with escaped unreserved characters written out (d97(h)). Any other method, whose spellings
 * terms cannot know, names none.
 */
function signerNameOf(did: unknown): string | null {
  if (typeof did !== "string" || did.length > MAX_DID_LENGTH || !DID_SYNTAX.test(did)) return null;
  if (did.startsWith("did:kash:") || did.startsWith("did:key:")) {
    try {
      return deriveDidForKey(parseAnyKeyDid(did));
    } catch (err) {
      rethrowIfOutOfRoom(err);
      return null;
    }
  }
  if (!did.startsWith("did:web:")) return null;
  // An escaped unreserved character is that character (RFC 3986 §6.2.2.2); any other escape is kept, in upper case.
  const unescaped = (s: string): string =>
    s.replace(/%[0-9A-Fa-f]{2}/g, (e) => {
      const c = String.fromCharCode(parseInt(e.slice(1), 16));
      return /[A-Za-z0-9._~-]/.test(c) ? c : e.toUpperCase();
    });
  const [domain, ...path] = did.slice("did:web:".length).split(":");
  const host = unescaped(domain!).replace(/%[0-9A-F]{2}|[A-Z]/g, (m) => (m.length === 1 ? m.toLowerCase() : m)).replace(/\.(?=%3A|$)/, "").replace(/%3A443$/, "");
  return ["did:web", host, ...path.map(unescaped)].join(":");
}

/** Each entry is one signer, counted once: its own kid, its own commitment, and a signer no other entry names. */
function oneSignalEach(label: string, list: readonly PartyRef[]): void {
  if (!Array.isArray(list)) fail("INVALID_MANIFEST", `${label} must be an array.`);
  const signers = new Set<string>();
  for (let i = 0; i < list.length; i++) {
    const p = list[i];
    if (p === null || typeof p !== "object" || typeof p.did !== "string" || typeof p.kid !== "string" || typeof p.didCommitment !== "string") {
      fail("INVALID_MANIFEST", `${label}[${i}] must carry a did, a didCommitment and a kid.`);
    }
    const signer = signerNameOf(p.did);
    if (signer === null) fail("INVALID_MANIFEST", `${label}[${i}].did must be a did:kash, a did:key or a did:web, written as a DID (d97(h)).`);
    // The kid is the did itself, or a key under it: did#fragment.
    const hash = p.kid.indexOf("#");
    const kidDid = hash === -1 ? p.kid : p.kid.slice(0, hash);
    if (signerNameOf(kidDid) !== signer) {
      fail("INVALID_MANIFEST", `${label}[${i}].kid must be its own did, or a key under it, ${p.did}.`);
    }
    if (!BYTES32.test(p.didCommitment) || p.didCommitment.toLowerCase() !== `0x${toHexLower(keccak_256(TEXT_ENCODER.encode(p.did)))}`) {
      fail("INVALID_MANIFEST", `${label}[${i}].didCommitment must be keccak-256 of its did.`);
    }
    // Two entries under one did:web are refused too: a signal is counted under its did's commitment, so they would be
    // one signer counted as two by the guards, and the second could never be heard.
    if (signers.has(signer)) fail("INVALID_MANIFEST", `${label} names the signer ${p.did} twice — one signer is one signal, never two.`);
    signers.add(signer);
  }
}

/** Each class with a threshold: a strict majority of its own attestors, never more than all of them; and `threshold` their sum. */
function quorumEachClass(classThresholds: unknown, priorityClasses: readonly unknown[], threshold: number): void {
  if (!priorityClasses.every((c) => c === 1 || c === 2 || c === 3)) fail("INVALID_MANIFEST", "validation.priorityClasses holds only 1, 2 or 3.");
  if (classThresholds === null || typeof classThresholds !== "object") fail("INVALID_MANIFEST", "validation.classThresholds must be an object.");
  let sum = 0;
  for (const k of [1, 2, 3] as const) {
    const t = (classThresholds as Record<number, unknown>)[k];
    if (typeof t !== "number" || !Number.isInteger(t) || t < 0) fail("INVALID_MANIFEST", `validation.classThresholds[${k}] must be a non-negative integer.`);
    sum += t;
    if (t === 0) continue;
    const n = priorityClasses.filter((c) => c === k).length;
    if (t > n) fail("INVALID_MANIFEST", `class ${k} needs ${t} confirmations, but ${n} attestor(s) are assigned to it.`);
    if (t * 2 <= n) {
      fail("SUB_MAJORITY_QUORUM", `class ${k}'s threshold ${t}-of-${n} is sub-majority; needs ≥ ${Math.floor(n / 2) + 1} — the agreement resolves when any one class reaches its own threshold.`);
    }
  }
  if (sum !== threshold) fail("INVALID_MANIFEST", `validation.threshold (${threshold}) must be the sum of classThresholds (${sum}).`);
}

function isBlueprintType(s: string): s is BlueprintType {
  return s === "otdc" || s === "subscription" || s === "milestone";
}
