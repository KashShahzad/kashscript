/**
 * Check — anyone's receipt, free, offline (d27.4; d42 §2: "check anyone
 * else's receipt, free"). attest does every check; this turns its report into
 * plain words, and keeps the report itself beside them so a surface can draw
 * a "signed by both" mark only from a real verification result (d51(g)).
 *
 * A tick is never alone (d51 law 9): every result says who signed, and what
 * the check does NOT prove.
 */

import type { CountersignBundle } from "@kashscript/attest/countersign";
import { makeKeyResolver, type HeldArtifact, type HeldRecordContext, type HeldRecordReport, type IssuerClass, type StatusVerdict } from "@kashscript/attest/holder";
import { fill, type Copy } from "./copy";
import type { WalletCore } from "./core";
import { acceptorOf, nameOf } from "./countersign-read";
import { WalletError } from "./errors";
import { agreed, sure } from "./readings";
import { detectKind, hardFailures, probeArtifact, signedPayloadOf } from "./records";
import { timeState } from "./times";

/** `not-yet` since KS-W1: a credential whose issuer wrote a beginning (`nbf`) that has not come. */
export type CheckState = "signed-by-both" | "one-signature" | "signed" | "device-only" | "doesnt-match" | "expired" | "not-yet";

export interface CheckResult {
  readonly state: CheckState;
  /**
   * Practice, not a real-world fact: what its signer signed says so, a pinned list puts their key at grade 0, or this
   * wallet accepted it with practice keys (KS-W2). `words` says so too.
   */
  readonly practice: boolean;
  /** One sentence for the state, plus one for the signer's listing. */
  readonly words: readonly string[];
  /** What this check does not prove. Always present. */
  readonly notProven: string;
  readonly signer: string | null;
  readonly listed: boolean;
  /** What a pinned list says they sign as, and the grade their key was shown at (d91; KS-Q4). Null when no list says. */
  readonly issuerClass: IssuerClass | null;
  readonly grade: 0 | 1 | 2 | 3 | null;
  /** A pinned list names them and no longer counts them. */
  readonly refused: "suspended" | "removed" | "out-of-scope" | null;
  /** The status verdict, in attest's words, naming its time — or saying it wasn't checked. */
  readonly status: StatusVerdict;
  /** attest's own report. The only thing a "signed by both" mark may be drawn from. */
  readonly report: HeldRecordReport;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const PRACTICE = /^practice\b/i;

/**
 * A practice artifact says so inside what its signer signed (d11): a
 * `practice` field, or — where a format has no room for one — a signed name
 * that begins with "practice" (a predicate's kind or rule, a session's id, a
 * thank-you's text).
 */
export function isPractice(artifact: HeldArtifact, payload: unknown): boolean {
  if (artifact.kind === "session-receipt") return isPlainObject(artifact.value) && typeof artifact.value.sessionId === "string" && PRACTICE.test(artifact.value.sessionId);
  if (!isPlainObject(payload)) return false;
  if (payload.practice === true) return true;
  const p = isPlainObject(payload.predicate) ? payload.predicate : null;
  const named = (v: unknown): boolean => typeof v === "string" && PRACTICE.test(v);
  return named(p?.kind) || (isPlainObject(p?.rule) && named(p.rule.id)) || named(payload.value);
}

/**
 * Check a receipt: what two readings of it agree on. On a phone out of memory for a moment a good receipt was a forged
 * one, or no receipt at all, and a sender the person's own list has paused was one no list names (KS-W2's fresh read).
 */
export async function checkArtifact(core: WalletCore, value: unknown): Promise<CheckResult> {
  return sure(() => agreed(() => checkOnce(core, value)));
}

async function checkOnce(core: WalletCore, value: unknown): Promise<CheckResult> {
  const kind = detectKind(value);
  if (kind === null) throw new WalletError("REQUEST_INVALID", "not an artifact the checker knows");
  const artifact: HeldArtifact = { kind, value: typeof value === "string" ? value.trim() : value };
  // Uses the trust lists and status lists the wallet carries when it is
  // unlocked; locked, it still checks everything that needs no list.
  const ctx: HeldRecordContext = core.vault.unlocked
    ? await core.trust.context()
    : { resolveKey: makeKeyResolver(new Map(), new Map()), trustLists: [], statusLists: [], revocations: [], nowSec: core.now(), exportedAtUnix: null };
  const report = await probeArtifact(artifact, ctx);
  const c = core.copy;
  const listed = report.listing.evidence === "pinned-list";
  const name = report.listing.label ?? report.issuer ?? "";
  const payload = signedPayloadOf(artifact);

  // Its own times, as attest judges them at a door (KS-W1): only a credential has an exp and an nbf that say so.
  const time = kind === "sd-jwt" && isPlainObject(payload) ? timeState(payload, core.now()) : "good";

  let state: CheckState;
  let notProven: string;
  if (hardFailures(report).length > 0) {
    state = "doesnt-match";
    notProven = c.notProvenOneSignature;
  } else if (report.retention.pastNow || time === "over" || (kind !== "sd-jwt" && isPlainObject(payload) && typeof payload.exp === "number" && payload.exp <= core.now())) {
    state = "expired";
    notProven = c.notProvenSigned;
  } else if (time === "not-yet") {
    state = "not-yet";
    notProven = c.notProvenSigned;
  } else if (report.attestation === "countersigned") {
    state = "signed-by-both";
    notProven = c.notProvenCountersigned;
  } else if (report.attestation === "device-asserted") {
    state = "device-only";
    notProven = c.notProvenDeviceOnly;
  } else if (kind === "session-receipt") {
    state = "one-signature";
    notProven = c.notProvenOneSignature;
  } else {
    state = "signed";
    notProven = c.notProvenSigned;
  }
  const stateWords: Record<CheckState, string> = {
    "signed-by-both": c.checkSignedByBoth,
    "one-signature": c.checkOneSignature,
    signed: fill(c.checkSigned, { name }),
    "device-only": c.checkDeviceOnly,
    "doesnt-match": c.checkDoesntMatch,
    expired: c.checkExpired,
    "not-yet": c.checkNotYet,
  };
  const refused = report.listing.refused;
  // What a pinned list says about them — never more than it says (d51: a tick says what it does not prove).
  const issuerClass = listed ? report.listing.class : null;
  const grade = listed ? report.listing.grade : null;
  const words = [stateWords[state], ...senderWords(c, { listed, name, signer: report.issuer ?? "", refused, issuerClass, grade })];
  const practice = practiceWords(c, { saysSo: isPractice(artifact, payload), grade, ownKeys: await acceptedInPractice(core, artifact, report) });
  words.push(...practice);
  return { state, practice: practice.length > 0, words, notProven, signer: report.issuer, listed, issuerClass, grade, refused, status: report.status, report };
}

/**
 * The sentences a practice record carries, or none when it is not one (KS-W2). Three things make one: what its signer
 * signed says so (`isPractice`); a pinned list puts their key at grade 0, which is for practice only and which
 * `senderWords` says; or this wallet signs it with practice keys. The last is in no signature, so only this wallet can
 * say it.
 */
export function practiceWords(c: Copy, why: { readonly saysSo: boolean; readonly grade: SenderListing["grade"]; readonly ownKeys: boolean }): string[] {
  if (!why.saysSo && why.grade !== 0 && !why.ownKeys) return [];
  return why.ownKeys ? [c.checkPractice, c.rootPractice] : [c.checkPractice];
}

/** Whether a practice key of this wallet's is among those that accepted a record. Locked, it cannot tell its own keys. */
async function acceptedInPractice(core: WalletCore, { kind, value }: HeldArtifact, report: HeldRecordReport): Promise<boolean> {
  if (kind !== "countersign-bundle" || report.attestation !== "countersigned" || !core.keys.practice() || !core.vault.unlocked) return false;
  const own = new Set((await core.keys.list()).map((k) => nameOf(k.keyId)));
  return (value as CountersignBundle).acceptances.some((a) => own.has(acceptorOf(a) ?? ""));
}

/** What a pinned list says of a sender. */
export interface SenderListing {
  readonly listed: boolean;
  /** The list's own name for them. */
  readonly name: string;
  readonly signer: string;
  readonly refused: "suspended" | "removed" | "out-of-scope" | null;
  readonly issuerClass: IssuerClass | null;
  readonly grade: 0 | 1 | 2 | 3 | null;
}

/** Whether a pinned list names a sender, in one sentence, and then what it says they sign as and how their key was shown. */
export function senderWords(c: Copy, s: SenderListing): string[] {
  const words: string[] = [];
  if (s.listed) words.push(fill(c.checkListed, { name: s.name }));
  else if (s.refused === "suspended") words.push(fill(c.checkSuspended, { name: s.signer }));
  else if (s.refused === "removed") words.push(fill(c.checkRemoved, { name: s.signer }));
  else words.push(c.checkUnlisted);
  if (s.issuerClass !== null) words.push(classWords(c, s.issuerClass));
  if (s.grade !== null) words.push(gradeWords(c, s.grade));
  return words;
}

function classWords(c: Copy, k: IssuerClass): string {
  switch (k) {
    case "self-issuer":
      return c.classSelfIssuer;
    case "counterparty":
      return c.classCounterparty;
    case "assessor":
      return c.classAssessor;
    case "accredited-body":
      return c.classAccreditedBody;
    case "insurer":
      return c.classInsurer;
  }
}

function gradeWords(c: Copy, g: 0 | 1 | 2 | 3): string {
  return [c.grade0, c.grade1, c.grade2, c.grade3][g]!;
}
