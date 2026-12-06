// ============================================================================
// A part's challenge, and what a passkey signs over it (OS-3; its second form
// OS-11 (1/2), 3 of 4).
// ----------------------------------------------------------------------------
//   · A part hands out a challenge and keeps nothing: the challenge carries
//     its own code, an HMAC under the host's secret over every field. Taking
//     one and never using it leaves no trace (§9.2 test 10). IT NAMES NO SEAT:
//     anyone at the address is given one, and the passkey that signs says
//     whose seat it is, to the part alone (R2).
//   · THE DEVICE BUILDS THE STATEMENT ITSELF (R1): its own key as the carrier,
//     the page's address, and one tagged hash for each part that answered,
//     SHA-256(PART_TAG ‖ JCS({ part, challenge })), where `part` is the address
//     the device asked. The passkey is given SHA-256(STATEMENT_TAG ‖
//     JCS(statement)) and nothing else: never a challenge a part handed over.
//     So a hostile part can make the passkey sign nothing but this device's own
//     statement, and a challenge passed on from another part hashes to an
//     entry its own part does not find.
//   · The statement carries no time. Each part reads its own times inside its
//     own challenge, which travels in the entry it opened: the host goes by its
//     own clock, and no part's clock decides for another (R2's question).
//   · A stranger checks everything but the code, and is told so.
//
// The first form (OS-3: one host's statement naming the seat and the times,
// its passkey given the bare hash) is read in what was recorded, never made.
// ============================================================================

import { bytesToBase64Url, bytesToHex, jcs, own, sha256, utf8 } from "./bytes.ts";
import type { Assertion, Registration } from "./webauthn.ts";
import { challengeOf } from "./webauthn.ts";
import {
  CHALLENGE_FORMAT,
  CHALLENGE_FORMAT_FIRST,
  PART_TAG,
  REGISTER_STATEMENT_FORMAT,
  REGISTER_STATEMENT_FORMAT_FIRST,
  SIGN_IN_PARTS_MAX,
  SIGN_IN_STATEMENT_FORMAT,
  SIGN_IN_STATEMENT_FORMAT_FIRST,
  STATEMENT_TAG,
} from "./format.ts";

/* ── the second form (OS-11) ─────────────────────────────────────────── */

/** What the host hands out, and keeps no copy of. */
export interface Challenge {
  readonly v: typeof CHALLENGE_FORMAT;
  readonly purpose: "register" | "sign-in";
  /** The address this part answers at: the one a device asked. Today an establishment's own address (WS-10 moves it). */
  readonly part: string;
  readonly establishment: string;
  /** The page's address, where the passkey is used. */
  readonly origin: string;
  /** A registration's: the invitation being taken. */
  readonly invitation?: string;
  /** 32 random bytes, base64url: so the hash in a statement says nothing of the times inside. */
  readonly nonce: string;
  readonly issuedAt: string;
  readonly until: string;
  /** HMAC-SHA256 under the host's secret over every other field, base64url. */
  readonly code: string;
}

/** What the host answers a registration's challenge with: one to make the passkey over, one for its first signature. */
export interface RegisterChallenges {
  readonly register: Challenge;
  readonly signIn: Challenge;
}

export interface SignInStatement {
  readonly v: typeof SIGN_IN_STATEMENT_FORMAT;
  /** The device key the passkey vouches for, by its did:kash. */
  readonly carrier: string;
  readonly origin: string;
  /** One tagged hash for each part that gave a challenge, sorted. */
  readonly parts: readonly string[];
}

export interface RegisterStatement {
  readonly v: typeof REGISTER_STATEMENT_FORMAT;
  readonly carrier: string;
  readonly origin: string;
  readonly parts: readonly string[];
}

/** A sign-in as the host reads it: the statement, the passkey's signature over it, and the host's own challenge in it. */
export interface SignInCeremony {
  readonly statement: SignInStatement;
  readonly assertion: Assertion;
  readonly challenge: Challenge;
}

export interface RegisterCeremony {
  readonly statement: RegisterStatement;
  readonly registration: Registration;
  readonly challenge: Challenge;
}

/**
 * A seat taken with a passkey its person already holds at this business (WS-10, 3 of 3): the passkey signs the
 * registration's statement in place of being made, and the entry names its public half.
 */
export interface HeldRegisterCeremony {
  readonly statement: RegisterStatement;
  readonly assertion: Assertion;
  readonly challenge: Challenge;
}

/** A challenge another part gave, beside the address the device asked it at. Opaque to the host. */
export interface AskedPart {
  readonly part: string;
  readonly challenge: unknown;
}

/* ── the first form (OS-3): read, never made ─────────────────────────── */

export interface ChallengeFirst {
  readonly purpose: "register" | "sign-in";
  readonly establishment: string;
  readonly seat: string;
  readonly invitation?: string;
  readonly origin: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly until: string;
  readonly code: string;
  readonly signInCode?: string;
}

export interface RegisterStatementFirst {
  readonly v: typeof REGISTER_STATEMENT_FORMAT_FIRST;
  readonly establishment: string;
  readonly seat: string;
  readonly invitation: string;
  readonly carrier: string;
  readonly origin: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly until: string;
  readonly code: string;
}

export interface SignInStatementFirst {
  readonly v: typeof SIGN_IN_STATEMENT_FORMAT_FIRST;
  readonly establishment: string;
  readonly seat: string;
  readonly carrier: string;
  readonly origin: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly until: string;
  readonly code: string;
}

export interface RegisterCeremonyFirst {
  readonly statement: RegisterStatementFirst;
  readonly registration: Registration;
}

export interface SignInCeremonyFirst {
  readonly statement: SignInStatementFirst;
  readonly assertion: Assertion;
}

/** What rides inside a seat's entry: the sign-in's passkey signature, and on `seat.take` the registration too. */
export interface EntryCeremony {
  readonly register?: RegisterCeremony | HeldRegisterCeremony | RegisterCeremonyFirst;
  readonly signIn: SignInCeremony | SignInCeremonyFirst;
}

/* ── codes ───────────────────────────────────────────────────────────── */

async function hmac(key: Uint8Array, message: string): Promise<string> {
  const k = await crypto.subtle.importKey("raw", own(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.sign("HMAC", k, own(utf8(message)))));
}

function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** A challenge's fields, without its code: what the code is made over. */
export type ChallengeFields = Omit<Challenge, "code">;

/** The host's code over a challenge's fields (every one, its format among them). */
export async function challengeCode(key: Uint8Array, fields: ChallengeFields): Promise<string> {
  return hmac(key, jcs(fields));
}

/** Whether a challenge carries a code this host made for exactly its fields. Constant-time compare. */
export async function challengeIsHosts(key: Uint8Array, c: Challenge): Promise<boolean> {
  const { code, ...fields } = c;
  if (typeof code !== "string") return false;
  return sameText(await challengeCode(key, fields), code);
}

/** The first form's code check, kept so a host can say why it refuses one (it admits none). */
export async function firstStatementCodeIsHosts(key: Uint8Array, s: RegisterStatementFirst | SignInStatementFirst): Promise<boolean> {
  const fields =
    s.v === REGISTER_STATEMENT_FORMAT_FIRST
      ? { purpose: "register", establishment: s.establishment, seat: s.seat, invitation: s.invitation, origin: s.origin, nonce: s.nonce, issuedAt: s.issuedAt, until: s.until }
      : { purpose: "sign-in", establishment: s.establishment, seat: s.seat, origin: s.origin, nonce: s.nonce, issuedAt: s.issuedAt, until: s.until };
  return sameText(await hmac(key, jcs({ v: CHALLENGE_FORMAT_FIRST, ...fields })), s.code);
}

/* ── the statement ───────────────────────────────────────────────────── */

async function taggedHash(tag: string, canonical: string): Promise<Uint8Array> {
  const t = utf8(tag);
  const b = utf8(canonical);
  const all = new Uint8Array(t.length + b.length);
  all.set(t, 0);
  all.set(b, t.length);
  return sha256(all);
}

/** One part's entry in a statement's list: the address the device asked, with what that part gave. Hex. */
export async function partHashOf(part: string, challenge: unknown): Promise<string> {
  return bytesToHex(await taggedHash(PART_TAG, jcs({ part, challenge })));
}

/** The statement a device builds: its own key, its own address, the parts' hashes sorted, each once. */
export async function statementOf<V extends typeof SIGN_IN_STATEMENT_FORMAT | typeof REGISTER_STATEMENT_FORMAT>(
  v: V,
  carrier: string,
  origin: string,
  asked: readonly AskedPart[],
): Promise<{ readonly v: V; readonly carrier: string; readonly origin: string; readonly parts: readonly string[] }> {
  if (asked.length === 0 || asked.length > SIGN_IN_PARTS_MAX) throw new Error(`A sign-in names between one and ${SIGN_IN_PARTS_MAX} parts.`);
  const parts = [...new Set(await Promise.all(asked.map((a) => partHashOf(a.part, a.challenge))))].sort();
  if (parts.length !== asked.length) throw new Error("Two parts gave the same challenge.");
  return { v, carrier, origin, parts };
}

/**
 * The base64url challenge a passkey is asked to sign: SHA-256 of the statement tag and the statement, so no part can
 * hand the passkey a hash of its own choosing (R1).
 */
export async function passkeyChallengeFor(s: SignInStatement | RegisterStatement): Promise<string> {
  return bytesToBase64Url(await taggedHash(STATEMENT_TAG, jcs(s)));
}

/** The first form's: the bare hash of the statement. Read in what was recorded, never asked of a passkey again. */
export async function firstPasskeyChallengeFor(s: RegisterStatementFirst | SignInStatementFirst): Promise<string> {
  return challengeOf(jcs(s));
}

/* ── reading them: the same for the device, the host and a stranger ──── */

const HEX64 = /^[0-9a-f]{64}$/;

function exactKeys(o: unknown, keys: readonly string[]): o is Record<string, unknown> {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return false;
  const have = Object.keys(o);
  return have.length === keys.length && keys.every((k) => k in o);
}

/** The host's challenge, closed: every field a string, the invitation on a registration's alone. */
export function readChallenge(c: unknown, purpose: Challenge["purpose"]): c is Challenge {
  const keys = ["v", "purpose", "part", "establishment", "origin", "nonce", "issuedAt", "until", "code"];
  if (purpose === "register") keys.push("invitation");
  if (!exactKeys(c, keys)) return false;
  return c.v === CHALLENGE_FORMAT && c.purpose === purpose && keys.every((k) => typeof c[k] === "string");
}

/** A statement of the second form, closed: its parts' hashes sorted, each once, one to eight of them. */
export function readStatement<V extends typeof SIGN_IN_STATEMENT_FORMAT | typeof REGISTER_STATEMENT_FORMAT>(s: unknown, v: V): s is { readonly v: V; readonly carrier: string; readonly origin: string; readonly parts: readonly string[] } {
  if (!exactKeys(s, ["v", "carrier", "origin", "parts"])) return false;
  if (s.v !== v || typeof s.carrier !== "string" || typeof s.origin !== "string" || !Array.isArray(s.parts)) return false;
  const parts = s.parts as unknown[];
  if (parts.length < 1 || parts.length > SIGN_IN_PARTS_MAX) return false;
  return parts.every((p, i) => typeof p === "string" && HEX64.test(p) && (i === 0 || (parts[i - 1] as string) < p));
}

/**
 * Whether a value given as a part's challenge names the part it was asked of and this page's address. The device asks
 * it of every part's before anything is signed; a part's challenge it cannot read is refused, never passed on.
 */
export function namesItsPart(challenge: unknown, part: string, origin: string): boolean {
  if (typeof challenge !== "object" || challenge === null || Array.isArray(challenge)) return false;
  const c = challenge as Record<string, unknown>;
  return c.part === part && c.origin === origin;
}
