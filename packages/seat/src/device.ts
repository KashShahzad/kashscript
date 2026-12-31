// ============================================================================
// The seat's side, alone (OS-3; its own package since OS-11 (1/2), 4 of 4):
// what a phone or a laptop runs. NOTHING HERE READS A MANIFEST, IMPORTS A
// CARTRIDGE OR NAMES AN ACT: whoever calls it says which act, at which
// version, touching which objects. A host's own device class is this one
// with the manifests' names supplied.
// ----------------------------------------------------------------------------
//   · The device key is made here, as a WebCrypto P-256 key whose private half
//     cannot be exported. IT NEVER LEAVES THE DEVICE: the host sees its
//     did:kash and its signatures, nothing more.
//   · At each sign-in, the passkey signs a statement this device built (OS-11):
//     its key, its address, and each part's challenge by a tagged hash. Each act
//     of the sign-in is then signed by the device key, carrying it.
//   · The host never mints a seat's key. It cannot sign as a seat.
//   · THE DEVICE HOLDS THE HOST TO WHAT IT SHOWED (OS-3h): it keeps the
//     ledger's last head it checked, names it in every entry it signs, and takes
//     a new one only with the proof that nothing it held has gone.
// ============================================================================


import { type DsseEnvelope, signEnvelope, verifyEnvelope } from "@kashscript/attest/dsse";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { compressP256PublicKey, deriveDidForKey, isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";

import { base64UrlToBytes, bytesToBase64Url, fromUtf8, isObj, own, randomId, randomToken, sha256Hex, utf8 } from "./bytes.ts";
import { type ActRef, bodyOf, type EntryBody, type HelperMandate, type MandateCitation, type ObjectRef, type PreparedCitation, type RuleCitation, type WorkMandate, mandateHashOf } from "./entry.ts";
import {
  CLOCKS_DIFFER_MS,
  ENTRY_FORMAT,
  ENTRY_FORMAT_FIRST,
  ENTRY_PAYLOAD_TYPE,
  EXPORT_REQUEST_FORMAT,
  EXPORT_REQUEST_PAYLOAD_TYPE,
  FRESH_SIGN_IN_MS,
  HELD_HEADS_MAX,
  HEX64,
  INVITATION_MAX_MS,
  ISO_INSTANT,
  ledgerChainOf,
  MANDATE_MAX_MS,
  REGISTER_STATEMENT_FORMAT,
  SEAT_REQUEST_FORMAT,
  SEAT_REQUEST_PAYLOAD_TYPE,
  SIGN_IN_STATEMENT_FORMAT,
  WORK_MANDATE_FORMAT,
} from "./format.ts";
import { dayEndsAt } from "./day.ts";
import { checkEvidence, type EvidenceDeclared, type EvidenceVerdict, type ShownRow } from "./evidence.ts";
import { placedRows, type PlacedRows } from "./placed.ts";
import { headExtends, type ReadHead, readHead, rowHashOf, rowInHead } from "./proof.ts";
import { type AskedPart, type Challenge, namesItsPart, partHashOf, passkeyChallengeFor, readChallenge, readStatement, type RegisterChallenges, type SignInCeremony, statementOf } from "./statement.ts";
import type { HeadRef } from "./tree.ts";
import { type Assertion, checkAssertion, COSE_EDDSA, COSE_ES256, passkeyOfCose, passkeyOfRegistration, type RegisteredPasskey, type Registration } from "./webauthn.ts";

/** Defined false by a host's release (BUD-1's D; OS-11t): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** The browser's passkey calls, as a port: `navigator.credentials` in a page, a software passkey in the tests. */
export interface AuthenticatorCreateInput {
  readonly rpId: string;
  readonly rpName: string;
  readonly userName: string;
  /** The passkey's user handle, base64url (`userHandleFor`): the establishment it is made in, and random characters; never a person. */
  readonly userId: string;
  /** base64url — what clientDataJSON will carry verbatim. */
  readonly challenge: string;
  readonly pubKeyCredParams?: readonly number[];
}

export interface AuthenticatorGetInput {
  readonly rpId: string;
  readonly challenge: string;
  readonly allowCredentialIds?: readonly string[];
}

export interface Authenticator {
  create(input: AuthenticatorCreateInput): Promise<Registration>;
  /** Null when there is no passkey for this RP ID here (the browser's NotAllowedError), so the page can offer to make one. */
  get(input: AuthenticatorGetInput): Promise<Assertion | null>;
  /**
   * One touch that signs nothing any part keeps (WS-10; the workspace plan §4.2): the user handle of the passkey the person
   * chooses for this RP ID, base64url, or null when there is none here. What a device that knows nothing yet starts from.
   */
  read?(input: { readonly rpId: string }): Promise<string | null>;
}

/** The user handle's form (WS-10): an establishment's id, a dot, and 16 random characters. */
const USER_HANDLE = /^(est_[0-9a-f]{24})\.[A-Za-z0-9_-]{16}$/;

/**
 * A new passkey's user handle (WS-10; the workspace plan §4.2), base64url of its UTF-8 bytes: the establishment it is made
 * in, so that a device that knows nothing can ask for that ledger, and 16 random characters, because an authenticator
 * replaces one passkey with another made for the same site and user handle (WebAuthn §6.3.2). It names no person and no
 * seat, and no part ever sees it: an assertion sent anywhere carries none.
 */
export function userHandleFor(establishment: string): string {
  return bytesToBase64Url(utf8(`${establishment}.${randomToken(12)}`));
}

/** The establishment a passkey's user handle names, or null for any other handle (a passkey made before WS-10 among them). */
export function establishmentOfUserHandle(handle: string | null | undefined): string | null {
  if (typeof handle !== "string" || handle.length === 0 || handle.length > 128) return null;
  try {
    return USER_HANDLE.exec(fromUtf8(base64UrlToBytes(handle)))?.[1] ?? null;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}

/** Which establishment a passkey here was made in, by one touch that signs nothing a part keeps; null when none says. */
export async function establishmentOfPasskeyHere(authenticator: Authenticator, rpId: string): Promise<string | null> {
  if (authenticator.read === undefined) return null;
  return establishmentOfUserHandle(await authenticator.read({ rpId }));
}

/** What a device knows about the ledger it acts in. */
export interface LedgerContext {
  readonly establishment: string;
  readonly orgDid: string;
  readonly origin: string;
  readonly rpId: string;
  /** The host's key for this ledger, which signs its heads (OS-3h). A device keeps the one it first knew. */
  readonly hostKey: string;
  /** Where this ledger's part answers, if not at its own address (OS-11): the address a device asks for its challenge. */
  readonly part?: string;
}

/** A class of device: the base, or one that names the acts it signs (a host's). */
export type DeviceClass<T extends SeatDeviceBase> = new (privateKey: CryptoKey, publicKeyRaw: Uint8Array, did: string, authenticator: Authenticator, ledger: LedgerContext) => T;

/** A device key's did:kash. */
export function didOfDeviceKey(publicKeyRaw: Uint8Array): string {
  return deriveDidForKey({ type: "P-256", publicKey: compressP256PublicKey(publicKeyRaw) });
}

/** A head the device checked, as the host signed it. */
interface HeldHead {
  readonly ref: HeadRef;
  readonly envelope: DsseEnvelope;
  /** False where this browser could not check the host's signature on it (no Ed25519): its hashes hold the host here, and it may prove nothing to anyone else. */
  readonly signed: boolean;
}

const sameHead = (a: HeadRef, b: HeadRef): boolean => a.treeSize === b.treeSize && a.rootHash === b.rootHash;

/** How many of the heads it let go of a device remembers: enough for a page to tell its storage, and not its whole life. */
const LET_GO_MAX = 64;

/** Why a device does not take what the host shows for the ledger it saw (OS-3h). */
export type NotAsSeenCode = "LEDGER_SHORTER" | "LEDGER_CHANGED" | "HEAD_NOT_THIS_LEDGERS" | "ROW_NOT_WHAT_WAS_SIGNED";

/**
 * The ledger the host shows is not the one this device saw (OS-3h): entries it saw are missing or changed, or
 * the row the host answered with is not what was signed here. What the device holds is the host's own signature on the
 * ledger as it was, and is the person's to keep and to show.
 */
export class LedgerNotAsSeen extends Error {
  constructor(
    readonly code: NotAsSeenCode,
    message: string,
    /** The heads this device holds, as the host signed them. */
    readonly held: readonly DsseEnvelope[],
    /** The host says the entry is in the ledger: something was signed and may be recorded, so nothing here says it was not. */
    readonly answered: boolean,
    /** Whether this device could check the host's signature on every one of them. */
    readonly heldSigned: boolean,
  ) {
    super(message);
    this.name = "LedgerNotAsSeen";
  }
}

/** The device, with no act of its own: the caller names each act it signs. */
export class SeatDeviceBase {
  private signInCeremony: SignInCeremony | null = null;
  private seatInfo: { readonly id: string; readonly passkey: RegisteredPasskey } | null = null;
  /** The heads this device checked and has not yet been shown inside a later one: one, but for a moment when two acts were answered at once. */
  private heads: HeldHead[] = [];
  /** Heads it has let go of since it was made: each was shown to be inside a later one. */
  private inside: DsseEnvelope[] = [];
  /** The head it had when its person signed in, or when its last act was answered: what an act that waits for nothing names. */
  private settled: HeadRef | null = null;
  /** How far the host's clock is from this device's, as its last challenge from the host showed (OS-11). */
  private hostOffsetMs = 0;

  /** Made by `make` or `restore`, never directly: the key is the device's own. */
  constructor(
    private readonly privateKey: CryptoKey,
    readonly publicKeyRaw: Uint8Array,
    readonly did: string,
    private readonly authenticator: Authenticator,
    readonly ledger: LedgerContext,
  ) {}

  /**
   * The name a new passkey is made under when the caller gives none: what the person's authenticator shows beside it.
   * Display only, never in signed bytes. The base names the address; a host's own device class names itself.
   */
  protected get defaultRpName(): string {
    return this.ledger.rpId;
  }

  /** A fresh device key for this ledger. Its private half is not extractable. */
  static async make<T extends SeatDeviceBase>(this: DeviceClass<T>, authenticator: Authenticator, ledger: LedgerContext): Promise<T> {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    return new this(pair.privateKey, raw, didOfDeviceKey(raw), authenticator, ledger);
  }

  /**
   * A device key kept on this device (OS-4: a page keeps it in IndexedDB, which holds a CryptoKey without ever
   * exposing its private bytes). Restoring it never makes it extractable.
   */
  static restore<T extends SeatDeviceBase>(this: DeviceClass<T>, kept: { readonly privateKey: CryptoKey; readonly publicKeyRaw: Uint8Array }, authenticator: Authenticator, ledger: LedgerContext): T {
    return new this(kept.privateKey, kept.publicKeyRaw, didOfDeviceKey(kept.publicKeyRaw), authenticator, ledger);
  }

  /** What the device keeps to act again after a restart: the key (a CryptoKey, not extractable) and its public half. */
  get keepable(): { readonly privateKey: CryptoKey; readonly publicKeyRaw: Uint8Array } {
    return { privateKey: this.privateKey, publicKeyRaw: this.publicKeyRaw };
  }

  get seat(): { readonly id: string; readonly passkey: RegisteredPasskey } | null {
    return this.seatInfo;
  }

  get signedIn(): SignInCeremony | null {
    return this.signInCeremony;
  }

  /** Resume a seat on this device (after a restart): the seat and its passkey, as the device kept them. */
  remember(seat: { readonly id: string; readonly passkey: RegisteredPasskey }): void {
    this.seatInfo = seat;
  }

  /**
   * Keep the seat a sign-in's answer names, only once this device has held it to the passkey that just signed (WS-10;
   * OS-11r's first smaller item). The answer carries the entry that registered that passkey: it must be this ledger's, one
   * of the acts the caller names, signed by the device key it names, over the very credential that signed this sign-in,
   * with a key this sign-in's own signature verifies under, and for the seat the answer names. A host that names another
   * seat, or another passkey, is refused here, and nothing is kept. Since WS-10r the entry must also have been taken in a
   * sign-in by that very passkey, vouching for the device that signed the entry, at this address: a take the host signed
   * itself, around a passkey whose public half it holds, is refused. Where this browser cannot run an algorithm the entry
   * or the passkey needs, nothing is kept either, and it throws `ALG_UNAVAILABLE`: that is no `SIGN_IN_SEAT` (KS-B3).
   */
  async rememberSignIn(answer: { readonly seat?: { readonly id?: unknown }; readonly take?: unknown }, takeActs: readonly string[]): Promise<{ readonly id: string; readonly passkey: RegisteredPasskey }> {
    const ceremony = this.signInCeremony;
    if (ceremony === null) throw new Error("Sign in first.");
    const refuse = (why: string): Error => new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`SIGN_IN_SEAT: ${why}`) : "SIGN_IN_SEAT:");
    const take = answer.take;
    const seatId = answer.seat?.id;
    if (!isObj(take) || typeof seatId !== "string") throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the answer does not show which seat this passkey holds.") : "");
    const env = take as unknown as DsseEnvelope;
    if (env.payloadType !== ENTRY_PAYLOAD_TYPE) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown is not a ledger entry.") : "");
    const body = bodyOf(env);
    if (body === null || (body.v !== ENTRY_FORMAT && body.v !== ENTRY_FORMAT_FIRST) || body.establishment !== this.ledger.establishment || body.principal !== this.ledger.orgDid || !takeActs.includes(body.act.name) || body.actor.kind !== "seat") throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown is not a take in this ledger.") : "");
    const device = body.actor.device;
    if (!Array.isArray(env.signatures) || env.signatures.length !== 1 || env.signatures[0]!.keyid !== device) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown is not signed by the device it names.") : "");
    try {
      const v = await verifyEnvelope(env, (k) => resolveVerificationKey(k));
      if (!v.ok || !v.verifiedKeyids.includes(device)) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown does not verify.") : "");
    } catch (e) {
      rethrowIfOutOfRoom(e);
      if (isAlgorithmUnsupported(e)) throw e; // not judged, so not said to be another's (KS-B3)
      throw e instanceof Error && e.message.startsWith("SIGN_IN_SEAT") ? e : refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown does not verify.") : "");
    }
    const p = (body.data as { passkey?: Record<string, unknown> } | undefined)?.passkey;
    if (!isObj(p) || typeof p.credentialId !== "string" || typeof p.cose !== "string" || typeof p.did !== "string" || (p.alg !== "ES256" && p.alg !== "EdDSA")) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown names no passkey.") : "");
    // Its algorithm and did:kash are the key's own, never the entry's word for them (WS-10, 3 of 3).
    const derived = passkeyOfCose(p.credentialId, p.cose);
    if (!derived.ok || derived.passkey.did !== p.did || derived.passkey.alg !== p.alg) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown names a passkey whose key is not the one it says.") : "");
    const passkey: RegisteredPasskey = derived.passkey;
    if (passkey.credentialId !== ceremony.assertion.credentialId || body.actor.key !== passkey.did) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown registered another passkey than the one that signed.") : "");
    if (body.actor.seat !== seatId) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the seat named is not the one this passkey took.") : "");
    // The take was itself signed in by that passkey, vouching for the device that signed it, at this address (WS-10r): what
    // the ledger asks of every take. Else a host could sign a take of its own around a passkey it holds the public half of,
    // naming whichever seat it liked, and this device would sign as that seat from then on.
    const taken = (body.ceremony as { signIn?: Record<string, unknown> } | undefined)?.signIn;
    if (!isObj(taken) || !readStatement(taken.statement, SIGN_IN_STATEMENT_FORMAT) || !readChallenge(taken.challenge, "sign-in") || !isObj(taken.assertion)) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown was not taken in a sign-in this device checks.") : "");
    const ts = taken.statement;
    const tc = taken.challenge;
    if (ts.carrier !== device || ts.origin !== this.ledger.origin || tc.origin !== this.ledger.origin || tc.establishment !== this.ledger.establishment || !ts.parts.includes(await partHashOf(tc.part, tc))) {
      throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the sign-in the entry was taken in does not vouch for the device that signed it, at this address.") : "");
    }
    const vouched = await checkAssertion(taken.assertion as unknown as Assertion, passkey, await passkeyChallengeFor(ts), { origin: this.ledger.origin, rpId: this.ledger.rpId });
    if (!vouched.ok) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the entry shown was not signed in by the passkey it registered.") : "");
    const checked = await checkAssertion(ceremony.assertion, passkey, await passkeyChallengeFor(ceremony.statement), { origin: this.ledger.origin, rpId: this.ledger.rpId });
    if (!checked.ok) throw refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("this sign-in's signature does not verify under the passkey the entry registered.") : "");
    this.seatInfo = { id: seatId, passkey };
    return this.seatInfo;
  }

  /* ── holding the host to what it showed (OS-3h) ───────────── */

  /** The head an entry signed here now would name: the longest this device has checked. */
  get after(): HeadRef | null {
    return this.heads[this.heads.length - 1]?.ref ?? null;
  }

  /** The heads this device holds, as the host signed them: what it keeps, and what its person can show. */
  get heldHeads(): readonly DsseEnvelope[] {
    return this.heads.map((h) => h.envelope);
  }

  /** The heads let go of since this device was made, because each was shown to be inside a later one: what need not be kept any more. */
  get letGo(): readonly DsseEnvelope[] {
    return this.inside;
  }

  /** Could this device check the host's signature on every head it holds? A browser without Ed25519 cannot. */
  get heldSigned(): boolean {
    return this.heads.every((h) => h.signed);
  }

  /** Resume with the heads this device kept. One that is not this ledger's, or is not signed by its host, is not taken up. */
  async rememberHeads(envelopes: readonly DsseEnvelope[]): Promise<void> {
    for (const envelope of envelopes) {
      const read = await readHead(envelope, this.ledger.hostKey);
      if (read.ok) this.hold(read, envelope, []);
    }
  }

  /** Take up a head that was shown to hold everything in `inside`: those are let go of, because it holds them. */
  private hold(read: ReadHead, envelope: DsseEnvelope, inside: readonly HeadRef[]): void {
    const { head: ref, signatureChecked: signed } = read;
    const kept = this.heads.filter((h) => !sameHead(h.ref, ref) && !inside.some((x) => sameHead(h.ref, x)));
    this.inside = [...this.inside, ...this.heads.filter((h) => !sameHead(h.ref, ref) && !kept.includes(h)).map((h) => h.envelope)].slice(-LET_GO_MAX);
    this.heads = [...kept, { ref, envelope, signed }].sort((a, b) => a.ref.treeSize - b.ref.treeSize);
  }

  private notAsSeen(code: NotAsSeenCode, message: string, answered: boolean): LedgerNotAsSeen {
    return new LedgerNotAsSeen(code, message, this.heldHeads, answered, this.heldSigned);
  }

  /**
   * Ask the host for the ledger's head, against the heads this device holds: at each sign-in, and before it signs (never
   * before a stop, which waits for nothing). NEVER BY READING A VIEW: what an entry names is when its person signed in or
   * acted, which the entry says already, and nothing of what they looked at in between (d49).
   */
  async headRequest(atMs: number = this.hostNow()): Promise<{ readonly request: DsseEnvelope; readonly seen: readonly HeadRef[] }> {
    const seen = this.heads.slice(-HELD_HEADS_MAX).map((h) => h.ref);
    return { request: await this.seatRequest({ head: { seen } }, atMs), seen };
  }

  /**
   * The host's answer to it: taken only when it proves that everything this device held is still there, unchanged and in
   * place. `forAct` when it was asked for an act about to be signed: that act names it, and if the act is then refused,
   * nothing signed later without asking says that it was tried (d49).
   */
  async see(seen: readonly HeadRef[], answer: unknown, opts: { readonly forAct?: boolean } = {}): Promise<void> {
    const a = isObj(answer) ? answer : {};
    const read = await readHead(a.head, this.ledger.hostKey);
    if (!read.ok) throw this.notAsSeen(read.code, read.message, false);
    for (const [i, h] of seen.entries()) {
      if (read.head.treeSize < h.treeSize) throw this.notAsSeen("LEDGER_SHORTER", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This ledger is shorter than the one this device saw: entries are missing from it.") : "", false);
      if (!(await headExtends(h, read.head, Array.isArray(a.extends) ? a.extends[i] : null))) throw this.notAsSeen("LEDGER_CHANGED", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This ledger is not the one this device saw: entries it saw are missing, moved or changed.") : "", false);
    }
    this.hold(read, a.head as DsseEnvelope, seen);
    if (opts.forAct !== true) this.settled = this.after;
  }

  /**
   * The rows the host's head answer placed under its head (WS-11, 3 of 5): the ledger's opening, its time-zone entries
   * and this seat's own takes, each proving its place under the answered head, which must be one this device holds —
   * take it first (`see`). What the rows mean is the caller's to read, by each body's act: this device names none. An
   * answer whose placements do not prove is the ledger not as this device saw it. One whose signatures this browser cannot
   * check was not judged: that throws `ALG_UNAVAILABLE`, and says nothing of the ledger (KS-B3).
   */
  async placedIn(answer: unknown): Promise<PlacedRows> {
    const a = isObj(answer) ? answer : {};
    const read = await readHead(a.head, this.ledger.hostKey);
    if (!read.ok) throw this.notAsSeen(read.code, read.message, false);
    if (!this.heads.some((h) => sameHead(h.ref, read.head))) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("HEAD_NOT_HELD: take the head first (see), then read what is placed under it.") : "HEAD_NOT_HELD:");
    const rows = await placedRows(a.placed, read.head, this.ledger, this.seatInfo?.id ?? null);
    if (rows === null) throw this.notAsSeen("ROW_NOT_WHAT_WAS_SIGNED", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A row the host placed under its head does not prove its place there, or is not this ledger's.") : "", false);
    return rows;
  }

  /**
   * The host's answer to an entry this device signed: the row is that entry, at the time the host claims; it is in the
   * ledger's signed head; and that head holds everything the entry named. Anything else is refused, in words, and what the
   * device held it holds still. It says whether the host's time is far from this device's own, which is recorded nowhere.
   */
  async admitted(entry: DsseEnvelope, answer: unknown, atMs: number = Date.now()): Promise<{ readonly clocksDiffer: boolean }> {
    const after = bodyOf(entry)?.after;
    const r = isObj(answer) ? answer : {};
    const p = isObj(r.proof) ? r.proof : {};
    const { stepIndex, hash, claimedAt } = r;
    const { previousHash, signature } = p;
    const read = await readHead(p.head, this.ledger.hostKey);
    if (!read.ok) throw this.notAsSeen(read.code, read.message, true);
    const readable = typeof stepIndex === "number" && Number.isSafeInteger(stepIndex) && stepIndex >= 0 && typeof hash === "string" && HEX64.test(hash) && typeof claimedAt === "string" && ISO_INSTANT.test(claimedAt) && typeof previousHash === "string" && HEX64.test(previousHash) && typeof signature === "string";
    const worked = readable ? await rowHashOf(entry, { sessionId: ledgerChainOf(this.ledger.establishment), stepIndex, hostKey: this.ledger.hostKey, claimedAt, previousHash, signature }) : null;
    if (!readable || worked !== hash || !(await rowInHead(hash, stepIndex, read.head, p.path))) {
      throw this.notAsSeen("ROW_NOT_WHAT_WAS_SIGNED", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("The row the host answered with is not what was signed here, or is not in the ledger it signed.") : "", true);
    }
    // An act that named no head is held to whatever this device holds, by the next head it asks for.
    if (after !== undefined && !(await headExtends(after, read.head, p.extends))) {
      throw this.notAsSeen("LEDGER_CHANGED", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This ledger is not the one this device saw: entries it saw are missing, moved or changed.") : "", true);
    }
    this.hold(read, p.head as DsseEnvelope, after === undefined ? [] : [after]);
    if (this.settled === null || read.head.treeSize > this.settled.treeSize) this.settled = read.head;
    return { clocksDiffer: Math.abs(Date.parse(claimedAt) - atMs) > CLOCKS_DIFFER_MS };
  }

  /**
   * Go on from the ledger as the host gives it now, knowingly: the person's choice, after a loss was found. What the device
   * held comes back, to be kept: it is the host's own signature on the ledger as it was.
   */
  startAgain(): readonly DsseEnvelope[] {
    const held = this.heldHeads;
    this.heads = [];
    this.settled = null;
    return held;
  }

  private dsseSigner() {
    return {
      keyid: this.did,
      alg: "ES256" as const,
      publicKey: this.publicKeyRaw,
      sign: async (message: Uint8Array) => ({ signature: new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.privateKey, own(message))), format: "raw" as const }),
    };
  }

  /** Sign an entry body with the device key: a DSSE envelope over its canonical bytes. */
  async sign(body: EntryBody): Promise<DsseEnvelope> {
    return signEnvelope(body, ENTRY_PAYLOAD_TYPE, this.dsseSigner(), { canonical: true });
  }

  /** Where this ledger's part answers: the address a device asks it at, which its challenge must name (OS-11). */
  get part(): string {
    return this.ledger.part ?? this.ledger.origin;
  }

  /**
   * The host's own challenge, held to what this device asked (OS-11; R2): its form, its purpose, this ledger, this page's
   * address and the part it was asked of. A challenge passed on from another part names that part, and is refused here,
   * before anything is signed.
   */
  private ownChallenge(c: unknown, purpose: Challenge["purpose"]): Challenge {
    if (!readChallenge(c, purpose)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`CHALLENGE_SHAPE: this is not ${purpose === "register" ? "a registration's" : "a sign-in's"} challenge from this ledger's part.`) : "CHALLENGE_SHAPE:");
    if (c.part !== this.part || c.origin !== this.ledger.origin || c.establishment !== this.ledger.establishment) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("CHALLENGE_NOT_FOR_PART: this challenge was not given by the part this device asked, for this ledger and this address.") : "CHALLENGE_NOT_FOR_PART:");
    const issued = Date.parse(c.issuedAt);
    if (Number.isFinite(issued)) this.hostOffsetMs = issued - Date.now();
    return c;
  }

  /**
   * The host's time as this device last learned it, from the host's own challenge (OS-11): a signed request names it, so a
   * device whose clock is wrong can still sign in and ask. Its person is still told when the clocks differ (`admitted`).
   */
  hostNow(): number {
    return Date.now() + this.hostOffsetMs;
  }

  /** Every other part's challenge names the part it was asked of and this page's address, or nothing is signed (R2). */
  private asked(own: Challenge, others: readonly AskedPart[]): AskedPart[] {
    for (const o of others) {
      if (o.part === this.part) {
        // WS-11, 4 of 5 (§4.4, §4.6): the organisation's establishments at one address are served by one part, so a
        // SIBLING establishment's challenge rides the same touch. It must be this part's own challenge, of this purpose,
        // at this address, for ANOTHER establishment: this ledger's part is still asked once for this ledger.
        const c = o.challenge;
        if (!readChallenge(c, own.purpose) || c.part !== this.part || c.origin !== this.ledger.origin || c.establishment === this.ledger.establishment) {
          throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("CHALLENGE_NOT_FOR_PART: this ledger's part is asked once, beside a sibling establishment's own challenge at this address.") : "CHALLENGE_NOT_FOR_PART:");
        }
        continue;
      }
      if (!namesItsPart(o.challenge, o.part, this.ledger.origin)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`CHALLENGE_NOT_FOR_PART: the challenge given by ${o.part} does not name it and this address.`) : "CHALLENGE_NOT_FOR_PART:");
    }
    return [{ part: this.part, challenge: own }, ...others];
  }

  /**
   * Take a seat on a registration's two challenges: make the passkey at the establishment's address over a statement this
   * device built, sign in with it at once, and sign the `seat.take` entry with the device key. The seat's id is made here
   * (OS-11): the challenge names none. Other parts' challenges join the same two touches (§4.4: one *make* and one *use*).
   */
  async takeSeat(
    answer: RegisterChallenges & { readonly head?: DsseEnvelope },
    input: { readonly role: string; readonly userName: string; readonly rpName?: string },
    opts: { readonly others?: { readonly register?: readonly AskedPart[]; readonly signIn?: readonly AskedPart[] }; readonly act: ActRef },
  ): Promise<DsseEnvelope> {
    const register = this.ownChallenge(answer?.register, "register");
    const signInChallenge = this.ownChallenge(answer?.signIn, "sign-in");
    // The head a new device starts from: the first it is given is the first it holds the host to (OS-3h).
    if (this.heads.length === 0) {
      const read = await readHead(answer.head, this.ledger.hostKey);
      if (!read.ok) throw this.notAsSeen(read.code, read.message, false);
      this.hold(read, answer.head!, []);
    }
    const rs = await statementOf(REGISTER_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(register, opts.others?.register ?? []));
    const registration = await this.authenticator.create({
      rpId: this.ledger.rpId,
      rpName: input.rpName ?? this.defaultRpName,
      userName: input.userName,
      userId: userHandleFor(this.ledger.establishment),
      challenge: await passkeyChallengeFor(rs),
      pubKeyCredParams: [COSE_ES256, COSE_EDDSA],
    });
    // Read, not checked: the host checks the registration's origin, address, challenge and key, and says why it refuses.
    const passkey = passkeyOfRegistration(registration);
    const ss = await statementOf(SIGN_IN_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(signInChallenge, opts.others?.signIn ?? []));
    const assertion = await this.authenticator.get({ rpId: this.ledger.rpId, challenge: await passkeyChallengeFor(ss), allowCredentialIds: [passkey.credentialId] });
    if (assertion === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_MISSING: the passkey just made did not sign.") : "PASSKEY_MISSING:");
    const seat = randomId("seat");
    this.seatInfo = { id: seat, passkey };
    this.signInCeremony = { statement: ss, assertion, challenge: signInChallenge };
    return this.sign({
      v: ENTRY_FORMAT,
      establishment: this.ledger.establishment,
      act: { name: opts.act.name, version: opts.act.version },
      actor: { kind: "seat", seat, key: passkey.did, device: this.did },
      principal: this.ledger.orgDid,
      mandate: null,
      rule: null,
      objects: [],
      after: this.after!,
      data: { invitation: register.invitation!, role: input.role, passkey: { credentialId: passkey.credentialId, alg: passkey.alg, cose: passkey.cose, did: passkey.did } },
      ceremony: { register: { statement: rs, registration, challenge: register }, signIn: this.signInCeremony },
    });
  }

  /**
   * Take a seat with a passkey its person already holds at this business (WS-10, 3 of 3; §4.6): a seat in another
   * establishment at the same address, and no passkey made twice. The passkey signs the registration's statement this
   * device built, then signs in; the entry names the passkey's public half, which this device holds from its take in the
   * other establishment, or from the take a sign-in there answered with. Two touches, both a *use*.
   */
  async takeSeatWith(
    answer: RegisterChallenges & { readonly head?: DsseEnvelope },
    input: { readonly role: string; readonly passkey: RegisteredPasskey },
    opts: { readonly others?: { readonly register?: readonly AskedPart[]; readonly signIn?: readonly AskedPart[] }; readonly act: ActRef },
  ): Promise<DsseEnvelope> {
    const register = this.ownChallenge(answer?.register, "register");
    const signInChallenge = this.ownChallenge(answer?.signIn, "sign-in");
    if (this.heads.length === 0) {
      const read = await readHead(answer.head, this.ledger.hostKey);
      if (!read.ok) throw this.notAsSeen(read.code, read.message, false);
      this.hold(read, answer.head!, []);
    }
    const derived = passkeyOfCose(input.passkey.credentialId, input.passkey.cose);
    if (!derived.ok) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${derived.code}: ${derived.message}`) : `${derived.code}:`);
    const passkey = derived.passkey;
    const rs = await statementOf(REGISTER_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(register, opts.others?.register ?? []));
    const held = await this.authenticator.get({ rpId: this.ledger.rpId, challenge: await passkeyChallengeFor(rs), allowCredentialIds: [passkey.credentialId] });
    if (held === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_MISSING: the passkey held here did not sign.") : "PASSKEY_MISSING:");
    if (held.credentialId !== passkey.credentialId) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_OTHER: another passkey signed than the one this seat is taken with.") : "PASSKEY_OTHER:");
    const ss = await statementOf(SIGN_IN_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(signInChallenge, opts.others?.signIn ?? []));
    const assertion = await this.authenticator.get({ rpId: this.ledger.rpId, challenge: await passkeyChallengeFor(ss), allowCredentialIds: [passkey.credentialId] });
    if (assertion === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_MISSING: the passkey held here did not sign.") : "PASSKEY_MISSING:");
    const seat = randomId("seat");
    this.seatInfo = { id: seat, passkey };
    this.signInCeremony = { statement: ss, assertion, challenge: signInChallenge };
    return this.sign({
      v: ENTRY_FORMAT,
      establishment: this.ledger.establishment,
      act: { name: opts.act.name, version: opts.act.version },
      actor: { kind: "seat", seat, key: passkey.did, device: this.did },
      principal: this.ledger.orgDid,
      mandate: null,
      rule: null,
      objects: [],
      after: this.after!,
      data: { invitation: register.invitation!, role: input.role, passkey: { credentialId: passkey.credentialId, alg: passkey.alg, cose: passkey.cose, did: passkey.did } },
      ceremony: { register: { statement: rs, assertion: held, challenge: register }, signIn: this.signInCeremony },
    });
  }

  /**
   * Sign in (OS-11; R1, R2): the passkey signs once, over a statement this device built — its own key, this address, and
   * the tagged hash of each part's challenge with the address it was asked at — and is given nothing a part handed over.
   * A device that holds no seat yet is told which by the sign-in's answer (`signInRequest`, then `remember`).
   */
  async signIn(challenge: unknown, opts: { readonly others?: readonly AskedPart[] } = {}): Promise<SignInCeremony> {
    const own = this.ownChallenge(challenge, "sign-in");
    const ss = await statementOf(SIGN_IN_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(own, opts.others ?? []));
    const assertion = await this.authenticator.get({ rpId: this.ledger.rpId, challenge: await passkeyChallengeFor(ss), ...(this.seatInfo !== null ? { allowCredentialIds: [this.seatInfo.passkey.credentialId] } : {}) });
    if (assertion === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_MISSING: no passkey for this address here.") : "PASSKEY_MISSING:");
    if (this.seatInfo !== null && assertion.credentialId !== this.seatInfo.passkey.credentialId) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_OTHER: another passkey signed than this seat's.") : "PASSKEY_OTHER:");
    this.signInCeremony = { statement: ss, assertion, challenge: own };
    return this.signInCeremony;
  }

  /**
   * Adopt the one touch's statement for a sibling establishment at this address (WS-11, 4 of 5; §4.4): the passkey signed
   * ONE statement holding every establishment's challenge, on the device whose key both ledgers' requests name. This
   * sibling's device holds its own challenge in that statement and carries the same assertion; nothing is signed again.
   * The statement must name this device key and this address, and hold this part's challenge for this ledger, or nothing
   * is adopted (R1, R2).
   */
  async signInWith(touch: { readonly statement: unknown; readonly assertion: SignInCeremony["assertion"] }, challenge: unknown): Promise<SignInCeremony> {
    const own = this.ownChallenge(challenge, "sign-in");
    const s = touch.statement;
    if (!readStatement(s, SIGN_IN_STATEMENT_FORMAT)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("STATEMENT_SHAPE: this is not a sign-in statement.") : "STATEMENT_SHAPE:");
    if (s.carrier !== this.did || s.origin !== this.ledger.origin) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("STATEMENT_NOT_THIS_DEVICE: the one touch's statement names another device key or another address.") : "STATEMENT_NOT_THIS_DEVICE:");
    if (!s.parts.includes(await partHashOf(this.part, own))) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("CHALLENGE_NOT_FOR_PART: the one touch's statement does not hold this ledger's challenge.") : "CHALLENGE_NOT_FOR_PART:");
    this.signInCeremony = { statement: s, assertion: touch.assertion, challenge: own };
    return this.signInCeremony;
  }

  /**
   * The sign-in as the host is asked it (OS-11; R2): a request this device key signed, carrying the statement. It names
   * the device key alone, so the answer, which says whose seat the passkey holds, is given to this key and nobody else.
   */
  async signInRequest(atMs: number = this.hostNow()): Promise<DsseEnvelope> {
    if (this.signInCeremony === null) throw new Error("Sign in first.");
    const body = { v: SEAT_REQUEST_FORMAT, establishment: this.ledger.establishment, signIn: true, at: new Date(atMs).toISOString(), actor: { device: this.did }, ceremony: this.signInCeremony };
    return signEnvelope(body, SEAT_REQUEST_PAYLOAD_TYPE, this.dsseSigner(), { canonical: true });
  }

  /** An entry for an act in the current sign-in: the caller names the act, its version and the objects it touches. */
  async signAct(
    act: ActRef,
    input: {
      readonly mandate: MandateCitation | null;
      readonly rule?: RuleCitation | null;
      readonly objects?: readonly ObjectRef[];
      readonly text?: string;
      readonly check?: "same-person";
      readonly data?: Record<string, unknown>;
      /** OS-6: the exception under which a helper laid out these bytes. */
      readonly prepared?: PreparedCitation;
      /** Signed without asking for the head first, because it waits for nothing: it names the head this device had when its person signed in or last acted, or none. */
      readonly unasked?: boolean;
    },
  ): Promise<DsseEnvelope> {
    if (this.seatInfo === null || this.signInCeremony === null) throw new Error("Sign in first.");
    const after = input.unasked === true ? this.settled : this.after;
    if (after === null && input.unasked !== true) throw new Error("This device has not seen the ledger's head yet: ask for it, then sign.");
    return this.sign({
      v: ENTRY_FORMAT,
      establishment: this.ledger.establishment,
      act: { name: act.name, version: act.version },
      actor: { kind: "seat", seat: this.seatInfo.id, key: this.seatInfo.passkey.did, device: this.did },
      principal: this.ledger.orgDid,
      mandate: input.mandate,
      rule: input.rule ?? null,
      objects: input.objects ?? [],
      ...(after !== null ? { after } : {}),
      ...(input.text !== undefined ? { text: input.text } : {}),
      ...(input.check !== undefined ? { check: input.check } : {}),
      ...(input.data !== undefined ? { data: input.data } : {}),
      ...(input.prepared !== undefined ? { prepared: input.prepared } : {}),
      ceremony: { signIn: this.signInCeremony },
    });
  }

  /** An invitation: the link's token is made here, and only its SHA-256 goes to the host. The link is the inviter's to hand over. */
  async invite(role: string, mandate: MandateCitation, act: ActRef): Promise<{ readonly entry: DsseEnvelope; readonly token: string; readonly invitationId: string }> {
    if (this.signInCeremony === null) throw new Error("Sign in first.");
    const token = randomToken(32);
    const invitationId = randomId("inv");
    const from = Date.parse(this.signInCeremony.challenge.issuedAt);
    const expiresAt = new Date(from + INVITATION_MAX_MS).toISOString();
    const entry = await this.signAct(act, { mandate, data: { invitation: { id: invitationId, tokenSha256: await sha256Hex(token), role, expiresAt } } });
    return { entry, token, invitationId };
  }

  /**
   * A link for a new passkey of a seat (WS-10): its token made here, only its SHA-256 sent. For this device's own
   * seat it is made within ten minutes of signing in, and ends by then, so a few minutes at an unlocked device cannot become
   * a link taken days later: sign in again first. For another seat (the owner's, under a mandate), it lasts seven days, and
   * the passkey taken on it waits 72 hours. `replaces` is the passkey it takes the place of; none only for the owner's second.
   */
  async passkeyLink(target: { readonly seat: string; readonly replaces: string | null }, mandate: MandateCitation | null, act: ActRef, atMs: number = this.hostNow()): Promise<{ readonly entry: DsseEnvelope; readonly token: string; readonly invitationId: string; readonly expiresAt: string }> {
    if (this.seatInfo === null || this.signInCeremony === null) throw new Error("Sign in first.");
    const own = target.seat === this.seatInfo.id;
    const from = Date.parse(this.signInCeremony.challenge.issuedAt);
    if (own && atMs - from > FRESH_SIGN_IN_MS) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("SIGN_IN_NOT_FRESH: a link for your own new passkey is made within ten minutes of signing in. Sign in again.") : "SIGN_IN_NOT_FRESH:");
    const token = randomToken(32);
    const invitationId = randomId("inv");
    const expiresAt = new Date(from + (own ? FRESH_SIGN_IN_MS : INVITATION_MAX_MS)).toISOString();
    const entry = await this.signAct(act, { mandate: own ? null : mandate, data: { seat: target.seat, invitation: { id: invitationId, tokenSha256: await sha256Hex(token), expiresAt }, replaces: target.replaces } });
    return { entry, token, invitationId, expiresAt };
  }

  /**
   * Take a link for a new passkey of a seat that exists (WS-10): make the passkey at the establishment's address, sign in
   * with it at once, and sign the take with this device's key. The seat is the link's, told by whoever handed it over, and
   * the ledger holds the take to the seat the link was made for. The head this device starts from is the one the challenge
   * came with: the whole ledger, as the host signed it.
   */
  async takePasskey(
    answer: RegisterChallenges & { readonly head?: DsseEnvelope },
    input: { readonly seat: string; readonly userName: string; readonly rpName?: string },
    opts: { readonly others?: { readonly register?: readonly AskedPart[]; readonly signIn?: readonly AskedPart[] }; readonly act: ActRef },
  ): Promise<DsseEnvelope> {
    const register = this.ownChallenge(answer?.register, "register");
    const signInChallenge = this.ownChallenge(answer?.signIn, "sign-in");
    if (this.heads.length === 0) {
      const read = await readHead(answer.head, this.ledger.hostKey);
      if (!read.ok) throw this.notAsSeen(read.code, read.message, false);
      this.hold(read, answer.head!, []);
    }
    const rs = await statementOf(REGISTER_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(register, opts.others?.register ?? []));
    const registration = await this.authenticator.create({
      rpId: this.ledger.rpId,
      rpName: input.rpName ?? this.defaultRpName,
      userName: input.userName,
      userId: userHandleFor(this.ledger.establishment),
      challenge: await passkeyChallengeFor(rs),
      pubKeyCredParams: [COSE_ES256, COSE_EDDSA],
    });
    const passkey = passkeyOfRegistration(registration);
    const ss = await statementOf(SIGN_IN_STATEMENT_FORMAT, this.did, this.ledger.origin, this.asked(signInChallenge, opts.others?.signIn ?? []));
    const assertion = await this.authenticator.get({ rpId: this.ledger.rpId, challenge: await passkeyChallengeFor(ss), allowCredentialIds: [passkey.credentialId] });
    if (assertion === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_MISSING: the passkey just made did not sign.") : "PASSKEY_MISSING:");
    this.seatInfo = { id: input.seat, passkey };
    this.signInCeremony = { statement: ss, assertion, challenge: signInChallenge };
    return this.sign({
      v: ENTRY_FORMAT,
      establishment: this.ledger.establishment,
      act: { name: opts.act.name, version: opts.act.version },
      actor: { kind: "seat", seat: input.seat, key: passkey.did, device: this.did },
      principal: this.ledger.orgDid,
      mandate: null,
      rule: null,
      objects: [],
      after: this.after!,
      data: { invitation: register.invitation!, passkey: { credentialId: passkey.credentialId, alg: passkey.alg, cose: passkey.cose, did: passkey.did } },
      ceremony: { register: { statement: rs, registration, challenge: register }, signIn: this.signInCeremony },
    });
  }

  /**
   * A work mandate for a seat, in `kash.mandate`'s shape. It starts when the sign-in began (the host's time, so never
   * ahead of the host's clock) and ends within 366 days and no later than the organisation's mandate.
   */
  async mandateFor(target: { readonly seat: string; readonly passkeyDid: string; readonly role: string }, acts: readonly string[], opts: { readonly engineExpiresAt: string; readonly practice: boolean; readonly days?: number; readonly untilDay?: { readonly day: string; readonly zone: string } }): Promise<{ readonly mandate: WorkMandate; readonly citation: MandateCitation }> {
    if (this.signInCeremony === null) throw new Error("Sign in first.");
    const from = Date.parse(this.signInCeremony.challenge.issuedAt);
    // Until a day (WS-10, 3 of 3): the moment it ends where the business is, never past 366 days or the organisation's mandate.
    const asked = opts.untilDay !== undefined ? Date.parse(dayEndsAt(opts.untilDay.day, opts.untilDay.zone)) : from + (opts.days !== undefined ? opts.days * 86_400_000 : MANDATE_MAX_MS);
    const until = Math.min(asked, from + MANDATE_MAX_MS, Date.parse(opts.engineExpiresAt));
    const mandate: WorkMandate = {
      v: WORK_MANDATE_FORMAT,
      id: `${this.ledger.orgDid}/mandate/${randomId("m").replace("_", "-")}`,
      principal: this.ledger.orgDid,
      delegate: { key: target.passkeyDid, kind: "seat", role: target.role },
      scope: { acts: [...acts] },
      dates: { from: new Date(from).toISOString(), until: new Date(until).toISOString() },
      ...(opts.practice ? { practice: true as const } : {}),
    };
    return { mandate, citation: { id: mandate.id, hash: await mandateHashOf(mandate) } };
  }

  /**
   * OS-6: a helper's work mandate, for the owner's `helper.add`: the helper's key (the one the host derived for it) as its
   * delegate, acts by their names, in force from this sign-in's start, within 366 days and the organisation's mandate.
   */
  async helperMandateFor(key: string, acts: readonly string[], opts: { readonly engineExpiresAt: string; readonly practice: boolean; readonly days?: number; readonly untilDay?: { readonly day: string; readonly zone: string } }): Promise<{ readonly mandate: HelperMandate; readonly citation: MandateCitation }> {
    if (this.signInCeremony === null) throw new Error("Sign in first.");
    const from = Date.parse(this.signInCeremony.challenge.issuedAt);
    // Until a day (WS-10, 3 of 3): the moment it ends where the business is, never past 366 days or the organisation's mandate.
    const asked = opts.untilDay !== undefined ? Date.parse(dayEndsAt(opts.untilDay.day, opts.untilDay.zone)) : from + (opts.days !== undefined ? opts.days * 86_400_000 : MANDATE_MAX_MS);
    const until = Math.min(asked, from + MANDATE_MAX_MS, Date.parse(opts.engineExpiresAt));
    const mandate: HelperMandate = {
      v: WORK_MANDATE_FORMAT,
      id: `${this.ledger.orgDid}/mandate/${randomId("m").replace("_", "-")}`,
      principal: this.ledger.orgDid,
      delegate: { key, kind: "helper", role: "helper" },
      scope: { acts: [...acts] },
      dates: { from: new Date(from).toISOString(), until: new Date(until).toISOString() },
      ...(opts.practice ? { practice: true as const } : {}),
    };
    return { mandate, citation: { id: mandate.id, hash: await mandateHashOf(mandate) } };
  }

  /**
   * A signed device request (OS-4, OS-5): a view with its params, a total with its grouping, an engine joint, or an
   * exchange export, signed by the device key in the current sign-in. Never kept in the ledger or audit trail.
   */
  async seatRequest(
    ask:
      | { readonly view: string; readonly params: Readonly<Record<string, string>> }
      | { readonly total: string; readonly by: string }
      | { readonly joint: string; readonly [k: string]: unknown }
      | { readonly exchange: string; readonly [k: string]: unknown }
      | { readonly helper: string }
      | { readonly run: Readonly<Record<string, unknown>> }
      | { readonly head: { readonly seen: readonly HeadRef[] } }
      | { readonly witnesses: { readonly after: number } }
      | { readonly evidence: { readonly view: string; readonly params: Readonly<Record<string, string>>; readonly row: string; readonly within: HeadRef } }
      | { readonly feed: true },
    atMs: number = this.hostNow(),
  ): Promise<DsseEnvelope> {
    if (this.seatInfo === null || this.signInCeremony === null) throw new Error("Sign in first.");
    const body = {
      v: SEAT_REQUEST_FORMAT,
      establishment: this.ledger.establishment,
      ask,
      at: new Date(atMs).toISOString(),
      actor: { seat: this.seatInfo.id, key: this.seatInfo.passkey.did, device: this.did },
      ceremony: this.signInCeremony,
    };
    return signEnvelope(body, SEAT_REQUEST_PAYLOAD_TYPE, this.dsseSigner(), { canonical: true });
  }

  /**
   * A row's evidence, asked within the head this device holds (OS-11r): every envelope comes placed under it. Null when
   * this device holds no head yet. It holds no new one for this: evidence is a read, and a read asks for no head (d49).
   */
  async evidenceRequest(row: { readonly view: string; readonly params: Readonly<Record<string, string>>; readonly row: string }, atMs: number = this.hostNow()): Promise<DsseEnvelope | null> {
    const within = this.after;
    return within === null ? null : this.seatRequest({ evidence: { view: row.view, params: row.params, row: row.row, within } }, atMs);
  }

  /** Check a row's evidence against the head this device holds: only then is the row green (§7.3, R9). */
  checkEvidence(evidence: unknown, shown: ShownRow, madeBy: readonly string[], declared: EvidenceDeclared = {}): Promise<EvidenceVerdict> {
    return checkEvidence(evidence, shown, madeBy, this.ledger, this.after, declared);
  }

  /** A request for an export, signed by the device key in the current sign-in. */
  async exportRequest(kind: "ledger" | "audit" | "mine", atMs: number = this.hostNow()): Promise<DsseEnvelope> {
    if (this.seatInfo === null || this.signInCeremony === null) throw new Error("Sign in first.");
    const body = {
      v: EXPORT_REQUEST_FORMAT,
      establishment: this.ledger.establishment,
      kind,
      at: new Date(atMs).toISOString(),
      actor: { seat: this.seatInfo.id, key: this.seatInfo.passkey.did, device: this.did },
      ceremony: this.signInCeremony,
    };
    return signEnvelope(body, EXPORT_REQUEST_PAYLOAD_TYPE, this.dsseSigner(), { canonical: true });
  }
}
