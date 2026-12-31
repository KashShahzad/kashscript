/**
 * webauthn.ts — reading and checking a passkey's bytes (OS-3; WebAuthn Level 3 §5.1.3, §5.8.1, §6.1, §6.3.3, §7.1,
 * §7.2). Written after the pattern of the receipts engine's own ceremony code (OA-Q1b), and imported from nothing of it.
 *
 *   · Pure: WebCrypto only. No network, no lookup, no kernel. A stranger runs the same functions over an export.
 *   · A seat's passkey must be ES256 or EdDSA. A work mandate names its delegate by a self-certifying did:kash, and
 *     only those two key types have one. An RS256 passkey is recognised, and refused at registration in plain words.
 *   · NEVER who holds the passkey. A key is a key.
 */

import { compressP256PublicKey, deriveDid, deriveDidForKey, rethrowIfOutOfRoom, rethrowIfUnavailable } from "@kashscript/identity-core";

import { base64UrlToBytes, bytesToBase64Url, equalBytes, fromUtf8, own, sha256, utf8 } from "./bytes.ts";

/** Defined false by a host's release (BUD-1's D; OS-11t): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

export const COSE_ES256 = -7;
export const COSE_EDDSA = -8;
export const COSE_RS256 = -257;
/** What a seat's passkey may be: the two algorithms whose keys have a self-certifying did:kash. */
export const SEAT_PASSKEY_ALGS: readonly number[] = [COSE_ES256, COSE_EDDSA];
export type SeatPasskeyAlg = "ES256" | "EdDSA";

/* ── CBOR, as much of it as a COSE key and authenticator data need ───── */

export type CborValue = number | string | Uint8Array | boolean | null | CborValue[] | Map<number | string, CborValue>;

/** Decode one CBOR item at `offset`; definite lengths only. */
export function decodeCbor(bytes: Uint8Array, offset = 0): { readonly value: CborValue; readonly end: number } {
  const first = bytes[offset];
  if (first === undefined) throw new Error("cbor: truncated");
  const major = first >> 5;
  const info = first & 0x1f;
  let pos = offset + 1;
  let arg: number;
  if (info < 24) arg = info;
  else if (info === 24) {
    arg = bytes[pos]!;
    pos += 1;
  } else if (info === 25) {
    arg = (bytes[pos]! << 8) | bytes[pos + 1]!;
    pos += 2;
  } else if (info === 26) {
    arg = ((bytes[pos]! << 24) >>> 0) + (bytes[pos + 1]! << 16) + (bytes[pos + 2]! << 8) + bytes[pos + 3]!;
    pos += 4;
  } else throw new Error("cbor: lengths past 32 bits and indefinite lengths are not accepted");
  if (pos > bytes.length) throw new Error("cbor: truncated");
  switch (major) {
    case 0:
      return { value: arg, end: pos };
    case 1:
      return { value: -1 - arg, end: pos };
    case 2:
      if (pos + arg > bytes.length) throw new Error("cbor: truncated");
      return { value: bytes.slice(pos, pos + arg), end: pos + arg };
    case 3:
      if (pos + arg > bytes.length) throw new Error("cbor: truncated");
      return { value: fromUtf8(bytes.slice(pos, pos + arg)), end: pos + arg };
    case 4: {
      const items: CborValue[] = [];
      for (let n = 0; n < arg; n++) {
        const item = decodeCbor(bytes, pos);
        items.push(item.value);
        pos = item.end;
      }
      return { value: items, end: pos };
    }
    case 5: {
      const map = new Map<number | string, CborValue>();
      for (let n = 0; n < arg; n++) {
        const k = decodeCbor(bytes, pos);
        const v = decodeCbor(bytes, k.end);
        if (typeof k.value !== "number" && typeof k.value !== "string") throw new Error("cbor: map key");
        if (map.has(k.value)) throw new Error("cbor: duplicate map key");
        map.set(k.value, v.value);
        pos = v.end;
      }
      return { value: map, end: pos };
    }
    case 7:
      if (info === 20) return { value: false, end: pos };
      if (info === 21) return { value: true, end: pos };
      if (info === 22) return { value: null, end: pos };
      throw new Error("cbor: unsupported simple value");
    default:
      throw new Error("cbor: unsupported major type");
  }
}

/* ── WebAuthn structures (§5.8.1, §6.1) ──────────────────────────────── */

export interface AuthenticatorFlags {
  readonly up: boolean;
  readonly uv: boolean;
  readonly be: boolean;
  readonly bs: boolean;
  readonly at: boolean;
}

export interface AuthenticatorData {
  readonly rpIdHash: Uint8Array;
  readonly flags: AuthenticatorFlags;
  /** Present when the AT flag is set: the credential this authenticator data attests. */
  readonly credential: { readonly id: Uint8Array; readonly coseKey: Uint8Array; readonly cose: Map<number | string, CborValue> } | null;
}

const ALLOWED_EXTENSIONS = new Set(["credProps", "prf", "largeBlob", "uvm", "appid", "minPinLength"]);
const FORBIDDEN_CLIENT_KEYS = /^(?:lat|lng|lon|coord|coords|coordinate|coordinates|pos|position|loc|location|where|whereabouts|score|rank|rating|seat|actor|person|doer|email|phone|mobile)$/i;
const COORD_PAIR = /^-?\d{1,3}\.\d{3,}\s*[,;/\s]\s*-?\d{1,3}\.\d{3,}$/;

/** §6.1: rpIdHash (32) · flags (1) · signCount (4) · attestedCredentialData · extensions. No unparsed trailing bytes. */
export function parseAuthenticatorData(bytes: Uint8Array): AuthenticatorData {
  if (bytes.length < 37) throw new Error("authenticator data too short");
  const f = bytes[32]!;
  const flags = { up: (f & 0x01) !== 0, uv: (f & 0x04) !== 0, be: (f & 0x08) !== 0, bs: (f & 0x10) !== 0, at: (f & 0x40) !== 0 };
  const ed = (f & 0x80) !== 0;
  let credential: AuthenticatorData["credential"] = null;
  let end = 37;
  if (flags.at) {
    if (bytes.length < 55) throw new Error("attested credential data too short");
    const idLen = (bytes[53]! << 8) | bytes[54]!;
    const id = bytes.slice(55, 55 + idLen);
    if (id.length !== idLen) throw new Error("credential id truncated");
    const keyStart = 55 + idLen;
    const decoded = decodeCbor(bytes, keyStart);
    if (!(decoded.value instanceof Map)) throw new Error("credential public key is not a COSE map");
    credential = { id, coseKey: bytes.slice(keyStart, decoded.end), cose: decoded.value };
    end = decoded.end;
  }
  if (ed) {
    const ext = decodeCbor(bytes, end);
    if (!(ext.value instanceof Map)) throw new Error("authenticator extensions must be a CBOR map");
    for (const k of ext.value.keys()) if (typeof k !== "string" || !ALLOWED_EXTENSIONS.has(k)) throw new Error(`authenticator extension refused (${String(k)})`);
    end = ext.end;
  }
  if (end !== bytes.length) throw new Error("authenticator data carries trailing bytes");
  return { rpIdHash: bytes.slice(0, 32), flags, credential };
}

export interface ClientData {
  readonly type: string;
  readonly challenge: string;
  readonly origin: string;
  readonly crossOrigin: boolean;
}

/**
 * §5.8.1: read from its exact bytes; the signature covers those bytes, never a re-serialisation. Browsers add flat
 * string grease keys (`other_keys_can_be_added_here`), `topOrigin` or `tokenBinding`; numbers, arrays, arbitrary
 * objects, coordinates and personal/position keys are never WebAuthn client data and are refused.
 */
export function parseClientData(bytes: Uint8Array): ClientData {
  if (bytes.length > 2048) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("client data too large") : "");
  const v: unknown = JSON.parse(fromUtf8(bytes));
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("client data is not an object") : "");
  const o = v as Record<string, unknown>;
  if (typeof o.type !== "string" || typeof o.challenge !== "string" || typeof o.origin !== "string") throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("client data lacks type, challenge or origin") : "");
  for (const [k, val] of Object.entries(o)) {
    if (k.length === 0 || k.length > 64 || FORBIDDEN_CLIENT_KEYS.test(k)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`client data key refused (${k})`) : "");
    if (typeof val === "string") {
      if (val.length > 512 || COORD_PAIR.test(val.trim())) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`client data value refused (${k})`) : "");
      continue;
    }
    if ((k === "crossOrigin" || k === "sameOriginWithAncestors") && typeof val === "boolean") continue;
    if (k === "tokenBinding" && typeof val === "object" && val !== null && !Array.isArray(val)) {
      const tb = val as Record<string, unknown>;
      if (Object.keys(tb).every((tk) => (tk === "status" || tk === "id") && typeof tb[tk] === "string" && (tb[tk] as string).length <= 256)) continue;
    }
    throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`client data carries a non-WebAuthn member (${k})`) : "");
  }
  return { type: o.type, challenge: o.challenge, origin: o.origin, crossOrigin: o.crossOrigin === true };
}

export function coseAlg(cose: Map<number | string, CborValue>): number | null {
  const alg = cose.get(3);
  return typeof alg === "number" ? alg : null;
}

const coseBytes = (cose: Map<number | string, CborValue>, label: number): Uint8Array => {
  const v = cose.get(label);
  if (!(v instanceof Uint8Array)) throw new Error(`COSE key lacks label ${label}`);
  return v;
};

/** The raw public key of a seat's COSE key: 65 bytes uncompressed for ES256, 32 for EdDSA. Refuses every other kind. */
export function seatKeyOfCose(cose: Map<number | string, CborValue>): { readonly alg: SeatPasskeyAlg; readonly raw: Uint8Array } {
  const kty = cose.get(1);
  const alg = coseAlg(cose);
  if (kty === 2 && alg === COSE_ES256) {
    if (cose.get(-1) !== 1) throw new Error("EC2 key is not P-256");
    const x = coseBytes(cose, -2);
    const y = coseBytes(cose, -3);
    if (x.length !== 32 || y.length !== 32) throw new Error("P-256 coordinates must be 32 bytes");
    const raw = new Uint8Array(65);
    raw[0] = 0x04;
    raw.set(x, 1);
    raw.set(y, 33);
    return { alg: "ES256", raw };
  }
  if (kty === 1 && alg === COSE_EDDSA) {
    if (cose.get(-1) !== 6) throw new Error("OKP key is not Ed25519");
    const x = coseBytes(cose, -2);
    if (x.length !== 32) throw new Error("Ed25519 key must be 32 bytes");
    return { alg: "EdDSA", raw: x };
  }
  if (kty === 3 && alg === COSE_RS256) throw new Error("RS256_PASSKEY");
  throw new Error(`unsupported COSE key (kty ${String(kty)}, alg ${String(alg)})`);
}

/** The self-certifying did:kash of a seat's passkey — what a work mandate names as its delegate. */
export function didOfSeatKey(key: { readonly alg: SeatPasskeyAlg; readonly raw: Uint8Array }): string {
  return key.alg === "ES256" ? deriveDidForKey({ type: "P-256", publicKey: compressP256PublicKey(key.raw) }) : deriveDid(key.raw);
}

/** A DER ECDSA signature as raw r‖s of 64 bytes. */
export function derToRawEcdsa(der: Uint8Array): Uint8Array {
  if (der[0] !== 0x30) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("not a DER sequence") : "");
  let i = 2;
  if (der[1]! & 0x80) i = 2 + (der[1]! & 0x7f);
  const readInt = (): Uint8Array => {
    if (der[i] !== 0x02) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("not a DER integer") : "");
    const len = der[i + 1]!;
    const start = i + 2;
    i = start + len;
    let v = der.slice(start, start + len);
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("integer too long") : "");
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

/** §6.3.3 / §7.2 step 21: the passkey's signature is over `authenticatorData ‖ SHA-256(clientDataJSON)`. Throws `ALG_UNAVAILABLE` where the runtime cannot run the passkey's algorithm. */
export async function verifyPasskeySignature(key: { readonly alg: SeatPasskeyAlg; readonly raw: Uint8Array }, authenticatorData: Uint8Array, clientDataJSON: Uint8Array, signature: Uint8Array): Promise<boolean> {
  try {
    const hash = await sha256(clientDataJSON);
    const message = new Uint8Array(authenticatorData.length + hash.length);
    message.set(authenticatorData, 0);
    message.set(hash, authenticatorData.length);
    if (key.alg === "ES256") {
      const k = await crypto.subtle.importKey("raw", own(key.raw), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, own(derToRawEcdsa(signature)), own(message));
    }
    const k = await crypto.subtle.importKey("raw", own(key.raw), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, own(signature), own(message));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    rethrowIfUnavailable(err, key.alg === "ES256" ? "P-256" : "Ed25519"); // nothing was judged, so nothing is said of the passkey (KS-B3)
    return false;
  }
}

/** The challenge a passkey is asked to sign: SHA-256 of the statement's canonical bytes, base64url. */
export async function challengeOf(canonical: string): Promise<string> {
  return bytesToBase64Url(await sha256(utf8(canonical)));
}

/** What a registration yields — every field base64url, the key as the COSE_Key the authenticator produced. */
export interface Registration {
  readonly credentialId: string;
  readonly publicKeyCose: string;
  readonly alg: number;
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
}

export interface Assertion {
  readonly credentialId: string;
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly signature: string;
}

export interface CeremonyPlace {
  /** The establishment's own origin, e.g. `https://studio.example`. */
  readonly origin: string;
  /** Its host name: the RP ID, so the browser offers this passkey nowhere else. */
  readonly rpId: string;
}

export type PasskeyRefusal = { readonly ok: false; readonly code: string; readonly message: string };
const refuse = (code: string, message: string): PasskeyRefusal => ({ ok: false, code, message });

export interface RegisteredPasskey {
  readonly credentialId: string;
  readonly alg: SeatPasskeyAlg;
  /** The COSE key, base64url, as the authenticator produced it. */
  readonly cose: string;
  readonly did: string;
}

/**
 * A registration, checked from its bytes (§7.1): the client data names `webauthn.create`, the challenge and this
 * establishment's origin; the authenticator data is for this RP ID, the person was present and verified, and it
 * carries the credential. Attestation "none": no attestation statement is read.
 */
export async function checkRegistration(reg: Registration, expectedChallenge: string, place: CeremonyPlace): Promise<{ readonly ok: true; readonly passkey: RegisteredPasskey } | PasskeyRefusal> {
  let cd: ClientData;
  let ad: AuthenticatorData;
  try {
    cd = parseClientData(base64UrlToBytes(reg.clientDataJSON));
    ad = parseAuthenticatorData(base64UrlToBytes(reg.authenticatorData));
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return refuse("PASSKEY_UNREADABLE", `The passkey's registration cannot be read (${e instanceof Error ? e.message : "unknown"}).`);
  }
  if (cd.type !== "webauthn.create") return refuse("PASSKEY_WRONG_CEREMONY", "This is not a passkey registration.");
  if (cd.challenge !== expectedChallenge) return refuse("PASSKEY_CHALLENGE", "The passkey signed another challenge.");
  if (cd.origin !== place.origin || cd.crossOrigin) return refuse("PASSKEY_ORIGIN", "The passkey was made on another address.");
  if (!equalBytes(ad.rpIdHash, await sha256(utf8(place.rpId)))) return refuse("PASSKEY_RP", "The passkey belongs to another address.");
  if (!ad.flags.up || !ad.flags.uv) return refuse("PASSKEY_NOT_VERIFIED", "The passkey did not check that the person was present and verified.");
  if (ad.credential === null) return refuse("PASSKEY_NO_CREDENTIAL", "The registration carries no credential.");
  if (bytesToBase64Url(ad.credential.id) !== reg.credentialId) return refuse("PASSKEY_CREDENTIAL", "The registration names another credential.");
  if (bytesToBase64Url(ad.credential.coseKey) !== reg.publicKeyCose) return refuse("PASSKEY_KEY", "The registration names another key.");
  let key: { alg: SeatPasskeyAlg; raw: Uint8Array };
  try {
    key = seatKeyOfCose(ad.credential.cose);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    if (e instanceof Error && e.message === "RS256_PASSKEY") {
      return refuse("PASSKEY_ALG_REFUSED", "This passkey uses RS256. A seat needs an ES256 or EdDSA passkey, because a work mandate names its key by a did:kash. Most phones and password managers make ES256 by default.");
    }
    return refuse("PASSKEY_ALG_REFUSED", `This passkey's key cannot be a seat's (${e instanceof Error ? e.message : "unknown"}).`);
  }
  return { ok: true, passkey: { credentialId: reg.credentialId, alg: key.alg, cose: reg.publicKeyCose, did: didOfSeatKey(key) } };
}

/**
 * What a registration names, read and NOT checked: the device uses it to sign its first entry; the host and every
 * checker run `checkRegistration` over the same bytes.
 */
export function passkeyOfRegistration(reg: Registration): RegisteredPasskey {
  const ad = parseAuthenticatorData(base64UrlToBytes(reg.authenticatorData));
  if (ad.credential === null) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("PASSKEY_NO_CREDENTIAL: the registration carries no credential") : "PASSKEY_NO_CREDENTIAL:");
  let key: { alg: SeatPasskeyAlg; raw: Uint8Array };
  try {
    key = seatKeyOfCose(ad.credential.cose);
  } catch (e) {
    // An RS256 passkey has no did:kash. The entry still goes to the host, which refuses it in plain words
    // (PASSKEY_ALG_REFUSED), so the person hears it from the one place that decides.
    if (e instanceof Error && e.message === "RS256_PASSKEY") return { credentialId: reg.credentialId, alg: "ES256", cose: reg.publicKeyCose, did: "" };
    throw e;
  }
  return { credentialId: reg.credentialId, alg: key.alg, cose: reg.publicKeyCose, did: didOfSeatKey(key) };
}

/** Decode a stored base64url COSE key map with no trailing bytes (OS-11 (2/2)f: F4). */
function decodeCoseMap(cose: string): Map<number | string, CborValue> {
  const bytes = base64UrlToBytes(cose);
  const decoded = decodeCbor(bytes);
  if (decoded.end !== bytes.length) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("COSE key carries trailing bytes") : "");
  if (!(decoded.value instanceof Map)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("COSE key is not a CBOR map") : "");
  return decoded.value;
}

/**
 * A passkey named by its credential and its COSE key, as a take with a passkey already held names it (WS-10, 3 of 3): its algorithm and did:kash derived from the key, never taken as given.
 */
export function passkeyOfCose(credentialId: string, cose: string): { readonly ok: true; readonly passkey: RegisteredPasskey } | PasskeyRefusal {
  let key: { alg: SeatPasskeyAlg; raw: Uint8Array };
  try {
    key = seatKeyOfCose(decodeCoseMap(cose));
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return refuse(e instanceof Error && e.message === "RS256_PASSKEY" ? "PASSKEY_ALG_REFUSED" : "PASSKEY_UNREADABLE", `This passkey's key cannot be a seat's (${e instanceof Error ? e.message : "unknown"}).`);
  }
  return { ok: true, passkey: { credentialId, alg: key.alg, cose, did: didOfSeatKey(key) } };
}

/**
 * An assertion, checked from its bytes against a passkey already registered (§7.2). Where the runtime cannot run the
 * passkey's algorithm it throws identity-core's `ALG_UNAVAILABLE`, and refuses no passkey for it (KS-B3).
 */
export async function checkAssertion(a: Assertion, passkey: RegisteredPasskey, expectedChallenge: string, place: CeremonyPlace): Promise<{ readonly ok: true } | PasskeyRefusal> {
  if (a.credentialId !== passkey.credentialId) return refuse("PASSKEY_CREDENTIAL", "Another passkey signed.");
  let cd: ClientData;
  let ad: AuthenticatorData;
  let key: { alg: SeatPasskeyAlg; raw: Uint8Array };
  try {
    cd = parseClientData(base64UrlToBytes(a.clientDataJSON));
    ad = parseAuthenticatorData(base64UrlToBytes(a.authenticatorData));
    key = seatKeyOfCose(decodeCoseMap(passkey.cose));
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return refuse("PASSKEY_UNREADABLE", `The passkey's signature cannot be read (${e instanceof Error ? e.message : "unknown"}).`);
  }
  if (cd.type !== "webauthn.get") return refuse("PASSKEY_WRONG_CEREMONY", "This is not a passkey signature.");
  if (cd.challenge !== expectedChallenge) return refuse("PASSKEY_CHALLENGE", "The passkey signed another challenge.");
  if (cd.origin !== place.origin || cd.crossOrigin) return refuse("PASSKEY_ORIGIN", "The passkey signed on another address.");
  if (!equalBytes(ad.rpIdHash, await sha256(utf8(place.rpId)))) return refuse("PASSKEY_RP", "The passkey belongs to another address.");
  if (!ad.flags.up || !ad.flags.uv) return refuse("PASSKEY_NOT_VERIFIED", "The passkey did not check that the person was present and verified.");
  const ok = await verifyPasskeySignature(key, base64UrlToBytes(a.authenticatorData), base64UrlToBytes(a.clientDataJSON), base64UrlToBytes(a.signature));
  return ok ? { ok: true } : refuse("PASSKEY_SIGNATURE", "The passkey's signature does not verify.");
}
