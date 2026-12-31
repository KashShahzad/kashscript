/**
 * SD-JWT (IETF Selective Disclosure for JWTs) with SD-JWT VC's `dc+sd-jwt`
 * issuer JWT and a Key Binding JWT — the presentation format of
 * specs/presentation.md. Written against the standard, not invented.
 *
 *   held credential : <issuer-JWT>~<disclosure>~…~<disclosure>~
 *   presentation    : <issuer-JWT>~<chosen disclosures>~…~<KB-JWT>
 *
 * A disclosure is `b64u(JSON([salt, name, value]))` for an object property or
 * `b64u(JSON([salt, value]))` for an array element; the issuer signs only its
 * digest, `b64u(SHA-256(ASCII(disclosure)))`. The KB-JWT binds the
 * presentation to the holder key in `cnf.jwk`, to one audience and one nonce,
 * and to these exact disclosures through `sd_hash`.
 *
 * Nothing here fetches anything: the issuer's key resolves through the holder
 * contract's order (self-certifying `iss`, pinned trust list, held key), and
 * SD-JWT VC's issuer-metadata and type-metadata lookups are never made.
 *
 * **The key is `iss`'s, never a header's** (AU-3, A7-01). A `kid` only selects
 * among the issuer's keys: it must name `iss` (a `#fragment` apart), or the
 * credential is refused as `KID_NOT_ISSUER`. Resolving a key from the header
 * and then reporting `iss` as the issuer would let any key sign in any
 * organisation's name.
 *
 * **A credential's own times** (KS-A1, ADR-0050 §3): the issuer's `nbf` and
 * `exp` are read from the issuer-signed payload alone, never from a
 * disclosure, must each be a NumericDate, and are judged with no leeway; a key
 * binding's own `exp` and `nbf` are judged wherever its age is.
 *
 * **A member named twice** (KS-A1b) is refused, never read by its last value:
 * in the issuer's token, in a disclosure's value and in the key binding.
 *
 * **A token nested past {@link DEEPEST_JSON} levels** (KS-A1c) is
 * `MALFORMED_SD_JWT`, wherever it nests, and disclosures that hold one another
 * nest as the claims they make do. A digest met twice ends the reading there
 * (RFC 9901 §7.1 step 4). So what a check costs follows a token's length, and
 * never how it is put together.
 *
 * **A member of a header that is there and is no string** (KS-A1d; RFC 7515
 * §4.1.1, §4.1.4) is asked before it is used: an `alg` or a `kid` of the
 * issuer's is `MALFORMED_SD_JWT`, and an `alg` of the key binding's is
 * `KEY_BINDING_INVALID`. A check ends in a report, whatever a token holds.
 *
 * **Each part is read in one spelling** (KS-A1e; RFC 7515 §2, which RFC 9901
 * takes for a disclosure too). A token is named by the hash of its text, so a
 * part padded, in the other alphabet, or with stray bits at its end is not
 * read: `MALFORMED_SD_JWT` in the issuer's token, `INVALID_DISCLOSURE` in a
 * disclosure, `KEY_BINDING_INVALID` in the key binding.
 *
 * **What SD-JWT VC says is never disclosed** (§2.2.2.3; KS-A1b, KS-A1c):
 * `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status`
 * are read from the issuer-signed payload alone. One that arrives as a
 * disclosure, or any part of one, is refused, and {@link issueSdJwt} makes none.
 */

import { bytesToBase64Url } from "../ed25519";
import { decodeJws, didOfJwk, keyOfJwk, signJws, verifyJws, type DecodedJws, type JwsSigner } from "./jws";
import { heldResolver } from "../check-keys";
import { keyOfResolved, stripFragment, type KeyResolver, type KeySource } from "../holder/keys";
import { DEEPEST_JSON, NESTS_TOO_DEEP, nestsTooDeep } from "../json-depth";
import { namesTwice } from "../json-names";
import { partText } from "../one-spelling";
import { isAllowedJoseAlg } from "../signing";
import { utf8 } from "../utf8";
import { isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";

export const SD_JWT_TYP = "dc+sd-jwt" as const;
export const KB_JWT_TYP = "kb+jwt" as const;
export const SD_ALG = "sha-256" as const;


async function digestOf(disclosure: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", utf8(disclosure) as unknown as BufferSource);
  return bytesToBase64Url(new Uint8Array(d));
}
/**
 * The claims never disclosed, SD-JWT VC §2.2.2.3's list whole, "including any of their subclaims": the reader refuses a
 * disclosure of one or of any part of one, and the issuer makes none. A holder who withholds one leaves no trace a
 * reader can see.
 */
const NEVER_DISCLOSED: readonly string[] = ["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"];
/** The issuer's side of it, for a claim or for a list's elements. */
function mayBeDisclosed(name: string): void {
  if (NEVER_DISCLOSED.includes(name)) throw new Error(`claim ${name} is never selectively disclosable: withheld, no reader could see that it was there (SD-JWT VC §2.2.2.3)`);
}
function randomB64u(bytes = 16): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}
function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/* ── issuance ──────────────────────────────────────────────────────────── */

export interface IssueSdJwtInput {
  /** Extra header parameters (e.g. `kid`). `alg` and `typ` are set here. */
  readonly header?: Readonly<Record<string, unknown>>;
  /** Claims always visible to every verifier. */
  readonly claims: Readonly<Record<string, unknown>>;
  /** Top-level claims the holder may disclose one by one. */
  readonly sdProperties?: Readonly<Record<string, unknown>>;
  /** Top-level array claims whose ELEMENTS the holder may disclose one by one. */
  readonly sdArrays?: Readonly<Record<string, readonly unknown[]>>;
  /** Decoy digests added to `_sd` and to each selectively-disclosable array, so counts do not show. */
  readonly decoys?: number;
  /** Decoys for `_sd` alone, when it should differ from the arrays' (RW-15: a credential whose only hidden claims are array elements keeps a constant `_sd`). Default `decoys`. */
  readonly sdDecoys?: number;
  readonly signer: JwsSigner;
}

/** Issue an SD-JWT; returns the held form, with every disclosure. */
export async function issueSdJwt(input: IssueSdJwtInput): Promise<string> {
  const payload: Record<string, unknown> = { ...input.claims };
  const disclosures: string[] = [];
  const sd: string[] = [];
  const decoys = input.decoys ?? 0;
  const sdDecoys = input.sdDecoys ?? decoys;

  for (const [name, value] of Object.entries(input.sdProperties ?? {})) {
    if (name in payload || name === "_sd" || name === "...") throw new Error(`claim ${name} is already visible`);
    mayBeDisclosed(name);
    const d = bytesToBase64Url(utf8(JSON.stringify([randomB64u(), name, value])));
    disclosures.push(d);
    sd.push(await digestOf(d));
  }
  for (const [name, values] of Object.entries(input.sdArrays ?? {})) {
    if (name in payload) throw new Error(`claim ${name} is already visible`);
    mayBeDisclosed(name);
    const placeholders: { "...": string }[] = [];
    for (const v of values) {
      const d = bytesToBase64Url(utf8(JSON.stringify([randomB64u(), v])));
      disclosures.push(d);
      placeholders.push({ "...": await digestOf(d) });
    }
    for (let i = 0; i < decoys; i++) placeholders.push({ "...": await digestOf(randomB64u(32)) });
    // Shuffle so position says nothing about which element is real.
    for (let i = placeholders.length - 1; i > 0; i--) {
      const j = crypto.getRandomValues(new Uint32Array(1))[0]! % (i + 1);
      [placeholders[i], placeholders[j]] = [placeholders[j]!, placeholders[i]!];
    }
    payload[name] = placeholders;
  }
  for (let i = 0; i < sdDecoys; i++) sd.push(await digestOf(randomB64u(32)));
  if (sd.length > 0) payload._sd = [...sd].sort();
  if (disclosures.length > 0 || decoys > 0 || sdDecoys > 0) payload._sd_alg = SD_ALG;

  const jwt = await signJws({ ...(input.header ?? {}), typ: SD_JWT_TYP }, payload, input.signer);
  return `${jwt}~${disclosures.map((d) => `${d}~`).join("")}`;
}

/* ── parsing ───────────────────────────────────────────────────────────── */

export interface ParsedSdJwt {
  readonly issuerJwt: string;
  readonly disclosures: readonly string[];
  /** The KB-JWT, or null for a held credential. */
  readonly kbJwt: string | null;
}

export function parseSdJwt(input: string): ParsedSdJwt | null {
  if (typeof input !== "string") return null;
  const s = input.trim();
  if (!s.includes("~")) return null;
  const parts = s.split("~");
  const issuerJwt = parts[0]!;
  const last = parts[parts.length - 1]!;
  const disclosures = parts.slice(1, -1);
  if (decodeJws(issuerJwt) === null) return null;
  if (disclosures.some((d) => d.length === 0)) return null;
  return { issuerJwt, disclosures, kbJwt: last.length > 0 ? last : null };
}

/** Is this string shaped like an SD-JWT (held or presented)? */
export function isSdJwt(value: unknown): value is string {
  return typeof value === "string" && parseSdJwt(value) !== null;
}

export interface DecodedDisclosure {
  readonly encoded: string;
  readonly digest: string;
  readonly salt: string;
  /** Property name, or null for an array element. */
  readonly name: string | null;
  readonly value: unknown;
}

export async function decodeDisclosure(encoded: string): Promise<DecodedDisclosure | null> {
  let arr: unknown;
  try {
    arr = JSON.parse(partText(encoded));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
  if (!Array.isArray(arr) || typeof arr[0] !== "string") return null;
  if (arr.length === 3 && typeof arr[1] === "string") {
    return { encoded, digest: await digestOf(encoded), salt: arr[0], name: arr[1], value: arr[2] };
  }
  if (arr.length === 2) return { encoded, digest: await digestOf(encoded), salt: arr[0], name: null, value: arr[1] };
  return null;
}

/* ── presentation ──────────────────────────────────────────────────────── */

export interface KeyBindingInput {
  readonly aud: string;
  readonly nonce: string;
  readonly iatUnix: number;
}

/**
 * Present a held SD-JWT: keep only the disclosures `choose` returns true for,
 * and bind the result to one audience and one nonce with the holder's key.
 */
export async function presentSdJwt(
  held: string,
  choose: (d: DecodedDisclosure) => boolean,
  holder: JwsSigner,
  kb: KeyBindingInput,
): Promise<string> {
  const parsed = parseSdJwt(held);
  if (parsed === null) throw new Error("not an SD-JWT");
  const kept: string[] = [];
  for (const d of parsed.disclosures) {
    const decoded = await decodeDisclosure(d);
    if (decoded !== null && choose(decoded)) kept.push(d);
  }
  const base = `${parsed.issuerJwt}~${kept.map((d) => `${d}~`).join("")}`;
  const sdHash = await digestOf(base);
  const kbJwt = await signJws({ typ: KB_JWT_TYP }, { iat: kb.iatUnix, aud: kb.aud, nonce: kb.nonce, sd_hash: sdHash }, holder);
  return base + kbJwt;
}

/* ── verification ──────────────────────────────────────────────────────── */

export type SdJwtFailureReason =
  /**
   * No SD-JWT; or its issuer's token names a member twice (KS-A1b); or it nests
   * past {@link DEEPEST_JSON} levels, in any part of it or in the claims its
   * disclosures make together (KS-A1c); or its header has an `alg` or a `kid`
   * that is no string (KS-A1d); or a part of the issuer's token is in another
   * spelling than RFC 7515's (KS-A1e).
   */
  | "MALFORMED_SD_JWT"
  | "ALG_UNSUPPORTED"
  | "TYP_MISMATCH"
  | "ISSUER_KEY_UNRESOLVED"
  /** The header's `kid` names another identifier than `iss`: the key would not be the issuer's (AU-3, A7-01). */
  | "KID_NOT_ISSUER"
  | "ISSUER_SIGNATURE_INVALID"
  | "INVALID_DISCLOSURE"
  | "DUPLICATE_DISCLOSURE"
  | "DUPLICATE_DIGEST"
  | "UNREFERENCED_DISCLOSURE"
  | "SD_ALG_UNSUPPORTED"
  /** The issuer's `exp` is at or before the time checked (RFC 7519 §4.1.4: the current time MUST be before it). No leeway. */
  | "CREDENTIAL_EXPIRED"
  /** The issuer's `nbf` is after the time checked (RFC 7519 §4.1.5: the current time MUST be after or equal to it). No leeway (KS-A1). */
  | "CREDENTIAL_NOT_YET_VALID"
  /** An `exp` or `nbf`, the issuer's or the key binding's, is present and not a finite number: no NumericDate (RFC 7519 §2). */
  | "TIME_CLAIM_INVALID"
  /** A disclosure is of one of the credential's own `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` or `status`, or of a part of one: SD-JWT VC §2.2.2.3 says none is ever disclosed, and each is read from the issuer-signed payload alone (KS-A1 for the two times, KS-A1b and KS-A1c for the rest). */
  | "VALIDITY_CLAIM_DISCLOSED"
  | "HOLDER_KEY_MISSING"
  | "KEY_BINDING_MISSING"
  | "KEY_BINDING_INVALID"
  | "SD_HASH_MISMATCH"
  | "AUDIENCE_MISMATCH"
  | "NONCE_MISMATCH"
  | "KEY_BINDING_STALE"
  /** The key binding's `exp` is at or before the time checked, where its age is judged (RFC 9901 §7.3 step 5.h; RFC 7519 §4.1.4). */
  | "KEY_BINDING_EXPIRED"
  /** The key binding's `nbf` is after the time checked, where its age is judged (RFC 9901 §7.3 step 5.h; RFC 7519 §4.1.5). */
  | "KEY_BINDING_NOT_YET_VALID"
  /** A presentation check was asked for without the audience the verifier is (KS-Q4: every presentation is bound to one). */
  | "AUDIENCE_NOT_SUPPLIED"
  /** A presentation check was asked for without the nonce the verifier sent (KS-Q4). */
  | "NONCE_NOT_SUPPLIED"
  /** A header names critical extensions this verifier does not implement (RFC 7515 §4.1.11). */
  | "CRIT_UNSUPPORTED"
  /** This runtime cannot run the algorithm a key needs (older browsers lack Ed25519). Nothing was judged. */
  | "RUNTIME_CANNOT_CHECK";

export interface DisclosedItem {
  /** Where the value landed: a property name, or `[arrayName, index]`. */
  readonly path: readonly (string | number)[];
  readonly value: unknown;
}

export interface SdJwtReport {
  readonly ok: boolean;
  readonly reason: SdJwtFailureReason | null;
  readonly issuer: string | null;
  readonly issuerKeySource: KeySource | null;
  readonly vct: string | null;
  /** The claims a verifier sees: visible claims plus what the holder disclosed. */
  readonly claims: Record<string, unknown> | null;
  readonly disclosed: readonly DisclosedItem[];
  /** The `did:kash` of the holder key in `cnf.jwk` — the relationship identifier. */
  readonly holder: string | null;
  readonly keyBinding: {
    readonly present: boolean;
    readonly signatureOk: boolean;
    readonly sdHashOk: boolean;
    readonly audience: string | null;
    readonly nonce: string | null;
    readonly iat: number | null;
    /** null when no expected value was supplied. */
    readonly audienceOk: boolean | null;
    readonly nonceOk: boolean | null;
  };
  readonly notes: readonly string[];
}

/** How long a presentation's key binding stays fresh when the verifier names no other window: ten minutes, either way of `nowSec` (AU-3's packet default; KS-Q4). */
export const DEFAULT_PRESENTATION_MAX_AGE_SEC = 600;

interface VerifySdJwtCommon {
  readonly resolveKey: KeyResolver;
  readonly nowSec?: number;
}

/**
 * Checking a credential as it is held: the issuer, the disclosures, its `nbf`
 * and `exp`. A key binding, if one is there, is checked for integrity; against
 * an audience and a nonce only when they are given, and the report says when
 * they were not; for its age, and its own `exp` and `nbf`, only when
 * `maxKbAgeSec` is given.
 */
export interface VerifyHeldSdJwtOptions extends VerifySdJwtCommon {
  readonly requireKeyBinding: false;
  readonly audience?: string;
  readonly nonce?: string;
  readonly maxKbAgeSec?: number;
  /**
   * Whether the issuer's `nbf` and `exp` are judged against `nowSec`. Default true. With false neither is, and a
   * note says so; their form is still checked (each a NumericDate, neither disclosed). For a caller that judges a
   * held credential's times itself, as the holder's export reads `exp` as the retention the issuer signed
   * (ADR-0050 §3.4). A presentation's options have no such member, and a presentation check ignores it.
   */
  readonly judgeCredentialTimes?: boolean;
}

/**
 * Checking a presentation made to this verifier (KS-Q4; d84 P6: nonce and
 * audience bound into every presentation): the KB-JWT must name exactly this
 * audience and this nonce, and be no further than `maxKbAgeSec` from `nowSec`.
 * The replay defence beyond that window is the verifier's: issue each nonce
 * once and accept it once (`createNonceRegistry`, `acceptPresentationOnce`).
 */
export interface VerifyPresentedSdJwtOptions extends VerifySdJwtCommon {
  readonly requireKeyBinding: true;
  /** The verifier's own identifier — the `aud` the holder had to bind. */
  readonly audience: string;
  /** The nonce the verifier sent for this presentation. */
  readonly nonce: string;
  /** Default {@link DEFAULT_PRESENTATION_MAX_AGE_SEC}. */
  readonly maxKbAgeSec?: number;
}

export type VerifySdJwtOptions = VerifyHeldSdJwtOptions | VerifyPresentedSdJwtOptions;

function report(partial: Partial<SdJwtReport> & { reason: SdJwtFailureReason | null }, notes: string[] = []): SdJwtReport {
  return {
    ok: partial.reason === null,
    issuer: null,
    issuerKeySource: null,
    vct: null,
    claims: null,
    disclosed: [],
    holder: null,
    keyBinding: { present: false, signatureOk: false, sdHashOk: false, audience: null, nonce: null, iat: null, audienceOk: null, nonceOk: null },
    ...partial,
    notes: [...(partial.notes ?? []), ...notes],
  };
}

/**
 * Verify an SD-JWT offline — held (no KB-JWT) or presented (with one).
 * Structurally junk input returns a report, never a throw. A runtime that
 * cannot run a key's algorithm returns `RUNTIME_CANNOT_CHECK`, never invalid.
 */
export async function verifySdJwt(input: string, opts: VerifySdJwtOptions): Promise<SdJwtReport> {
  try {
    return await verifySdJwtInner(input, opts);
  } catch (err) {
    if (isAlgorithmUnsupported(err)) {
      return report({ reason: "RUNTIME_CANNOT_CHECK" }, ["this runtime cannot run a signature algorithm this SD-JWT needs (Ed25519 arrived late in some browsers) — nothing was judged; check it in Node 22+ or a current browser"]);
    }
    throw err;
  }
}

/** A header that names critical extensions: none is implemented here, so any `crit` is refused (RFC 7515 §4.1.11). */
const hasCrit = (header: Record<string, unknown>): boolean => header.crit !== undefined;

/**
 * Whether the JSON in one part of a token — a JWS's header or payload, or a disclosure — names a member twice.
 * Read from the text, as a parsed object cannot say. RFC 7519 §4 and RFC 7515 §4 let a parser refuse such a JWT or
 * keep the last value; a parser that keeps the first reads another credential from the same signed bytes, so this
 * reader refuses it (KS-A1b).
 */
const partNamesTwice = (b64u: string): boolean => namesTwice(partText(b64u));
const jwsNamesTwice = (jws: DecodedJws): boolean => partNamesTwice(jws.headerB64u) || partNamesTwice(jws.payloadB64u);
/** Whether a JWS's header or payload nests past what this reader walks (KS-A1c). */
const jwsNestsTooDeep = (jws: DecodedJws): boolean => nestsTooDeep(jws.header) || nestsTooDeep(jws.payload);

/** The first fault in what a token's disclosures make: it ends the walk, and is the answer. */
class ClaimsRefused extends Error {
  constructor(
    readonly reason: SdJwtFailureReason,
    readonly notes: string[] = [],
  ) {
    super(reason);
  }
}

/**
 * The claims a token makes: the issuer's payload with each disclosure in its place, and where each one landed
 * (RFC 9901 §7.1 step 3). Throws {@link ClaimsRefused} at the first fault. A digest is opened once and never again,
 * and nothing is walked past {@link DEEPEST_JSON} levels, however many disclosures the nesting is made of (KS-A1c).
 */
function openClaims(payload: Record<string, unknown>, byDigest: ReadonlyMap<string, DecodedDisclosure>): { readonly claims: Record<string, unknown>; readonly disclosed: readonly DisclosedItem[] } {
  const disclosed: DisclosedItem[] = [];
  const met = new Set<string>();
  /** Where the walk stands. One path for all of it, copied only where a disclosure is recorded. */
  const at: (string | number)[] = [];

  /** The disclosure a digest names, or undefined for one undisclosed or a decoy. */
  const named = (digest: string): DecodedDisclosure | undefined => {
    if (met.has(digest)) throw new ClaimsRefused("DUPLICATE_DIGEST");
    met.add(digest);
    return byDigest.get(digest);
  };
  const into = (step: string | number, value: unknown): unknown => {
    at.push(step);
    const opened = open(value);
    at.pop();
    return opened;
  };
  const disclose = (step: string | number, d: DecodedDisclosure): unknown => {
    const value = into(step, d.value);
    disclosed.push({ path: [...at, step], value });
    return value;
  };
  const open = (value: unknown): unknown => {
    if (!Array.isArray(value) && !isPlainObject(value)) return value;
    // Its path has a step for every level open around it, and this value opens the next.
    if (at.length === DEEPEST_JSON) throw new ClaimsRefused("MALFORMED_SD_JWT", [`a claim it makes ${NESTS_TOO_DEEP}`]);
    if (Array.isArray(value)) {
      const out: unknown[] = [];
      for (const el of value) {
        if (isPlainObject(el) && Object.keys(el).length === 1 && typeof el["..."] === "string") {
          const d = named(el["..."]);
          if (d === undefined) continue; // RFC 9901 §7.1 step 3.d: the element is removed
          if (d.name !== null) throw new ClaimsRefused("INVALID_DISCLOSURE");
          out.push(disclose(out.length, d));
        } else out.push(into(out.length, el));
      }
      return out;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === "_sd" || k === "_sd_alg") continue;
      // Defined, never assigned: a signed member named __proto__ would become the object's prototype, and what it
      // holds, a disclosed cnf or status among it, would read as the credential's own (KS-A1b).
      Object.defineProperty(out, k, { value: into(k, v), enumerable: true, writable: true, configurable: true });
    }
    const sd = value._sd;
    if (sd === undefined) return out;
    if (!Array.isArray(sd)) throw new ClaimsRefused("INVALID_DISCLOSURE");
    for (const digest of sd) {
      if (typeof digest !== "string") continue;
      const d = named(digest);
      if (d === undefined) continue;
      if (d.name === null || d.name === "_sd" || d.name === "..." || d.name in out) throw new ClaimsRefused("INVALID_DISCLOSURE");
      out[d.name] = disclose(d.name, d);
    }
    return out;
  };
  return { claims: open(payload) as Record<string, unknown>, disclosed };
}

/**
 * A time claim as a JWT payload holds it: absent (null), a NumericDate (a finite number of seconds, a fraction
 * allowed: RFC 7519 §2), or "invalid". Present means the name is in the payload, whatever its value, so a `null`,
 * a string, or a number too large for a double (JSON's `1e400`, read as Infinity) is invalid.
 */
function timeClaim(payload: Record<string, unknown>, name: "exp" | "nbf"): number | null | "invalid" {
  if (!Object.prototype.hasOwnProperty.call(payload, name)) return null;
  const v = payload[name];
  return typeof v === "number" && Number.isFinite(v) ? v : "invalid";
}

/** A key binding's own `exp` and `nbf` at `now` (RFC 9901 §7.3 step 5.h: a valid JWT per RFC 7519), with no leeway. */
function bindingTimeReason(payload: Record<string, unknown>, now: number): SdJwtFailureReason | null {
  const exp = timeClaim(payload, "exp");
  const nbf = timeClaim(payload, "nbf");
  if (exp === "invalid" || nbf === "invalid") return "TIME_CLAIM_INVALID";
  if (exp !== null && now >= exp) return "KEY_BINDING_EXPIRED";
  if (nbf !== null && now < nbf) return "KEY_BINDING_NOT_YET_VALID";
  return null;
}

async function verifySdJwtInner(input: string, opts: VerifySdJwtOptions): Promise<SdJwtReport> {
  // A presentation check without the verifier's audience and nonce checks nothing a stranger could not replay (KS-Q4).
  if (opts.requireKeyBinding) {
    const o = opts as { audience?: unknown; nonce?: unknown };
    if (typeof o.audience !== "string" || o.audience.length === 0) {
      return report({ reason: "AUDIENCE_NOT_SUPPLIED" }, ["a presentation is checked against the audience the verifier is — none was given"]);
    }
    if (typeof o.nonce !== "string" || o.nonce.length === 0) {
      return report({ reason: "NONCE_NOT_SUPPLIED" }, ["a presentation is checked against the nonce the verifier sent — none was given"]);
    }
  }
  const parsed = parseSdJwt(input);
  if (parsed === null) return report({ reason: "MALFORMED_SD_JWT" }, ["not an SD-JWT"]);
  const jwt = decodeJws(parsed.issuerJwt) as DecodedJws;
  const kb = parsed.kbJwt === null ? null : decodeJws(parsed.kbJwt);
  // Before anything in either is read: neither nests past what is walked here (KS-A1c), and a name the issuer's
  // token gives twice has no one value (KS-A1b).
  if (jwsNestsTooDeep(jwt)) return report({ reason: "MALFORMED_SD_JWT" }, [`the issuer's token ${NESTS_TOO_DEEP}, in its header or its payload`]);
  if (kb !== null && jwsNestsTooDeep(kb)) return report({ reason: "MALFORMED_SD_JWT" }, [`the key binding ${NESTS_TOO_DEEP}, in its header or its payload`]);
  if (jwsNamesTwice(jwt)) return report({ reason: "MALFORMED_SD_JWT" }, ["the issuer's token names a member twice, in its header or its payload — two parsers could read two credentials from it"]);
  // Its alg and its kid are read as text below: one that is there and is no string is not a header at all (KS-A1d).
  const { alg, kid } = jwt.header;
  if ((alg !== undefined && typeof alg !== "string") || (kid !== undefined && typeof kid !== "string")) {
    return report({ reason: "MALFORMED_SD_JWT" }, ["the header's alg or its kid is there and is no string"]);
  }
  // The allow-list first (the live signature profiles: EdDSA, ES256); below, only the one the issuer's KEY implies.
  if (!isAllowedJoseAlg(alg)) return report({ reason: "ALG_UNSUPPORTED" }, [`alg ${String(alg)} — this version verifies EdDSA and ES256 only`]);
  if (jwt.header.typ !== SD_JWT_TYP) return report({ reason: "TYP_MISMATCH" }, [`typ must be ${SD_JWT_TYP}`]);
  if (hasCrit(jwt.header)) return report({ reason: "CRIT_UNSUPPORTED" }, ["the issuer's header names critical extensions this verifier does not implement"]);
  const payload = jwt.payload;
  const iss = typeof payload.iss === "string" ? payload.iss : null;
  const vct = typeof payload.vct === "string" ? payload.vct : null;

  // The issuer's key is iss's — resolved offline, never fetched. A kid only selects
  // among that issuer's keys; one naming anything else is refused (AU-3, A7-01).
  if (iss === null) return report({ reason: "ISSUER_KEY_UNRESOLVED", vct }, ["no iss — the key is the issuer's, never a header's, so there is no issuer to bind it to"]);
  if (kid !== undefined && stripFragment(kid) !== stripFragment(iss)) {
    return report(
      { reason: "KID_NOT_ISSUER", issuer: iss, vct },
      [`the header's kid (${stripFragment(kid)}) is not the issuer (${stripFragment(iss)}) — the key is the issuer's, and a kid only selects among its keys`],
    );
  }
  // A name that is a key is held to that key, whatever the caller's resolver answers (KS-H1).
  const resolveKey = heldResolver(opts.resolveKey);
  const key = resolveKey(iss) ?? resolveKey(stripFragment(iss));
  if (key === null) return report({ reason: "ISSUER_KEY_UNRESOLVED", issuer: iss, vct }, ["the issuer's key is not self-certifying, listed or held, or the key given for it is not the one its name names"]);
  if (!(await verifyJws(jwt, keyOfResolved(key)))) {
    const mismatch = alg !== (key.type === "P-256" ? "ES256" : "EdDSA");
    return report(
      { reason: "ISSUER_SIGNATURE_INVALID", issuer: iss, vct, issuerKeySource: key.source },
      mismatch ? [`the header says ${alg} but the issuer's key is ${key.type} — the key decides`] : [],
    );
  }
  const base = { issuer: iss, vct, issuerKeySource: key.source };

  if (payload._sd_alg !== undefined && payload._sd_alg !== SD_ALG) return report({ ...base, reason: "SD_ALG_UNSUPPORTED" });

  // Disclosures, each referenced exactly once.
  const byDigest = new Map<string, DecodedDisclosure>();
  for (const d of parsed.disclosures) {
    const decoded = await decodeDisclosure(d);
    if (decoded === null) return report({ ...base, reason: "INVALID_DISCLOSURE" });
    if (partNamesTwice(d)) return report({ ...base, reason: "INVALID_DISCLOSURE" }, ["a disclosure's value names a member twice — two parsers could read two values from it"]);
    if (byDigest.has(decoded.digest)) return report({ ...base, reason: "DUPLICATE_DISCLOSURE" });
    byDigest.set(decoded.digest, decoded);
  }
  let opened: ReturnType<typeof openClaims>;
  try {
    opened = openClaims(payload, byDigest);
  } catch (err) {
    if (err instanceof ClaimsRefused) return report({ ...base, reason: err.reason }, err.notes);
    throw err;
  }
  const { claims, disclosed } = opened;
  if (disclosed.length !== byDigest.size) return report({ ...base, reason: "UNREFERENCED_DISCLOSURE" }, ["a disclosure matches no digest the issuer signed"]);

  // Only once the signature and every disclosure have checked: nothing SD-JWT VC §2.2.2.3 says is never disclosed came
  // as one (KS-A1b), then the credential's own times (KS-A1; ADR-0050 §3), read from the issuer-signed payload alone:
  // each a NumericDate, then exp (RFC 7519 §4.1.4), then nbf (§4.1.5). No leeway, as exp never had one.
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const timed = { ...base, claims, disclosed };
  const hidden = new Set(disclosed.flatMap(({ path: [name, ...inside] }) => (NEVER_DISCLOSED.includes(String(name)) ? [`${inside.length === 0 ? "is named" : "lies inside"} ${String(name)}`] : [])));
  if (hidden.size > 0) {
    return report({ ...timed, reason: "VALIDITY_CLAIM_DISCLOSED" }, [`a disclosure ${[...hidden].join(" and one ")}: SD-JWT VC says that claim is never disclosed, nor any part of it, since one withheld leaves no trace, and this reader reads it only from what the issuer signed in the clear`]);
  }
  const exp = timeClaim(payload, "exp");
  const nbf = timeClaim(payload, "nbf");
  if (exp === "invalid" || nbf === "invalid") {
    return report({ ...timed, reason: "TIME_CLAIM_INVALID" }, ["the issuer's exp or nbf is not a NumericDate, a finite number of seconds since 1970 (RFC 7519 §2)"]);
  }
  const timeNotes: string[] = [];
  // A presentation's times are always judged; a held check may leave them to its caller (the holder's export).
  if (opts.requireKeyBinding || opts.judgeCredentialTimes !== false) {
    if (exp !== null && now >= exp) return report({ ...timed, reason: "CREDENTIAL_EXPIRED" });
    if (nbf !== null && now < nbf) return report({ ...timed, reason: "CREDENTIAL_NOT_YET_VALID" }, ["the issuer's nbf is after the time checked: not valid yet"]);
  } else if (exp !== null || nbf !== null) {
    timeNotes.push("its nbf and exp were not judged against the clock (judgeCredentialTimes: false) — only their form was checked");
  }
  const cnf = isPlainObject(claims.cnf) ? claims.cnf : null;
  const holderKey = cnf === null ? null : keyOfJwk(cnf.jwk);
  const holder = cnf === null ? null : didOfJwk(cnf.jwk);
  const withClaims = { ...base, claims, disclosed, holder, notes: timeNotes };

  if (parsed.kbJwt === null) {
    if (opts.requireKeyBinding) return report({ ...withClaims, reason: "KEY_BINDING_MISSING" }, ["a presentation must be bound to the holder's key"]);
    return report({ ...withClaims, reason: null }, ["a held credential — no key binding, so it proves nothing about who shows it"]);
  }
  if (holderKey === null) return report({ ...withClaims, reason: "HOLDER_KEY_MISSING" });
  if (kb !== null && jwsNamesTwice(kb)) return report({ ...withClaims, reason: "KEY_BINDING_INVALID" }, ["the key binding names a member twice, in its header or its payload — two parsers could read two bindings from it"]);
  if (kb === null || kb.header.typ !== KB_JWT_TYP) return report({ ...withClaims, reason: "KEY_BINDING_INVALID" });
  const kbAlg = kb.header.alg;
  if (!isAllowedJoseAlg(kbAlg)) return report({ ...withClaims, reason: "KEY_BINDING_INVALID" }, [typeof kbAlg === "string" ? `the key binding's alg ${kbAlg} is not on the allow-list` : "the key binding names no alg, or one that is no string"]);
  if (hasCrit(kb.header)) return report({ ...withClaims, reason: "CRIT_UNSUPPORTED" }, ["the key binding's header names critical extensions this verifier does not implement"]);
  const kbSigOk = await verifyJws(kb, holderKey);
  const baseString = input.trim().slice(0, input.trim().length - parsed.kbJwt.length);
  const sdHashOk = kb.payload.sd_hash === (await digestOf(baseString));
  const aud = typeof kb.payload.aud === "string" ? kb.payload.aud : null;
  const nonce = typeof kb.payload.nonce === "string" ? kb.payload.nonce : null;
  const iat = typeof kb.payload.iat === "number" ? kb.payload.iat : null;
  const audienceOk = opts.audience === undefined ? null : aud === opts.audience;
  const nonceOk = opts.nonce === undefined ? null : nonce === opts.nonce;
  const keyBinding = { present: true, signatureOk: kbSigOk, sdHashOk, audience: aud, nonce, iat, audienceOk, nonceOk };
  const notes: string[] = [];
  // A presentation check always bounds the binding's age; a held check only when it is asked to.
  const maxAge = opts.requireKeyBinding ? (opts.maxKbAgeSec ?? DEFAULT_PRESENTATION_MAX_AGE_SEC) : opts.maxKbAgeSec;
  let reason: SdJwtFailureReason | null = null;
  if (!kbSigOk) reason = "KEY_BINDING_INVALID";
  else if (!sdHashOk) reason = "SD_HASH_MISMATCH";
  else if (audienceOk === false) reason = "AUDIENCE_MISMATCH";
  else if (nonceOk === false) reason = "NONCE_MISMATCH";
  else if (maxAge !== undefined && (iat === null || Math.abs(now - iat) > maxAge)) reason = "KEY_BINDING_STALE";
  // Its own exp and nbf, wherever its age is judged (KS-A1).
  else if (maxAge !== undefined) reason = bindingTimeReason(kb.payload, now);
  if (audienceOk === null || nonceOk === null) {
    notes.push("a holder binding is present but was not checked against a verifier's audience and nonce — this checked the credential, not a presentation");
  }
  if (maxAge !== undefined && reason === null) notes.push(`its binding was made within ${maxAge} s of the time checked`);
  return report({ ...withClaims, keyBinding, reason }, notes);
}

/* ── unlinkability ─────────────────────────────────────────────────────── */

export interface Correlator {
  readonly kind:
    | "issuer-signature"
    | "holder-key"
    | "disclosure-digest"
    | "disclosure-salt"
    | "status-index"
    | "issued-at"
    | "jti"
    | "disclosed-value";
  readonly note: string;
}

/** A JWS in a token, or null for what is none and for what nests past what is walked here (KS-A1c). */
const walkable = (compact: string): DecodedJws | null => {
  const jws = decodeJws(compact);
  return jws === null || jwsNestsTooDeep(jws) ? null : jws;
};
const UNREAD: readonly Correlator[] = [{ kind: "issuer-signature", note: "unparseable — treat as linked" }];

/**
 * What two presentations share that could link them. Values every holder of
 * the same kind shares by construction (issuer, vct, the rule, a day-rounded
 * `iat`, a common `exp`) are not correlators. An empty result means a verifier
 * holding both learns nothing linking them — the ask library's rule 6.
 */
export async function linkabilityBetween(a: string, b: string): Promise<readonly Correlator[]> {
  const pa = parseSdJwt(a);
  const pb = parseSdJwt(b);
  if (pa === null || pb === null) return UNREAD;
  const ja = walkable(pa.issuerJwt);
  const jb = walkable(pb.issuerJwt);
  const disclosuresOf = async (p: ParsedSdJwt): Promise<DecodedDisclosure[]> => (await Promise.all(p.disclosures.map(decodeDisclosure))).flatMap((d) => d ?? []);
  const [shownA, shownB] = await Promise.all([disclosuresOf(pa), disclosuresOf(pb)]);
  if (ja === null || jb === null || [...shownA, ...shownB].some((d) => nestsTooDeep(d.value))) return UNREAD;
  const out: Correlator[] = [];
  if (ja.signatureB64u === jb.signatureB64u) out.push({ kind: "issuer-signature", note: "the same issued copy, shown twice" });
  const xa = isPlainObject(ja.payload.cnf) && isPlainObject(ja.payload.cnf.jwk) ? ja.payload.cnf.jwk.x : null;
  const xb = isPlainObject(jb.payload.cnf) && isPlainObject(jb.payload.cnf.jwk) ? jb.payload.cnf.jwk.x : null;
  if (xa !== null && xa === xb) out.push({ kind: "holder-key", note: "one relationship key used with two verifiers" });

  const digestsIn = (p: Record<string, unknown>): Set<string> => {
    const s = new Set<string>();
    const walk = (v: unknown): void => {
      if (Array.isArray(v)) v.forEach(walk);
      else if (isPlainObject(v)) {
        if (Array.isArray(v._sd)) for (const d of v._sd) if (typeof d === "string") s.add(d);
        if (typeof v["..."] === "string") s.add(v["..."]);
        Object.values(v).forEach(walk);
      }
    };
    walk(p);
    return s;
  };
  const da = digestsIn(ja.payload);
  if ([...digestsIn(jb.payload)].some((d) => da.has(d))) out.push({ kind: "disclosure-digest", note: "the same signed digests — one issued copy, or reused salts" });

  const saltsA = new Set(shownA.map((d) => d.salt));
  if (shownB.some((d) => saltsA.has(d.salt))) out.push({ kind: "disclosure-salt", note: "a disclosure salt appears in both" });

  const st = (p: Record<string, unknown>): string | null => {
    const c = p.credentialStatus;
    // As JSON writes the two: either may be any value, and a pair of texts run together could be another pair's (KS-A1d).
    return isPlainObject(c) ? JSON.stringify([c.statusListCredential, c.statusListIndex]) : null;
  };
  if (st(ja.payload) !== null && st(ja.payload) === st(jb.payload)) out.push({ kind: "status-index", note: "the same status-list index" });
  const iatA = ja.payload.iat;
  if (typeof iatA === "number" && iatA === jb.payload.iat && iatA % 86_400 !== 0) out.push({ kind: "issued-at", note: "the same iat to the second — issuers round it to the day" });
  if (ja.payload.jti !== undefined && ja.payload.jti === jb.payload.jti) out.push({ kind: "jti", note: "the same jti" });

  const valuesA = new Set(shownA.map((d) => JSON.stringify(d.value)));
  if (shownB.some((d) => valuesA.has(JSON.stringify(d.value)))) {
    out.push({ kind: "disclosed-value", note: "the holder disclosed the same value to both (for example a record hash) — their choice, and it links them" });
  }
  return out;
}

/** One value two SD-JWTs share, and where it sits in each: `issuer.payload.iss`, `disclosure[2].salt`, `kb.payload.aud`. */
export interface SharedValue {
  readonly value: string;
  readonly inA: readonly string[];
  readonly inB: readonly string[];
}

async function valuesOf(sdJwt: string): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  const add = (value: string, path: string): void => {
    const l = out.get(value);
    if (l === undefined) out.set(value, [path]);
    else l.push(path);
  };
  const walk = (v: unknown, path: string): void => {
    if (typeof v === "string") add(v, path);
    else if (typeof v === "number" || typeof v === "boolean") add(String(v), path);
    else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`));
    else if (isPlainObject(v)) for (const [k, x] of Object.entries(v)) walk(x, `${path}.${k}`);
  };
  const p = parseSdJwt(sdJwt);
  if (p === null) {
    add(sdJwt, "unparsed");
    return out;
  }
  // A part that is not walked is compared whole.
  const jwt = walkable(p.issuerJwt);
  if (jwt === null) add(p.issuerJwt, "issuer");
  else {
    walk(jwt.header, "issuer.header");
    walk(jwt.payload, "issuer.payload");
    add(jwt.signatureB64u, "issuer.signature");
  }
  for (const [i, d] of p.disclosures.entries()) {
    const dd = await decodeDisclosure(d);
    if (dd === null || nestsTooDeep(dd.value)) {
      add(d, `disclosure[${i}]`);
      continue;
    }
    add(dd.salt, `disclosure[${i}].salt`);
    if (dd.name !== null) add(dd.name, `disclosure[${i}].name`);
    walk(dd.value, `disclosure[${i}].value`);
  }
  if (p.kbJwt !== null) {
    const kb = walkable(p.kbJwt);
    if (kb === null) add(p.kbJwt, "kb");
    else {
      walk(kb.header, "kb.header");
      walk(kb.payload, "kb.payload");
      add(kb.signatureB64u, "kb.signature");
    }
  }
  return out;
}

/**
 * Every string two SD-JWTs share, wherever it sits — headers, payload values, every digest, each disclosure's
 * salt, name and value, the key binding. The dumb diagnostic beside {@link linkabilityBetween}, which knows
 * what a correlator is: this knows nothing, and a caller subtracts the class — what every copy of a kind
 * shows by construction (RW-15; `specs/attestation/README.md` §3 G1). Numbers and booleans are compared as
 * their decimal and `true`/`false` spellings. Sorted by value.
 */
export async function sharedValues(a: string, b: string): Promise<readonly SharedValue[]> {
  const [va, vb] = await Promise.all([valuesOf(a), valuesOf(b)]);
  const out: SharedValue[] = [];
  for (const [value, inA] of [...va.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))) {
    const inB = vb.get(value);
    if (inB !== undefined) out.push({ value, inA, inB });
  }
  return out;
}
