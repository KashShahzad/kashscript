/**
 * DSSE (Dead Simple Signing Envelope) + PAE — Sigstore-compatible.
 *
 *   Envelope: { payloadType, payload: base64(bytes), signatures: [{ keyid, sig }] }
 *   Signed:   Ed25519 (raw, 64 bytes) or ES256 (strict DER, low-S) over
 *             PAE(payloadType, payloadBytes)
 *   PAE:      "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
 *
 * A DSSE signature names no algorithm, so **the key decides** (PL-2,
 * ADR-0020): a resolver returns a bare 32-byte key (Ed25519, as before) or a
 * typed key, and the signature is checked under that key's algorithm only.
 * ES256 is DER because that is what Sigstore tooling verifies.
 *
 * Domain separation is carried by `payloadType` (the DSSE-native mechanism) — no
 * DST is prepended, so signatures verify with any standard DSSE tool (cosign,
 * sigstore) as well as attest's own verifier. Ported from Oreoasis
 * `apps/oreoasis-core-host/src/dsse.ts`.
 *
 * `signEnvelope` defaults to **faithful DSSE** (payload = verbatim
 * `JSON.stringify` bytes, preserved byte-for-byte) so it round-trips the
 * ventures' existing bundles. Pass `{ canonical: true }` for new attest
 * artifacts to JCS-canonicalize the payload first (ROADMAP "JCS + DSSE").
 *
 * **A member DSSE does not define is ignored** (KS-A1b, ADR-0050's note of
 * 2026-12-24): envelope.md 1.0.2 says "Consumers MUST ignore unrecognized
 * fields". So an envelope with extra members checks as it would without them,
 * and what attest writes, keeps, names or shows of one is {@link bareEnvelope}.
 */

import { canonicalizeBytes, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { AttestError } from "./errors";
import { bytesToBase64, base64ToBytes } from "./ed25519";
import { hasEnvelopeShape } from "./envelope-payload";
import { repeatedNames, type JsonPath } from "./json-names";
import { signBytes, verifyBytes, type RawSigner, type VerifyKey } from "./signing";
import { utf8 } from "./utf8";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** Media type for a signed audit-trail bundle (also its DSSE separation label). */
export const DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE =
  "application/vnd.oreoasis.audit-bundle+json" as const;

/**
 * The registry's two other records in an audit export's form: Indorania's receipts of a session in its model (its visa
 * and its working day, `dst.ts`). `verifyAuditBundle` reads them only for a caller that names them.
 */
export const DSSE_PAYLOAD_TYPES_MODEL_RECEIPT = [
  "application/vnd.indorania.visa+json",
  "application/vnd.indorania.day+json",
] as const;

export interface DsseSignature {
  /** Verification-method id — the signer's DID. */
  readonly keyid: string;
  /** Standard base64 of the signature over the PAE: raw 64 bytes for Ed25519,
   *  strict DER for ES256. */
  readonly sig: string;
}

export interface DsseEnvelope {
  readonly payloadType: string;
  /** Standard base64 of the payload bytes. */
  readonly payload: string;
  readonly signatures: ReadonlyArray<DsseSignature>;
}

/** A signer whose DID becomes the `keyid`: an Ed25519 key pair (as before),
 *  a software P-256 key, or a key held in hardware. */
export type DsseSigner = RawSigner & { readonly keyid: string };

export interface DsseVerifyResult {
  /** True iff ≥1 signature verified under a resolvable key. */
  readonly ok: boolean;
  readonly payloadType: string;
  /** Decoded + JSON-parsed payload (bytes preserved from signing) — `undefined`
   *  when the signed bytes are not JSON. The signatures were judged over the
   *  bytes either way (AU-3, A7-04). */
  readonly payloadJson: unknown;
  /** The keyids whose signatures verified, as the envelope spells them —
   *  callers enforce the expected signer, and count by the key a keyid resolves
   *  to (`canonicalSignerOf`), never by the spelling. */
  readonly verifiedKeyids: ReadonlyArray<string>;
}

export interface SignEnvelopeOptions {
  /** JCS-canonicalize the payload before signing (attest-canonical). Default
   *  `false` = faithful DSSE (verbatim `JSON.stringify`, seed-compatible). */
  readonly canonical?: boolean;
}

/** PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body. LEN is
 *  the ASCII-decimal UTF-8 byte length; SP is a single 0x20. */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const typeBytes = utf8(payloadType);
  const prefix = utf8(
    `DSSEv1 ${typeBytes.length} ${payloadType} ${payload.length} `,
  );
  const out = new Uint8Array(prefix.length + payload.length);
  out.set(prefix, 0);
  out.set(payload, prefix.length);
  return out;
}

/** Wrap `payloadObject` in a signed DSSE envelope. */
export async function signEnvelope(
  payloadObject: unknown,
  payloadType: string,
  signer: DsseSigner,
  opts?: SignEnvelopeOptions,
): Promise<DsseEnvelope> {
  const payloadBytes = opts?.canonical
    ? canonicalizeBytes(payloadObject)
    : utf8(JSON.stringify(payloadObject));
  const sig = await signBytes(signer, pae(payloadType, payloadBytes), "der");
  return {
    payloadType,
    payload: bytesToBase64(payloadBytes),
    signatures: [{ keyid: signer.keyid, sig: bytesToBase64(sig) }],
  };
}

/**
 * An envelope as DSSE defines one, and nothing more: `payloadType`, `payload`,
 * and `signatures`, each `{keyid, sig}`. Bytes nobody signed neither ride along
 * with a record nor change which record it is (KS-A1b).
 *
 * A `keyid` left unset, or null, is written empty, which DSSE says is the same.
 * An entry that is no signature — not an object, no string `sig`, or a `keyid`
 * that is not a string — is left out, as {@link verifyEnvelope} skips it. A
 * signature that has both is kept, whether or not it checks. A value without an
 * envelope's shape comes back as it is.
 */
export function bareEnvelope(envelope: DsseEnvelope): DsseEnvelope;
export function bareEnvelope(envelope: unknown): unknown;
export function bareEnvelope(envelope: unknown): unknown {
  if (!hasEnvelopeShape(envelope)) return envelope;
  const signatures = envelope.signatures.flatMap((s): DsseSignature[] => {
    if (typeof s !== "object" || s === null || Array.isArray(s)) return [];
    const { keyid = "", sig } = s as { readonly keyid?: unknown; readonly sig?: unknown };
    return typeof sig === "string" && (typeof keyid === "string" || keyid === null) ? [{ keyid: keyid ?? "", sig }] : [];
  });
  return { payloadType: envelope.payloadType, payload: envelope.payload, signatures };
}

/** The members DSSE defines, at the places it defines them. The deepest, a signature's own, is three steps down. */
const DEEPEST_DSSE_MEMBER = 3;
const isDsseMember = (path: JsonPath): boolean =>
  path.length === 1
    ? path[0] === "payloadType" || path[0] === "payload" || path[0] === "signatures"
    : path.length === 3 && path[0] === "signatures" && typeof path[1] === "number" && (path[2] === "keyid" || path[2] === "sig");

/**
 * An envelope read from its JSON text. `JSON.parse` keeps the last of two
 * members with one name, so one file could be read as two records: a member
 * DSSE defines, named twice at its own place, is refused here, and only the
 * text can show it (KS-A1b). A member it does not define is ignored, however
 * often it is named, and whatever it holds.
 *
 * Its signatures are given as the text has them, for the reader to judge.
 * Throws {@link AttestError} `MALFORMED_ENVELOPE`, whose words say what was
 * refused and never what the text holds.
 */
export function parseEnvelope(text: string): DsseEnvelope {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    throw new AttestError("MALFORMED_ENVELOPE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the text is not JSON") : "");
  }
  if (!hasEnvelopeShape(value)) throw new AttestError("MALFORMED_ENVELOPE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the text is not a DSSE envelope: a string payloadType, a string payload and a signatures array") : "");
  for (const path of repeatedNames(text, DEEPEST_DSSE_MEMBER)) {
    if (isDsseMember(path)) {
      throw new AttestError("MALFORMED_ENVELOPE", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${path.length === 1 ? path[0] : `a signature's ${path[2]}`} is named twice: two readers could take two records from one text`) : "");
    }
  }
  return value as unknown as DsseEnvelope;
}

/**
 * Verify a DSSE envelope. `resolvePublicKey` maps a signature `keyid` to its
 * key — a bare 32-byte Ed25519 key, or a typed key — or null if unknown.
 * Returns `ok: true` when ≥1 signature verifies. A sibling signature that is
 * not base64 is skipped like any other junk entry, and a payload that is not
 * JSON is reported as `payloadJson: undefined` — neither is thrown, because
 * anyone can append either to a record somebody else signed (AU-3, A7-04).
 * Throws {@link AttestError} only on a structurally malformed envelope (no
 * string `payloadType` or `payload`, no `signatures` array, a payload that is
 * not base64), and identity-core's `ALG_UNAVAILABLE` when this runtime cannot
 * run a key's algorithm at all.
 *
 * `verifiedKeyids` says which signatures verify, not who holds their keys: a
 * P-256 signature does not by itself show which key made it. To count signers,
 * use `verifyCountersignBundle`, which counts only keys somebody is shown to
 * hold (KS-H1).
 */
export async function verifyEnvelope(
  envelope: DsseEnvelope,
  resolvePublicKey: (keyid: string) => VerifyKey | null,
): Promise<DsseVerifyResult> {
  if (
    envelope === null ||
    typeof envelope !== "object" ||
    typeof envelope.payloadType !== "string" ||
    typeof envelope.payload !== "string" ||
    !Array.isArray(envelope.signatures)
  ) {
    throw new AttestError(
      "MALFORMED_ENVELOPE",
      (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("envelope must have string payloadType, string payload, and a signatures array") : "",
    );
  }

  const payloadBytes = base64ToBytes(envelope.payload);
  const paeBytes = pae(envelope.payloadType, payloadBytes);

  const verifiedKeyids: string[] = [];
  for (const s of envelope.signatures) {
    if (
      s === null ||
      typeof s !== "object" ||
      typeof s.keyid !== "string" ||
      typeof s.sig !== "string"
    ) {
      // audit r1 F2: a malformed SIBLING signature must not deny verification of
      // an otherwise-valid envelope. DSSE is "≥1 signature verifies" — skip the
      // junk entry (it simply never contributes a verified keyid) instead of
      // throwing away every valid signature alongside it.
      continue;
    }
    if (typeof resolvePublicKey !== "function") {
      throw new TypeError((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("verifyEnvelope takes the function that gives a signer's key as its second argument: resolveVerificationKey, for a did:kash or a did:key") : "");
    }
    const pub = resolvePublicKey(s.keyid);
    if (pub === null) continue;
    let sigBytes: Uint8Array;
    try {
      sigBytes = base64ToBytes(s.sig);
    } catch (err) {
      rethrowIfOutOfRoom(err);
      continue; // a sibling that is not base64 contributes nothing, and denies nothing (AU-3, A7-04)
    }
    if (await verifyBytes(sigBytes, paeBytes, pub, "der")) {
      verifiedKeyids.push(s.keyid);
    }
  }

  // The payload as JSON when it is JSON. Bytes that are not JSON are `undefined`, never
  // a throw: the signatures above were judged over the bytes (AU-3, A7-04).
  let payloadJson: unknown;
  try {
    payloadJson = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    payloadJson = undefined;
  }

  return {
    ok: verifiedKeyids.length > 0,
    payloadType: envelope.payloadType,
    payloadJson,
    verifiedKeyids,
  };
}
