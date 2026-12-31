import { canonicalizeBytes, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { sha256Hex } from "../chain";
import { base64ToBytes } from "../ed25519";
import { bareEnvelope, pae } from "../dsse";
import { nestsTooDeep } from "../json-depth";
import { utf8 } from "../utf8";

/** How a held artifact is carried: a JSON value, or a string (an Indus token, an SD-JWT). */
export interface HeldArtifactValue {
  readonly kind: string;
  readonly value: unknown;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * A held artifact with its DSSE envelopes in the bare form (`bareEnvelope`; KS-A1b, ADR-0050's note of 2026-12-24):
 * a `dsse` itself, a `countersign-bundle`'s subject, each of a `session-receipt`'s events. Every other kind, and a
 * value without its kind's shape, comes back as it is.
 *
 * This is what the holder's export writes and what {@link recordIdOf} names, so a wallet that keeps an artifact
 * through this keeps the very bytes it will export.
 */
export function bareArtifact<A extends HeldArtifactValue>(artifact: A): A {
  const v = artifact.value;
  if (artifact.kind === "dsse") return { ...artifact, value: bareEnvelope(v) };
  if (artifact.kind === "countersign-bundle" && isPlainObject(v) && "subject" in v) return { ...artifact, value: { ...v, subject: bareEnvelope(v.subject) } };
  if (artifact.kind === "session-receipt" && isPlainObject(v) && Array.isArray(v.events)) return { ...artifact, value: { ...v, events: v.events.map((e: unknown) => bareEnvelope(e)) } };
  return artifact;
}

/**
 * Whether an artifact nests past what attest walks (KS-A1c), in the form {@link bareArtifact} gives: a member DSSE does
 * not define is no part of the record, so how it nests is nothing to it. Asked wherever such a value is read, in a
 * wallet or by itself, so that one value has one answer.
 */
export function artifactNestsTooDeep(artifact: HeldArtifactValue): boolean {
  return nestsTooDeep(bareArtifact(artifact).value);
}

/**
 * The record id a wallet computes: SHA-256 hex over the UTF-8 of a string
 * artifact, or over RFC 8785 JCS of a JSON one, in the form {@link bareArtifact}
 * gives: a member DSSE does not define is no part of which record it is. Local
 * to the wallet — never sent anywhere unless the holder discloses it.
 */
export async function recordIdOf(artifact: HeldArtifactValue): Promise<string> {
  if (typeof artifact.value === "string") return sha256Hex(utf8(artifact.value.trim()));
  return sha256Hex(canonicalizeBytes(bareArtifact(artifact).value));
}

/**
 * The identity a verifier counts by: what the issuer signed, never the wrapping
 * around it (AU-3, A7-03). A re-wrapped copy — a member added to the bundle, a
 * junk sibling signature, a bare envelope beside its countersigned form — has a
 * new record id and the same content id, so a threshold is met by records, not
 * encodings. (A member added to an envelope changes neither: KS-A1b.)
 *
 *   - `dsse`, `countersign-bundle`: SHA-256 over PAE(payloadType, payload bytes)
 *     of the envelope (the bundle's subject) — the bytes every signer signed;
 *   - `kash-event`: SHA-256 over JCS({header, body}) — the bytes its signer signed;
 *   - `sd-jwt`: SHA-256 over the issuer-signed JWT, the first `~`-segment;
 *   - anything else, or a value without its kind's shape: the record id.
 */
export async function contentIdOf(artifact: HeldArtifactValue): Promise<string> {
  const v = artifact.value;
  const envelope = artifact.kind === "countersign-bundle" ? (isPlainObject(v) ? v.subject : null) : artifact.kind === "dsse" ? v : null;
  if (isPlainObject(envelope) && typeof envelope.payloadType === "string" && typeof envelope.payload === "string") {
    try {
      return await sha256Hex(pae(envelope.payloadType, base64ToBytes(envelope.payload)));
    } catch (err) {
      rethrowIfOutOfRoom(err);
      // not base64: no signed bytes to name — fall through to the record id
    }
  }
  if (artifact.kind === "kash-event" && isPlainObject(v) && isPlainObject(v.header) && isPlainObject(v.body)) {
    try {
      return await sha256Hex(canonicalizeBytes({ header: v.header, body: v.body }));
    } catch (err) {
      rethrowIfOutOfRoom(err);
      // not canonicalisable — fall through
    }
  }
  if (artifact.kind === "sd-jwt" && typeof v === "string") {
    return sha256Hex(utf8(v.trim().split("~")[0]!));
  }
  return recordIdOf(artifact);
}
