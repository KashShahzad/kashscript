/**
 * What is inside a DSSE envelope, read without judging it. It stands on its own
 * so that reading a checkpoint does not carry the trust list, and the trust list
 * does not carry the DST registry into a page that only reads a head (BUD-2).
 */

import { rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { base64ToBytes } from "./ed25519";

/**
 * Whether a value has the three members a DSSE envelope has, each of its own type. It says nothing of what else the
 * value holds, nor of what `signatures` lists.
 */
export function hasEnvelopeShape(value: unknown): value is { readonly payloadType: string; readonly payload: string; readonly signatures: readonly unknown[] } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const { payloadType, payload, signatures } = value as Readonly<Record<string, unknown>>;
  return typeof payloadType === "string" && typeof payload === "string" && Array.isArray(signatures);
}

/** JSON inside a DSSE envelope, or null. Throws nothing but the runtime's own failure to make room (KS-B2). */
export function decodeEnvelopePayload(envelope: unknown): unknown {
  if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) return null;
  const { payload } = envelope as { readonly payload?: unknown };
  if (typeof payload !== "string") return null;
  try {
    return JSON.parse(new TextDecoder().decode(base64ToBytes(payload)));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}
