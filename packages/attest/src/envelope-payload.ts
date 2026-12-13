/**
 * What is inside a DSSE envelope, read without judging it. It stands on its own
 * so that reading a checkpoint does not carry the trust list, and the trust list
 * does not carry the DST registry into a page that only reads a head (BUD-2).
 */

import { base64ToBytes } from "./ed25519";

/** JSON inside a DSSE envelope, or null. Never throws. */
export function decodeEnvelopePayload(envelope: unknown): unknown {
  if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) return null;
  const { payload } = envelope as { readonly payload?: unknown };
  if (typeof payload !== "string") return null;
  try {
    return JSON.parse(new TextDecoder().decode(base64ToBytes(payload)));
  } catch {
    return null;
  }
}
