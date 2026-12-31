/**
 * An Ed25519 public key as somebody else wrote it, in base58btc: a rotation's
 * successor, an advisor of a quorum, a stored identity. A key is 32 bytes, which
 * take 44 digits at the most, so a longer text is no key and is not decoded (KS-B3).
 */

import { decodeBase58UpTo } from "@kashscript/identity-core/base58";
import { rethrowIfOutOfRoom } from "@kashscript/identity-core/runtime";

const KEY_BYTES = 32;
const MOST_KEY_DIGITS = 44;

/** The key a text states, or null where it states none. Out of memory is neither: the runtime's own error comes through. */
export function keyOf(text: string): Uint8Array | null {
  try {
    const key = decodeBase58UpTo(text, MOST_KEY_DIGITS);
    return key !== null && key.length === KEY_BYTES ? key : null;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}
