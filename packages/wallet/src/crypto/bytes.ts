/** Small byte helpers. Encodings come from the kernel, so there is one of each. */

export { base64ToBytes, base64UrlToBytes, bytesToBase64, bytesToBase64Url } from "@kashscript/attest/ed25519";
export { bytesToHex, hexToBytes, sha256Hex } from "@kashscript/attest/chain";

import { base64UrlToBytes as fromBase64Url, bytesToBase64Url as toBase64Url } from "@kashscript/attest/ed25519";
import { isOutOfRoom, rethrowIfOutOfRoom } from "@kashscript/identity-core";

const dec = new TextDecoder("utf-8", { fatal: true });

/**
 * A text's bytes: identity-core's one encoder (KS-B2). JSON can carry half a character, and a runtime's own encoder may
 * not answer for one that ends a text, so the text is made whole there first (KS-W1).
 */
export { encodeUtf8 as utf8 } from "@kashscript/identity-core";

/**
 * The bytes of one part of a compact JWS, which RFC 7515 spells one way (KS-W1; as attest reads one since KS-A1e): no
 * padding, no other alphabet, no white space, no stray bits at the end. Null for any other text.
 */
export function partBytes(part: string): Uint8Array | null {
  try {
    const bytes = fromBase64Url(part);
    return toBase64Url(bytes) === part ? bytes : null;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * Whether an error is the runtime's own: no memory left for what was asked, or no stack, which it says with a
 * `RangeError`, or in any other way identity-core knows (KS-B3). That says nothing of what was being read. So a reader that answers any other error with "this is no
 * text" or "this does not open" throws this one on: taken for an answer, it lost what the wallet keeps (KS-W2's fresh read).
 */
export const ranOut = (e: unknown): boolean => e instanceof RangeError || isOutOfRoom(e);

/** Strict UTF-8 decode; null when the bytes are not text (ciphertext, say). */
export function utf8Decode(bytes: Uint8Array): string | null {
  try {
    return dec.decode(bytes);
  } catch (e) {
    if (ranOut(e)) throw e;
    return null;
  }
}

export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Best effort: JavaScript cannot promise a copy was never made, but this one is gone. */
export function wipe(bytes: Uint8Array | null | undefined): void {
  if (bytes) bytes.fill(0);
}

/** A WebCrypto `BufferSource` from a Uint8Array (a type-only widening, as in identity-core). */
export const buf = (bytes: Uint8Array): BufferSource => bytes as unknown as BufferSource;
