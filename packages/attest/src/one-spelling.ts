/**
 * A stranger's base64url, read in its one spelling (KS-A1e; ADR-0050's note of 2026-12-24; not exported).
 *
 * A token is named by the hash of its text, and a decoder that forgives gives the same bytes for many texts: padded, in
 * the other alphabet, with the spare bits of the last character set, with white space inside. RFC 7515 §2 writes a part
 * one way. So a part of a token is read here, and a text that is not the one its own bytes are written as is refused.
 *
 * Not for a JWK's `x`, since a key is named by its bytes; nor for DSSE's base64, which may be in either alphabet and is
 * counted by the bytes it signs.
 */

import { base64UrlToBytes, bytesToBase64Url } from "./ed25519";
import { AttestError } from "./errors";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** The bytes of one part. Throws for a text that is no base64url, and for any spelling of those bytes but the one. */
export function partBytes(part: string): Uint8Array {
  const bytes = base64UrlToBytes(part);
  if (bytesToBase64Url(bytes) !== part) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("value is base64url, but not in the one spelling RFC 7515 gives: no padding, no other alphabet, no white space, no stray bits at the end") : "");
  return bytes;
}

/** The text of one part. Throws as {@link partBytes} does. */
export const partText = (part: string): string => new TextDecoder().decode(partBytes(part));
