/**
 * A text's bytes (KS-A1d; ADR-0050's note of 2026-12-24; not exported): attest's `src/utf8.ts`, which says why, and
 * which attest does not export.
 */

const enc = new TextEncoder();

export function utf8(text: string): Uint8Array {
  // A character's first half that ends the text, written as the Encoding standard gives it.
  return enc.encode((text.charCodeAt(text.length - 1) & 0xfc00) === 0xd800 ? `${text.slice(0, -1)}\ufffd` : text);
}
