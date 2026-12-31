/**
 * A text's bytes (KS-B2; ADR-0052's note of 2026-12-26, step 9): the one encoder of these packages.
 *
 * JSON can carry half a character, and the Encoding standard gives it one form in bytes: that of U+FFFD. Not every
 * runtime's encoder gives it where the half stands at a text's end (Bun's, on Windows, ends the process there), so a
 * text is made whole at its end before it is encoded. Every text has the bytes the standard gives it, and the same on
 * every runtime.
 */

const ENCODER = new TextEncoder();

/** The UTF-8 bytes of a text, half a character anywhere in it as U+FFFD. */
export function encodeUtf8(text: string): Uint8Array {
  return ENCODER.encode((text.charCodeAt(text.length - 1) & 0xfc00) === 0xd800 ? `${text.slice(0, -1)}\ufffd` : text);
}
