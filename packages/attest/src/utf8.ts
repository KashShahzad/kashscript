/**
 * A text's bytes (KS-A1d; ADR-0050's note of 2026-12-24; not exported).
 *
 * JSON can carry half a character, and the Encoding standard gives it one form in bytes: that of U+FFFD. Not every
 * runtime's encoder gives it where the half stands at a text's end, so a text a stranger may have written is made whole
 * there before it is encoded. Every text has the bytes the standard gives it, and the same on every runtime.
 */

const enc = new TextEncoder();

/** The text, with a character's first half that ends it written as U+FFFD; every other text as it is. */
export function wholeAtEnd(text: string): string {
  return (text.charCodeAt(text.length - 1) & 0xfc00) === 0xd800 ? `${text.slice(0, -1)}\ufffd` : text;
}

export function utf8(text: string): Uint8Array {
  return enc.encode(wholeAtEnd(text));
}

/** A signed event whose tag ends whole. `verifyEvent` encodes the tag itself, and a tag nobody compared with a known one is a stranger's text. */
export function withWholeTag<E extends { readonly signature: { readonly dst: string } }>(event: E): E {
  const dst: unknown = (event.signature as { readonly dst?: unknown } | undefined)?.dst;
  return typeof dst !== "string" || wholeAtEnd(dst) === dst ? event : { ...event, signature: { ...event.signature, dst: wholeAtEnd(dst) } };
}
