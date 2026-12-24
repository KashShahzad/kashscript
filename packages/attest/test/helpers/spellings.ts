/**
 * The other texts a forgiving decoder reads as the bytes one base64url text gives (KS-A1e, step 1), and tokens whose
 * parts are written so. A key signs a part as it is written, so what a reader refuses is its spelling and never its
 * signature. Shared by attest's `one-spelling.test.ts` and predicate's.
 */

import { bytesToBase64Url, signRaw } from "../../src/ed25519";

const enc = new TextEncoder();
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Each other spelling, by what it is. */
export const RESPELLED: Readonly<Record<string, (one: string) => string>> = {
  padded: (one) => one + "=".repeat((4 - (one.length % 4)) % 4),
  "its spare bits set": (one) => (one.length % 4 === 0 ? one : one.slice(0, -1) + ALPHABET[ALPHABET.indexOf(one.at(-1)!) ^ 1]!),
  "the other alphabet": (one) => one.replace(/-/g, "+").replace(/_/g, "/"),
  // Four of each, so that the padding a decoder adds by the text's length still comes out right.
  "spaces in it": (one) => `${one.slice(0, 2)}    ${one.slice(2)}`,
  "line breaks in it": (one) => `${one.slice(0, 2)}\n\n\n\n${one.slice(2)}`,
};
export const KINDS = Object.keys(RESPELLED);
export const asIs = (one: string): string => one;

/** Every other spelling there is of `one`: a text without spare bits, or without the two characters the alphabets differ in, has fewer. */
export const others = (one: string): readonly [string, string][] => KINDS.map((kind): [string, string] => [kind, RESPELLED[kind]!(one)]).filter(([, text]) => text !== one);
/** Whether a text can be written in each of the other ways. */
export const inEveryWay = (one: string): boolean => others(one).length === KINDS.length;

/**
 * JSON whose base64url can be written in each of the other ways: `?` four times over gives a `_` wherever it stands,
 * and white space after it, which JSON allows, gives the last character spare bits.
 */
export function partOf(members: Readonly<Record<string, unknown>> | readonly unknown[]): string {
  const json = JSON.stringify(Array.isArray(members) ? members : { ...members, note: "????" });
  const one = bytesToBase64Url(enc.encode(json + " ".repeat((4 - (enc.encode(json).length % 3)) % 3)));
  if (!inEveryWay(one)) throw new Error(`a part of the test's own cannot be written in every way: ${one}`);
  return one;
}

export type Part = "header" | "payload" | "signature";
export const PARTS: readonly Part[] = ["header", "payload", "signature"];

interface Ed25519Pair {
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}
/**
 * A compact JWS with one part written as `how` gives it, signed over the text as it is written. Its signature too can
 * be written in each of the other ways: `payload` is asked again until it can.
 */
export async function jwsAsWritten(
  header: Readonly<Record<string, unknown>>,
  payload: (n: number) => Readonly<Record<string, unknown>>,
  k: Ed25519Pair,
  part: Part | null = null,
  how: (one: string) => string = asIs,
): Promise<string> {
  const written = (p: Part, one: string): string => (p === part ? how(one) : one);
  for (let n = 0; ; n++) {
    const head = `${written("header", partOf(header))}.${written("payload", partOf(payload(n)))}`;
    const signature = bytesToBase64Url(await signRaw(enc.encode(head), k.privateKey, k.publicKey));
    if (inEveryWay(signature)) return `${head}.${written("signature", signature)}`;
  }
}

/** What each part, in each of the other spellings, is answered: `answers[part][kind]`. */
export async function answersFor<P extends string>(parts: readonly P[], ask: (part: P, how: (one: string) => string) => Promise<string>): Promise<Record<string, Record<string, string>>> {
  const answers: Record<string, Record<string, string>> = {};
  for (const part of parts) {
    answers[part] = {};
    for (const kind of KINDS) answers[part]![kind] = await ask(part, RESPELLED[kind]!);
  }
  return answers;
}
/** The same table with one answer in every place. */
export const everywhere = (parts: readonly string[], answer: string): Record<string, Record<string, string>> => Object.fromEntries(parts.map((part) => [part, Object.fromEntries(KINDS.map((kind) => [kind, answer]))]));
