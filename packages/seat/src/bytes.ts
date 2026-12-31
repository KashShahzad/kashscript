// Small codecs shared by the device's code. The canonical form of JSON is the kernel's (RFC 8785, `@kashscript/attest/chain`),
// so one implementation hashes and signs a body everywhere.

import { canonicalJson } from "@kashscript/attest/chain";
import { encodeUtf8 as utf8 } from "@kashscript/identity-core";

/** A text's bytes: identity-core's one encoder, so a text that ends in half a character has bytes too (KS-B2). */
export { utf8 };
export const fromUtf8 = (b: Uint8Array): string => new TextDecoder("utf-8", { fatal: true }).decode(b);

/** A copy on its own ArrayBuffer — what WebCrypto's `BufferSource` takes. */
export const own = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(bytes);

export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (typeof input !== "string" || !/^[A-Za-z0-9_-]*$/.test(input)) throw new Error("not base64url");
  let s = input.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

export function base64ToBytes(input: string): Uint8Array {
  const bin = atob(input);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", own(bytes)));
}

export async function sha256Hex(input: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256(typeof input === "string" ? utf8(input) : input));
}

/** RFC 8785 canonical JSON — the kernel's. */
export const jcs = (value: unknown): string => canonicalJson(value);

/** SHA-256 hex of a value's canonical bytes: how a mandate, a challenge and a statement are named. */
export async function hashOf(value: unknown): Promise<string> {
  return sha256Hex(utf8(jcs(value)));
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** `n` random bytes as base64url. */
export function randomToken(n = 32): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(n)));
}

/** A random identifier: lower-case base32-like hex of 16 bytes, with a short prefix naming its kind. */
export function randomId(prefix: string): string {
  return `${prefix}_${bytesToHex(crypto.getRandomValues(new Uint8Array(12)))}`;
}

export const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** True when the string holds only printable ASCII — what a row's payload must be (the kernel's chain hash, fault 3). */
export const isAscii = (s: string): boolean => /^[\x20-\x7e]*$/.test(s);
