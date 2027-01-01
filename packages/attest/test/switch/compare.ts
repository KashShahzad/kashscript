/**
 * KS-B1 — how two builds' answers are held beside each other: one with a host's release's switch (`KASH_DIAG` defined
 * false; ADR-0043, point 4) and one without it. An answer is kept whole, as JSON can hold it, and the two may differ
 * only where a developer's sentence went. predicate's switch test reads this file too.
 */

/** Any value as JSON can hold it: bytes as hex, a Map as its pairs, a thrown error as its members. */
export function plain(v: unknown): unknown {
  if (v === undefined || v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") return v;
  if (typeof v === "bigint") return { bigint: v.toString() };
  if (typeof v === "function") return "(a function)";
  if (v instanceof Uint8Array) return { bytes: Buffer.from(v).toString("hex") };
  if (v instanceof Map) return { map: [...v].map(([k, x]) => [plain(k), plain(x)]) };
  if (v instanceof Set) return { set: [...v].map(plain) };
  if (Array.isArray(v)) return v.map(plain);
  const o = v as Record<string, unknown>;
  const keys = v instanceof Error ? [...new Set(["name", "message", ...Object.keys(o)])] : Object.keys(o);
  return Object.fromEntries(keys.sort().map((k) => [k, plain(o[k])]));
}

/** Every case's answer under its own name; a case that throws answers with what it threw. */
export function answers(): { readonly all: Record<string, unknown>; keep(name: string, answer: () => unknown): Promise<void> } {
  const all: Record<string, unknown> = {};
  return {
    all,
    async keep(name, answer) {
      if (Object.hasOwn(all, name)) throw new Error(`two cases are named "${name}"`);
      try {
        all[name] = plain(await answer());
      } catch (e) {
        all[name] = { threw: plain(e) };
      }
    },
  };
}

export interface Difference {
  readonly at: string;
  readonly on: unknown;
  readonly off: unknown;
}

/** Every place two answers part, at the deepest value that holds the difference. */
export function differences(on: unknown, off: unknown, at = ""): Difference[] {
  if (Object.is(on, off)) return [];
  if (Array.isArray(on) && Array.isArray(off) && on.length === off.length) return on.flatMap((v, i) => differences(v, off[i], `${at}[${i}]`));
  const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  if (isObject(on) && isObject(off)) {
    const keys = Object.keys(on);
    // The same members, none added or gone: a member a release loses is a difference of the whole object.
    if (keys.length === Object.keys(off).length && keys.every((k) => Object.hasOwn(off, k))) return keys.flatMap((k) => differences(on[k], off[k], `${at}.${k}`));
  }
  return [{ at, on, off }];
}

/** The members an answer may hold a developer's sentence in. Every other member is held equal, byte for byte. */
const SENTENCE_AT = /\.(message|detail|why)$/;
/** A report's note that quotes a thrown error: the note's own words and their colon stay, the quoted ones go. */
const NOTE_AT = /\.notes\[\d+\]$/;
/** What a coded sentence opens with, which a release keeps: `[CODE] `, or `CODE:`. */
const CODE = /^(\[[^\]]+\] |[A-Z][A-Z0-9_]{2,}:)/;

/** True when `off` is what is left of the sentence `on` after a release took its words: its front, its code kept. */
export function onlyASentence(d: Difference): boolean {
  const { at, on, off } = d;
  if (typeof on !== "string" || typeof off !== "string") return false;
  if (off.length >= on.length || !on.startsWith(off)) return false;
  if (NOTE_AT.test(at)) return off.endsWith(": ");
  return SENTENCE_AT.test(at) && off.startsWith(CODE.exec(on)?.[0] ?? "");
}

/**
 * Every folder of conformance cases the repository holds, and the package whose switch test runs it. A new folder
 * fails attest's test until it is named here and run.
 */
export const CASE_FOLDERS: Readonly<Record<string, "attest" | "predicate">> = {
  "attestation/tck/attestation-copy@1": "attest",
  "attestation/tck/batch-chance@1": "attest",
  "attestation/tck/batch-draw@1": "attest",
  "attestation/tck/batch-items@1": "attest",
  "attestation/tck/decision.declared@1": "attest",
  "attestation/tck/kash.attestation@1.0.0": "attest",
  "attestation/tck/kash.attestation@1.1.0": "attest",
  "attestation/tck/kash.decision@1.2.0": "predicate",
  "attestation/tck/kash.mandate@1.0.0": "attest",
  "tck/module-manifest@2": "predicate",
  "tck/module-manifest@3": "predicate",
  "tck/presentation@1": "attest",
  "tck/rule@1": "predicate",
  "tck/seat@2": "attest",
  "tck/status-list@1": "attest",
};
