// ============================================================================
// Words, split by language (OS-11 (1/2); the workspace plan's §7.1). Every
// string a person reads lives in one document per language; the manifest
// holds each document's hash, so the publisher's one signature covers every
// word in every language, and a renderer fetches only the language it draws.
// ============================================================================

import { canonicalJson } from "@kashscript/attest/chain";

import { LANGUAGES, type Language, type Manifest, type Words, type WordsDoc, WORDS_FORMAT } from "./format.ts";

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** A words document's name: SHA-256 of its canonical bytes (RFC 8785, the kernel's), the hash the manifest holds. */
export async function wordsHash(doc: WordsDoc): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalJson(doc));
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

export type WordsReadResult = { readonly ok: true; readonly doc: WordsDoc } | { readonly ok: false; readonly problems: readonly string[] };

/**
 * BUD-1's D (WS-12, 4 of 4; as read.ts): a release build defines KASH_DIAG to false, and each problem
 * here folds to its short code at its own site; unbundled (every test, a host), the sentence rides whole,
 * byte for byte what it was. Found by the release's pin: these sentences were the ones left in the page.
 */
declare const KASH_DIAG: boolean | undefined;

/** Read one language's words document strictly. */
export function readWordsDoc(value: unknown): WordsReadResult {
  const problems: string[] = [];
  if (typeof value !== "object" || value === null || Array.isArray(value)) return { ok: false, problems: [(typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a words document is an object") : "doc"] };
  const v = value as Record<string, unknown>;
  for (const k of Object.keys(v)) if (!["v", "lang", "words"].includes(k)) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`"${k}" is not in the format`) : k);
  if (v.v !== WORDS_FORMAT) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the format is ${WORDS_FORMAT}`) : "v");
  if (!(LANGUAGES as readonly string[]).includes(v.lang as string)) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`lang is one of ${LANGUAGES.join(", ")}`) : "lang");
  if (typeof v.words !== "object" || v.words === null || Array.isArray(v.words)) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("words is an object of strings by key") : "words");
  else for (const [k, w] of Object.entries(v.words)) if (typeof w !== "string" || w.trim().length === 0) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`words.${k}: empty`) : `words.${k}`);
  return problems.length > 0 ? { ok: false, problems } : { ok: true, doc: value as WordsDoc };
}

/** The three documents of one merged table: what a fixture or a test writes, and what a publisher signs over. */
export function wordsDocsOf(table: Words): Readonly<Record<Language, WordsDoc>> {
  const out = {} as Record<Language, WordsDoc>;
  for (const lang of LANGUAGES) {
    const words: Record<string, string> = {};
    for (const [k, w] of Object.entries(table)) words[k] = w[lang];
    out[lang] = { v: WORDS_FORMAT, lang, words };
  }
  return out;
}

/** Each language's hash, for a manifest's `words`. */
export async function wordsHashesOf(docs: Readonly<Record<Language, WordsDoc>>): Promise<Readonly<Record<Language, string>>> {
  const out = {} as Record<Language, string>;
  for (const lang of LANGUAGES) out[lang] = await wordsHash(docs[lang]);
  return out;
}

/**
 * The merged table the lints and a page read. Every language must carry exactly the same keys: a word written in
 * one language alone is a word somebody never reads.
 */
export function wordsTableOf(docs: Readonly<Record<Language, WordsDoc>>): { readonly ok: true; readonly words: Words } | { readonly ok: false; readonly problems: readonly string[] } {
  const problems: string[] = [];
  const keys = Object.keys(docs.en?.words ?? {}).sort();
  for (const lang of LANGUAGES) {
    const doc = docs[lang];
    if (doc === undefined) {
      problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`no ${lang} words document`) : lang);
      continue;
    }
    if (doc.lang !== lang) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the ${lang} document says it is ${doc.lang}`) : `${lang}.lang`);
    const theirs = Object.keys(doc.words).sort();
    if (theirs.join("\n") !== keys.join("\n")) {
      const missing = keys.filter((k) => !theirs.includes(k));
      const extra = theirs.filter((k) => !keys.includes(k));
      problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the ${lang} words differ from the en keys${missing.length > 0 ? ` (missing: ${missing.slice(0, 5).join(", ")})` : ""}${extra.length > 0 ? ` (extra: ${extra.slice(0, 5).join(", ")})` : ""}`) : `${lang}.words`);
    }
  }
  if (problems.length > 0) return { ok: false, problems };
  const words: Record<string, Record<Language, string>> = {};
  for (const k of keys) {
    const w = {} as Record<Language, string>;
    for (const lang of LANGUAGES) w[lang] = docs[lang].words[k]!;
    words[k] = w;
  }
  return { ok: true, words };
}

/** Whether a manifest's word hashes are these documents' (the publisher's signature then covers them). */
export async function checkWordsHashes(m: Manifest, docs: Readonly<Record<Language, WordsDoc>>): Promise<readonly string[]> {
  const problems: string[] = [];
  for (const lang of LANGUAGES) {
    const doc = docs[lang];
    if (doc === undefined) {
      problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`no ${lang} words document`) : lang);
      continue;
    }
    const read = readWordsDoc(doc);
    if (!read.ok) {
      problems.push(...read.problems.map((p) => `${lang}: ${p}`));
      continue;
    }
    if ((await wordsHash(doc)) !== m.words[lang]) problems.push((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the ${lang} words are not the ones the manifest names`) : `${lang}.hash`);
  }
  return problems;
}
