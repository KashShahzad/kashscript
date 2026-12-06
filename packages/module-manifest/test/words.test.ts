/** Words, split by language (OS-11): the documents, their hashes under the manifest, and the merged table. */
import { describe, expect, test } from "bun:test";

import { checkWordsHashes, LANGUAGES, type Manifest, readWordsDoc, type Words, wordsDocsOf, wordsHash, wordsHashesOf, wordsTableOf } from "../src/index.ts";

const table: Words = {
  "act.stop": { en: "Stop", ur: "روکیں", "ur-Latn": "Rokain" },
  "view.work": { en: "Work", ur: "کام", "ur-Latn": "Kaam" },
};

describe("one document per language, each held by its hash", () => {
  test("the split and the merge are each other's inverse", () => {
    const docs = wordsDocsOf(table);
    for (const lang of LANGUAGES) {
      expect(docs[lang].lang).toBe(lang);
      expect(readWordsDoc(docs[lang]).ok).toBe(true);
    }
    const merged = wordsTableOf(docs);
    expect(merged.ok).toBe(true);
    if (merged.ok) expect(merged.words).toEqual(table);
  });
  test("a key written in one language alone is refused: somebody would never read it", () => {
    const docs = wordsDocsOf(table);
    const edited = { ...docs, ur: { ...docs.ur, words: { "act.stop": "روکیں" } } };
    const merged = wordsTableOf(edited);
    expect(merged.ok).toBe(false);
  });
  test("the hash is of the canonical bytes: Urdu is safe, and a changed word is another document", async () => {
    const docs = wordsDocsOf(table);
    const h1 = await wordsHash(docs.ur);
    const edited = { ...docs.ur, words: { ...docs.ur.words, "act.stop": "رکیں" } };
    expect(await wordsHash(edited)).not.toBe(h1);
  });
  test("a manifest's word hashes are checked against the documents", async () => {
    const docs = wordsDocsOf(table);
    const m = { words: await wordsHashesOf(docs) } as unknown as Manifest;
    expect(await checkWordsHashes(m, docs)).toEqual([]);
    const swapped = { ...docs, en: { ...docs.en, words: { ...docs.en.words, "act.stop": "Halt" } } };
    expect((await checkWordsHashes(m, swapped)).length).toBeGreaterThan(0);
  });
});
