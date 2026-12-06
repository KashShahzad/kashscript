// SAMPLE fixtures (OS-11 (1/2), step 2): one small manifest per §3.4 module, in kitchen and workshop words, showing
// that the format says each with no code naming it. NO MODULE IS BUILT HERE: these measure the format, nothing else.
// Their words are synthesised placeholders but for the English a test reads; a real module writes all three languages.

import { confirmSlotsOf, type Language, type Manifest, NONE_IN_FORCE, type Words, wordKeysOf } from "../src/index.ts";

/** Every word a fixture needs, synthesised: unique per key, confirm sentences with every slot (lint 13). */
export function fixtureWords(m: Manifest, given: Readonly<Record<string, Readonly<Record<Language, string>>>> = {}): Words {
  const table: Record<string, Readonly<Record<Language, string>>> = {};
  for (const k of wordKeysOf(m, [], NONE_IN_FORCE)) {
    if (given[k] !== undefined) {
      table[k] = given[k];
      continue;
    }
    const base = k.endsWith(".confirm") ? `${k.slice(4, -8)}: ${confirmSlotsOf(m, k.slice(4, -8)).map((s) => `{${s}}`).join(" ")}` : k;
    table[k] = { en: `${base} (en)`, ur: `${base} (ur)`, "ur-Latn": `${base} (ur-Latn)` };
  }
  return table;
}

/** A fixture's word hashes are placeholders: nothing signs a SAMPLE. `wordsDocsOf`/`wordsHashesOf` make real ones. */
export const PLACEHOLDER_HASHES = { en: "0".repeat(64), ur: "1".repeat(64), "ur-Latn": "2".repeat(64) } as const;
