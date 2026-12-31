/**
 * KS-B2's guard over a package's source: nothing there makes an encoder of its own. Every text becomes bytes through
 * identity-core's `encodeUtf8`, which makes it whole at its end first. So a hash written later cannot meet half a
 * character with a runtime's own encoder, which may not answer for it (Bun's, on Windows, ends the process).
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** Each file under a package's `src` whose code names a `TextEncoder`. */
export function encodersUnder(src: string): readonly string[] {
  const makers: string[] = [];
  for (const file of readdirSync(src, { recursive: true, encoding: "utf8" })) {
    if (!/\.tsx?$/.test(file) || /\.(?:test|d)\.tsx?$/.test(file)) continue;
    const code = readFileSync(join(src, file), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
    if (/\bTextEncoder\b/.test(code)) makers.push(file.replaceAll("\\", "/"));
  }
  return makers.sort();
}
