/**
 * names.test.ts — every name the manifest's package writes into signed or hashed bytes is in attest's registry
 * (OS-11 (2/2), ADR-0041): the DSSE type in DST_REGISTRY, each format id in FORMAT_REGISTRY, owned by this package. Read
 * from the source itself, so a name added to any file and not registered fails here.
 */
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isRegisteredDst, isRegisteredFormat, lookupFormat } from "@kashscript/attest/dst";
import { COMPILER, MANIFEST_FORMAT, MANIFEST_PAYLOAD_TYPE, WORDS_FORMAT } from "../src/index.ts";

const SRC = join(import.meta.dir, "..", "src");
const MANIFEST = "oreoasis → @kashscript/module-manifest";

/** Every string in the source shaped like a format id, a DSSE type or a tag. */
function namesIn(dir: string): Set<string> {
  const found = new Set<string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".ts"))) {
    const t = readFileSync(join(dir, f), "utf8");
    for (const m of t.matchAll(/"([a-z][a-z0-9-]*\/\d+)"/g)) found.add(m[1]!);
    for (const m of t.matchAll(/"(application\/vnd\.[^"]+)"/g)) found.add(m[1]!);
    for (const m of t.matchAll(/"([a-z][a-z0-9-]*-v\d+)\\n"/g)) found.add(`${m[1]!}\n`);
  }
  return found;
}

describe("the manifest's names, in attest's registry (OS-11 (2/2))", () => {
  const found = namesIn(SRC);

  test("the scan finds every name the format exports", () => {
    for (const name of [MANIFEST_FORMAT, MANIFEST_PAYLOAD_TYPE, WORDS_FORMAT, COMPILER]) expect(found.has(name)).toBe(true);
  });

  test("the DSSE type is a registered DST, and each format id a registered format owned by this package", () => {
    for (const name of found) {
      if (name.startsWith("application/") || name.endsWith("\n")) expect({ name, dst: isRegisteredDst(name) }).toEqual({ name, dst: true });
      else expect({ name, format: isRegisteredFormat(name), owner: lookupFormat(name)?.owner }).toEqual({ name, format: true, owner: MANIFEST });
    }
  });
});
