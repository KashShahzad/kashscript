/**
 * names.test.ts — every name the seat's device writes into signed or hashed bytes is in attest's registry (OS-11 (2/2),
 * ADR-0041): each DSSE type and tag in DST_REGISTRY, each format id in FORMAT_REGISTRY, owned by this package. Read
 * from the source itself, so a name added to any file and not registered fails here.
 */
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isRegisteredDst, isRegisteredFormat, lookupFormat } from "@kashscript/attest/dst";
import * as F from "../src/format.ts";

const SRC = join(import.meta.dir, "..", "src");
const SEAT = "oreoasis → @kashscript/seat";

/** Every string in the source shaped like a format id, a DSSE type, a tag or a log's name. */
function namesIn(dir: string): Set<string> {
  const found = new Set<string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".ts"))) {
    const t = readFileSync(join(dir, f), "utf8");
    for (const m of t.matchAll(/"([a-z][a-z0-9-]*\/\d+)"/g)) found.add(m[1]!);
    for (const m of t.matchAll(/"(application\/vnd\.[^"]+)"/g)) found.add(m[1]!);
    for (const m of t.matchAll(/"([a-z][a-z0-9-]*-v\d+)\\n"/g)) found.add(`${m[1]!}\n`);
    for (const m of t.matchAll(/"(\/log\/[a-z-]+)"/g)) found.add(m[1]!);
  }
  return found;
}

describe("the seat's names, in attest's registry (OS-11 (2/2))", () => {
  const found = namesIn(SRC);

  test("the scan finds every name the device's format exports", () => {
    for (const name of [F.ENTRY_FORMAT, F.ENTRY_FORMAT_FIRST, F.ENTRY_PAYLOAD_TYPE, F.WORK_MANDATE_FORMAT, F.SIGN_IN_STATEMENT_FORMAT, F.REGISTER_STATEMENT_FORMAT, F.CHALLENGE_FORMAT, F.EVIDENCE_FORMAT, F.EVIDENCE_FORMAT_FIRST, F.PART_TAG, F.STATEMENT_TAG, F.SIGN_IN_STATEMENT_FORMAT_FIRST, F.REGISTER_STATEMENT_FORMAT_FIRST, F.CHALLENGE_FORMAT_FIRST, F.EXPORT_REQUEST_FORMAT, F.EXPORT_REQUEST_PAYLOAD_TYPE, F.SEAT_REQUEST_FORMAT, F.SEAT_REQUEST_PAYLOAD_TYPE, F.ROW_LEAF_TAG, F.HEAD_LEAF_TAG, F.LEDGER_LOG_SUFFIX]) {
      expect(found.has(name)).toBe(true);
    }
  });

  test("each DSSE type and tag is a registered DST, and each format id a registered format owned by this package", () => {
    for (const name of found) {
      if (name.startsWith("application/") || name.endsWith("\n")) expect({ name, dst: isRegisteredDst(name) }).toEqual({ name, dst: true });
      else expect({ name, format: isRegisteredFormat(name), owner: lookupFormat(name)?.owner }).toEqual({ name, format: true, owner: SEAT });
    }
  });

  test("the one form readers refuse is marked refused, and is held only to refuse it", () => {
    expect(lookupFormat(F.EVIDENCE_FORMAT_FIRST)?.refused).toBe(true);
    expect(lookupFormat(F.EVIDENCE_FORMAT)?.refused).toBeUndefined();
  });
});
