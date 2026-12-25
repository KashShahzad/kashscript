/**
 * KS-B1 — the both-ways test (`switch.test.ts`) holds only the branches a conformance case reaches: a behaviour moved
 * under the switch on any other branch passes it. This guard holds the rest, by reading every file of `src/`.
 *
 * The guard, and the proof that it bites, are attest's (`switch-source.test.ts` there).
 */
import { expect, test } from "bun:test";
import { join } from "node:path";
import { readSource } from "../../attest/test/switch/guard";

test("every KASH_DIAG in src is the declaration, or the one pattern choosing between a sentence and nothing", () => {
  const read = readSource(join(import.meta.dir, "..", "src"));
  expect(read.faults).toEqual([]);
  // It read the source it means to.
  expect(read.files).toBeGreaterThan(10);
  expect(read.switches).toBeGreaterThan(40);
});
