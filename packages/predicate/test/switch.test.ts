/**
 * KS-B1 — a release that defines `KASH_DIAG` false gives the same verdicts as one that does not (ADR-0043, point 4).
 *
 * predicate's rule cases, its conditions' cases and the decision's shape are run through a bundle built each way, with
 * their whole answers kept: every verdict, code and report field must be equal; only a developer's sentence may go. The
 * manifest's cases, whose conditions this package reads, run through the manifest's own case test built each way, which
 * holds each to its stated verdict. attest's cases and the seat's are attest's switch test's, which also holds that no
 * folder of cases is left out.
 */
import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build, MODES, type Mode, runBuiltTest } from "../../attest/test/switch/bundled";
import { differences, onlyASentence } from "../../attest/test/switch/compare";

const HERE = import.meta.dir;
const SPECS = join(HERE, "..", "..", "..", "specs");
const DIR = mkdtempSync(join(tmpdir(), "ks-b1-predicate-"));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));
const LONG = 600_000;

const cases = (path: string): readonly unknown[] => (JSON.parse(readFileSync(path, "utf8")) as { readonly cases: readonly unknown[] }).cases;

async function answersBuilt(mode: Mode): Promise<{ readonly text: string; readonly answers: Record<string, unknown> }> {
  const built = await build(join(HERE, "switch", "run.ts"), DIR, "run.js", mode);
  const module = (await import(pathToFileURL(built.file).href)) as { run(specs: string): Promise<Record<string, unknown>> };
  return { text: built.text, answers: await module.run(SPECS) };
}

test("predicate's cases give the same verdicts, codes and report fields built both ways", async () => {
  const [unset, off] = [await answersBuilt("unset"), await answersBuilt("false")];
  const expected = [join(SPECS, "tck", "rule@1"), join(SPECS, "attestation", "tck", "kash.decision@1.2.0"), join(HERE, "tck")].reduce((n, dir) => n + cases(join(dir, "cases.json")).length, 0);
  expect(Object.keys(unset.answers).length).toBe(expected);
  expect(Object.keys(off.answers)).toEqual(Object.keys(unset.answers));

  const found = differences(unset.answers, off.answers);
  expect(found.filter((d) => !onlyASentence(d))).toEqual([]);
  // The switch took: sentences did go, and the one build is the smaller.
  expect(found.length).toBeGreaterThan(0);
  expect(off.text.length).toBeLessThan(unset.text.length);
}, LONG);

test("the manifest's cases, whose conditions this package reads, reach their stated verdicts built both ways", async () => {
  const entry = join(HERE, "..", "..", "module-manifest", "test", "tck.test.ts");
  const [unset, off] = await Promise.all(MODES.map((mode) => runBuiltTest(entry, DIR, mode)));
  for (const run of [unset!, off!]) expect({ status: run.status, fail: run.fail, failed: run.failed }).toEqual({ status: 0, fail: 0, failed: [] });
  expect(off!.pass).toBe(unset!.pass);
  expect(off!.pass).toBeGreaterThanOrEqual(["module-manifest@2", "module-manifest@3"].reduce((n, folder) => n + cases(join(SPECS, "tck", folder, "cases.json")).length, 0));
  expect(off!.text.length).toBeLessThan(unset!.text.length);
}, LONG);
