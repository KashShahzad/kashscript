/**
 * KS-B1 — a release that defines `KASH_DIAG` false gives the same verdicts as one that does not (ADR-0043, point 4).
 *
 * Every conformance case the repository holds is run through a bundle built each way. attest's own cases keep their
 * whole answers, and every verdict, code and report field must be equal; only a developer's sentence may go, its code
 * kept. The seat's cases run through the seat's own case test, built each way, which holds each to its stated verdict
 * and codes. predicate's rule, condition and decision cases, and the manifest's, are predicate's switch test's.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build, MODES, type Mode, runBuiltTest } from "./switch/bundled";
import { CASE_FOLDERS, differences, onlyASentence } from "./switch/compare";

const HERE = import.meta.dir;
const SPECS = join(HERE, "..", "..", "..", "specs");
const DIR = mkdtempSync(join(tmpdir(), "ks-b1-attest-"));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));
const LONG = 600_000;

const caseFile = (folder: string, name = "cases.json"): { readonly cases: readonly unknown[]; readonly pairs?: readonly unknown[] } => JSON.parse(readFileSync(join(SPECS, folder, name), "utf8"));

async function answersBuilt(mode: Mode): Promise<{ readonly text: string; readonly answers: Record<string, unknown> }> {
  const built = await build(join(HERE, "switch", "run.ts"), DIR, "run.js", mode);
  const module = (await import(pathToFileURL(built.file).href)) as { run(specs: string): Promise<Record<string, unknown>> };
  return { text: built.text, answers: await module.run(SPECS) };
}

test("every folder of conformance cases is one this test or predicate's runs", () => {
  const held = ["tck", "attestation/tck"].flatMap((root) => readdirSync(join(SPECS, root)).map((name) => `${root}/${name}`));
  expect(held.filter((folder) => existsSync(join(SPECS, folder, "cases.json"))).sort()).toEqual(Object.keys(CASE_FOLDERS).sort());
});

test("attest's cases give the same verdicts, codes and report fields built both ways", async () => {
  const [unset, off] = [await answersBuilt("unset"), await answersBuilt("false")];
  // Each case the folders hold was answered: a pair of copies answers twice, and the signed declarations have a file of their own.
  const mine = Object.keys(CASE_FOLDERS).filter((folder) => CASE_FOLDERS[folder] === "attest" && folder !== "tck/seat@2");
  const expected = mine.reduce((n, folder) => n + caseFile(folder).cases.length + 2 * (caseFile(folder).pairs?.length ?? 0), 0) + caseFile("attestation/tck/decision.declared@1", "records.json").cases.length;
  expect(Object.keys(unset.answers).length).toBe(expected);
  expect(Object.keys(off.answers)).toEqual(Object.keys(unset.answers));

  const found = differences(unset.answers, off.answers);
  expect(found.filter((d) => !onlyASentence(d))).toEqual([]);
  // The switch took: sentences did go, and the one build is the smaller.
  expect(found.length).toBeGreaterThan(0);
  expect(off.text.length).toBeLessThan(unset.text.length);
}, LONG);

test("the seat's cases, which stand on attest, reach their stated verdicts built both ways", async () => {
  const entry = join(HERE, "..", "..", "seat", "test", "tck.test.ts");
  const [unset, off] = await Promise.all(MODES.map((mode) => runBuiltTest(entry, DIR, mode)));
  for (const run of [unset!, off!]) expect({ status: run.status, fail: run.fail, failed: run.failed }).toEqual({ status: 0, fail: 0, failed: [] });
  expect(off!.pass).toBe(unset!.pass);
  expect(off!.pass).toBeGreaterThanOrEqual(caseFile("tck/seat@2").cases.length);
  expect(off!.text.length).toBeLessThan(unset!.text.length);
}, LONG);

describe("the comparison bites", () => {
  const holds = (on: unknown, off: unknown): boolean => differences(on, off).every(onlyASentence);
  const fault = (message: string, code = "SHAPE", ok = false) => ({ ok, faults: [{ code, message }] });

  test("a sentence gone, with its code kept, is the one thing let through", () => {
    expect(holds(fault("[BAD_INPUT] the input is not an object"), fault("[BAD_INPUT] "))).toBe(true);
    expect(holds(fault("SEAT_SHAPE: a seat is an object"), fault("SEAT_SHAPE:"))).toBe(true);
    expect(holds(fault("the input is not an object"), fault(""))).toBe(true);
    expect(holds({ notes: ["the list does not decode: it is padded"] }, { notes: ["the list does not decode: "] })).toBe(true);
  });

  test("a changed verdict, code, field or number of fields, a code gone and a note cut elsewhere are each caught", () => {
    const on = fault("[BAD_INPUT] the input is not an object");
    expect(holds(on, fault("[BAD_INPUT] ", "SHAPE", true))).toBe(false);
    expect(holds(on, fault("[BAD_INPUT] ", "OUTCOME_FOR_KIND"))).toBe(false);
    expect(holds(on, fault(""))).toBe(false);
    expect(holds(on, fault("[BAD_INPUT] the input is not an array"))).toBe(false);
    expect(holds(on, { ...fault("[BAD_INPUT] "), more: 1 })).toBe(false);
    expect(holds(on, { ok: false, faults: [] })).toBe(false);
    expect(holds({ reason: "STATUS_LIST_UNDECODABLE" }, { reason: "STATUS_LIST" })).toBe(false);
    expect(holds({ notes: ["the list does not decode: it is padded"] }, { notes: ["the list does"] })).toBe(false);
  });
});
