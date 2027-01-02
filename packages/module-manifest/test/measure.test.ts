/**
 * measure.test.ts: a measure, which may be in degrees (RW-46). A fridge is written as it is, in tenths and below nought,
 * and read as strictly as a quantity; a quantity stays what it was, and its sums with it.
 */
import { describe, expect, test } from "bun:test";

import { fixtureWords, HOUSE_SAMPLE } from "../fixtures/index.ts";
import { checkCondition, evaluateCondition, FIELD_TYPES, FIELD_TYPES_3, INPUT_TYPES, INPUT_TYPES_3, lintManifest, type Manifest, MANIFEST_FORMAT, MANIFEST_FORMATS, MEASURE_UNITS, measureProblem, NONE_IN_FORCE, QUANTITY_UNITS, readManifest, staticTypeOf, toFeel } from "../src/index.ts";

const problemsOf = (m: unknown): readonly string[] => {
  const r = readManifest(m, MANIFEST_FORMATS);
  return r.ok ? [] : r.problems;
};
/** A house where a room's warmth is read, in the format named. */
const house = (format: string): any => {
  const m = structuredClone(HOUSE_SAMPLE) as any;
  m.format = format;
  m.acts["room.define"].inputs.warmth = { type: "measure", optional: true };
  m.objects.room.fields.warmth = { type: "measure" };
  return m;
};

describe("a measure's value", () => {
  test("in degrees: tenths, and below nought", () => {
    for (const unit of ["C", "F"]) for (const value of [3.5, 0, -18, -18.5, 0.1, 0.3, 1.1, 37.7, 1300, -0.1]) expect([value, unit, measureProblem({ value, unit })]).toEqual([value, unit, null]);
  });
  test("no finer than a tenth, no colder than can be, and a number a record can hold", () => {
    for (const unit of ["C", "F"]) for (const value of [3.55, 0.05, 1e-7, 0.1 + 0.2, 1.7000000000000002, -500, 1e10, -0, Number.NaN, Infinity, -Infinity]) expect([value, unit, measureProblem({ value, unit })]).toEqual([value, unit, expect.any(String)]);
    expect([-273.1, -273.2].map((value) => measureProblem({ value, unit: "C" }) === null)).toEqual([true, false]);
    expect([-459.6, -459.7].map((value) => measureProblem({ value, unit: "F" }) === null)).toEqual([true, false]);
  });
  test("in the eight units it is held as a quantity is: whole, and not below nought", () => {
    for (const unit of QUANTITY_UNITS) expect([unit, ...[0, 1, 1_000_000_000, 0.5, -1, -0, 1_000_000_001].map((value) => measureProblem({ value, unit }) === null)]).toEqual([unit, true, true, true, false, false, false, false]);
  });
  test("its shape is strict: two members, a number and a unit that is one of the ten, and nothing read as something else", () => {
    for (const v of [null, undefined, 3.5, "3.5 C", [3.5, "C"], {}, { value: 3.5 }, { unit: "C" }, { value: "3.5", unit: "C" }, { value: 3.5, unit: "c" }, { value: 3.5, unit: "°C" }, { value: 3.5, unit: "K" }, { value: 3.5, unit: "C", by: "Ali" }, { value: 3.5, unit: ["C"] }, { value: 3.5, unit: "toString" }]) {
      expect([v, measureProblem(v)]).toEqual([v, expect.any(String)]);
      expect(measureProblem(v)).not.toBe("");
    }
  });
});

describe("what a manifest may say of it", () => {
  test("the second format has the type, and the first and its lists are what they were", () => {
    expect([...MEASURE_UNITS] as string[]).toEqual([...QUANTITY_UNITS, "C", "F"]);
    expect([...QUANTITY_UNITS] as string[]).toEqual(["piece", "box", "pack", "kg", "g", "litre", "ml", "metre"]);
    expect([...FIELD_TYPES_3] as string[]).toEqual([...FIELD_TYPES, "measure"]);
    expect([...INPUT_TYPES_3] as string[]).toEqual([...INPUT_TYPES, "measure"]);
    expect([FIELD_TYPES.length, INPUT_TYPES.length]).toEqual([24, 28]);
  });
  test("a /3 house reads and lints with it", () => {
    const m = house("module-manifest/3");
    expect(problemsOf(m)).toEqual([]);
    expect(lintManifest(m as Manifest, { words: fixtureWords(m), inForce: NONE_IN_FORCE })).toEqual([]);
  });
  test("a /2 document is told which format has it, at the input and at the field", () => {
    const found = problemsOf(house(MANIFEST_FORMAT)).filter((p) => p.includes("measure"));
    expect(found).toEqual([
      "acts.room.define.inputs.warmth: a measure is in module-manifest/3 alone, and this document says it is module-manifest/2",
      "objects.room.fields.warmth: a measure is in module-manifest/3 alone, and this document says it is module-manifest/2",
    ].sort((a, b) => found.indexOf(a) - found.indexOf(b)));
  });
  test("a word that is no type is refused with the list this format has", () => {
    const m = house("module-manifest/3");
    m.acts["room.define"].inputs.warmth = { type: "temperature" };
    expect(problemsOf(m)[0]).toMatch(/^acts\.room\.define\.inputs\.warmth: an input's type is one of .*quantity.*, measure$/);
  });
});

describe("a condition reads it as it reads a quantity", () => {
  const types = { value: staticTypeOf("measure"), most: staticTypeOf("measure") };
  const over = "value.unit = most.unit and value.value > most.value";
  const read = (value: unknown, most: unknown) => evaluateCondition(over, { value: toFeel({ type: "measure" }, value), most: toFeel({ type: "measure" }, most) });
  test("exactly, in tenths and below nought", () => {
    expect(checkCondition(over, types).problems).toEqual([]);
    expect(read({ value: 8.1, unit: "C" }, { value: 8, unit: "C" })).toBe(true);
    expect(read({ value: 8, unit: "C" }, { value: 8, unit: "C" })).toBe(false);
    expect(read({ value: -17.9, unit: "C" }, { value: -18, unit: "C" })).toBe(true);
    expect(read({ value: -18.1, unit: "C" }, { value: -18, unit: "C" })).toBe(false);
    expect(read({ value: 46, unit: "F" }, { value: 8, unit: "C" })).toBe(false);
  });
  test("and past its two members, or as a number, it says nothing", () => {
    expect(checkCondition("value.degrees > 5", types).ok).toBe(false);
    expect(evaluateCondition("value > 5", { value: toFeel({ type: "measure" }, { value: 8, unit: "C" }) })).toBeNull();
  });
});
