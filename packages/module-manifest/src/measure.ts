/**
 * A measure's value, read strictly (RW-46; specs/module-manifest.md §13.8). A manifest declares that a field or an input
 * is a measure, and carries no value. The host that takes one reads it here, so that two hosts take the same.
 */

import { MEASURE_UNITS, type MeasureUnit } from "./format.ts";

/** What a field or an input of type `measure` holds. */
export interface Measure {
  readonly value: number;
  readonly unit: MeasureUnit;
}

/** The most a value may be: what a quantity's may be. */
const MOST = 1_000_000_000;
/** As cold as a thing can be, in each of the two. */
const COLDEST: Readonly<Record<string, number>> = { C: -273.15, F: -459.67 };

/**
 * What is wrong with a value of type `measure`, in one sentence; null where nothing is. It is `{ value, unit }` and no
 * other member. In degrees the value has tenths at the most and may be below nought. In any other unit it is whole and
 * not below nought, as a quantity is. Nothing is rounded, and no text is read as a number.
 */
export function measureProblem(v: unknown): string | null {
  if (typeof v !== "object" || v === null || Array.isArray(v) || Object.keys(v).sort().join() !== "unit,value") return "a measure is { value, unit }";
  const { value, unit } = v as { readonly value: unknown; readonly unit: unknown };
  if (typeof unit !== "string" || !(MEASURE_UNITS as readonly string[]).includes(unit)) return `a measure's unit is one of ${MEASURE_UNITS.join(", ")}`;
  const coldest = unit === "C" || unit === "F" ? COLDEST[unit]! : null;
  if (typeof value !== "number" || !Number.isFinite(value) || Object.is(value, -0) || value > MOST) return `a measure's value is a number, ${MOST} at the most`;
  if (coldest === null) return Number.isInteger(value) && value >= 0 ? null : `in ${unit}, a measure's value is a whole number, not below nought`;
  // A tenth is no binary number: what is asked is that the value is the nearest there is to some number of tenths.
  return Math.round(value * 10) / 10 === value && value >= coldest ? null : `in degrees, a measure's value has tenths at the most, and is not below ${coldest}`;
}
