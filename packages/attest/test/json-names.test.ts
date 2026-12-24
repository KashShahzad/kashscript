/**
 * The names a JSON text gives twice (KS-A1b): the scan that lets a reader refuse one signed text that two parsers
 * could read as two records.
 */

import { describe, expect, test } from "bun:test";
import { namesTwice, repeatedNames, type JsonPath } from "../src/json-names";

const paths = (text: string): JsonPath[] => [...repeatedNames(text)];

/** A seeded generator, so a failure repeats. */
function seeded(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1_664_525) + 1_013_904_223) >>> 0;
    return s / 2 ** 32;
  };
}
const AWKWARD = ["", "exp", "a", "b", '"', "\\", '\\"', "{", "}", "[", "]", ",", ":", '{"a":1,"a":2}', "\n", "\u0000", "é", "اردو", "🌄", "__proto__", "constructor"];

function randomValue(rnd: () => number, depth: number): unknown {
  const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
  const kind = depth === 0 ? Math.floor(rnd() * 4) : Math.floor(rnd() * 6);
  if (kind === 0) return pick(AWKWARD);
  if (kind === 1) return Math.floor(rnd() * 1000) - 500;
  if (kind === 2) return rnd() < 0.5;
  if (kind === 3) return null;
  if (kind === 4) return Array.from({ length: Math.floor(rnd() * 4) }, () => randomValue(rnd, depth - 1));
  // Written by entries, so a member may be named __proto__.
  return Object.fromEntries(Array.from({ length: Math.floor(rnd() * 5) }, () => [pick(AWKWARD), randomValue(rnd, depth - 1)]));
}
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Where every object with a member sits in a value. */
function objectsIn(v: unknown, at: JsonPath = []): JsonPath[] {
  if (Array.isArray(v)) return v.flatMap((x, i) => objectsIn(x, [...at, i]));
  if (!isObject(v)) return [];
  return [...(Object.keys(v).length > 0 ? [at] : []), ...Object.entries(v).flatMap(([k, x]) => objectsIn(x, [...at, k]))];
}
const escaped = (name: string): string => `"${[...Array(name.length).keys()].map((i) => `\\u${name.charCodeAt(i).toString(16).padStart(4, "0")}`).join("")}"`;
/** The value as JSON, with one member of the object at `target` written again at that object's end. */
function writeTwice(v: unknown, target: JsonPath, name: string, spelt: string, at: JsonPath = []): string {
  if (Array.isArray(v)) return `[${v.map((x, i) => writeTwice(x, target, name, spelt, [...at, i])).join(" , ")}]`;
  if (!isObject(v)) return JSON.stringify(v);
  const members = Object.entries(v).map(([k, x]) => `${JSON.stringify(k)}: ${writeTwice(x, target, name, spelt, [...at, k])}`);
  const here = at.length === target.length && at.every((step, i) => step === target[i]);
  return `{ ${[...members, ...(here ? [`${spelt} :[1,{"x":2}]`] : [])].join(",\n")} }`;
}

describe("repeatedNames", () => {
  test("finds nothing in what JSON.stringify writes, however awkward its strings are (400 random values, compact and spaced)", () => {
    const rnd = seeded(20_261_224);
    for (let i = 0; i < 400; i++) {
      const v = randomValue(rnd, 5);
      for (const text of [JSON.stringify(v), JSON.stringify(v, null, 2)]) expect({ text, paths: paths(text) }).toEqual({ text, paths: [] });
    }
  });

  test("finds one member written twice, at its path, plain or escaped, wherever it is planted (300 random values)", () => {
    const rnd = seeded(7);
    for (let planted = 0; planted < 300; ) {
      const v = randomValue(rnd, 5);
      const objects = objectsIn(v);
      if (objects.length === 0) continue;
      const target = objects[Math.floor(rnd() * objects.length)]!;
      const object = target.reduce<unknown>((x, step) => (x as Record<string | number, unknown>)[step], v) as Record<string, unknown>;
      const names = Object.keys(object);
      const name = names[Math.floor(rnd() * names.length)]!;
      const text = writeTwice(v, target, name, rnd() < 0.5 ? JSON.stringify(name) : escaped(name));
      // JSON.parse takes it without a word, which is why the text is read.
      expect(() => JSON.parse(text)).not.toThrow();
      expect({ text, paths: paths(text) }).toEqual({ text, paths: [[...target, name]] });
      expect(namesTwice(text)).toBe(true);
      planted++;
    }
  });

  test("a name given three times is found twice; names in two objects, values, and text inside a string are not repeats", () => {
    expect(paths('{"a":1,"a":2,"a":3}')).toEqual([["a"], ["a"]]);
    expect(paths('[{"a":1},{"a":2,"b":{"a":3}},"a","a"]')).toEqual([]);
    expect(paths('{"a":"a","b":["a","a"],"c":"{\\"a\\":1,\\"a\\":2}"}')).toEqual([]);
    for (const text of ['"a"', "1", "null", "{}", "[]", '{"":{"":1}}']) expect({ text, paths: paths(text) }).toEqual({ text, paths: [] });
  });

  test("with the longest path wanted given, a repeat below it is passed over", () => {
    const text = '{"a":1,"a":{"b":[{"c":1,"c":2}],"b":2}}';
    expect(paths(text)).toEqual([["a"], ["a", "b", 0, "c"], ["a", "b"]]);
    expect([...repeatedNames(text, 2)]).toEqual([["a"], ["a", "b"]]);
    expect([...repeatedNames(text, 1)]).toEqual([["a"]]);
  });

  test("a text nested deeper than a call stack is read, not thrown at", () => {
    const deep = 200_000;
    const nested = (inner: string): string => `${"[".repeat(deep)}${inner}${"]".repeat(deep)}`;
    expect(namesTwice(nested('{"a":1}'))).toBe(false);
    expect(namesTwice(nested('{"a":1,"a":2}'))).toBe(true);
  });
});
