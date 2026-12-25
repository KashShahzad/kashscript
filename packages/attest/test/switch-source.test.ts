/**
 * KS-B1 — the both-ways test (`switch.test.ts`) holds only the branches a conformance case reaches: a behaviour moved
 * under the switch on any other branch passes it. This guard holds the rest, by reading every file of `src/`.
 */
import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { readSource, readSwitches } from "./switch/guard";

test("every KASH_DIAG in src is the declaration, or the one pattern choosing between a sentence and nothing", () => {
  const read = readSource(join(import.meta.dir, "..", "src"));
  expect(read.faults).toEqual([]);
  // It read the source it means to.
  expect(read.files).toBeGreaterThan(30);
  expect(read.switches).toBeGreaterThan(200);
});

describe("the guard bites", () => {
  const S = '(typeof KASH_DIAG === "undefined") || KASH_DIAG';
  const read = (code: string) => readSwitches(`declare const KASH_DIAG: boolean | undefined;\n${code}\n`, "x.ts");
  const taken = (code: string) => expect(read(code)).toEqual({ switches: 1, faults: [] });
  const refused = (code: string) => expect({ code, faults: read(code).faults.length > 0 }).toEqual({ code, faults: true });

  test("a sentence handed to a call, held in a member, or held in a const that is only handed on", () => {
    taken(`throw new Error(${S} ? (\`a ) bracket (\${join(")", '(')}) in it\`) : "");`);
    taken(`add({ code: "SHAPE", message: ${S} ? (x === ")" ? "one" : \`two \${x}\`) : "" });`);
    taken(`function f(add: Add) {\n  const why = ${S} ? ("x" + "y") : "";\n  add(\`\${why}!\`);\n}`);
    taken(`const why = (e: unknown): string => (e instanceof Error ? e.message : ${S} ? ("x") : "");\nadd(\`\${why(1)}\`);`);
  });

  test("the switch in a condition, joined to one, or with another other side", () => {
    refused(`if (((typeof KASH_DIAG === "undefined") || KASH_DIAG) && !same(a, b)) problems.push("x");`);
    refused(`if (a !== b && (${S})) problems.push("x");`);
    refused(`if (${S}) check();`);
    refused(`const code = ${S} ? "A" : "B";`);
    refused(`add(${S} ? ("x") : "y");`);
    refused(`add(${S} ? (true) : "");`);
    refused(`add(${S} ? (other) : "");`);
    refused(`add(KASH_DIAG ? ("x") : "");`);
    refused(`add(typeof KASH_DIAG === "undefined" ? ("x") : "");`);
    refused(`const KASH_DIAG = true;`);
  });

  test("a sentence whose value decides something", () => {
    refused(`if (${S} ? ("x") : "") check();`);
    refused(`add((${S} ? ("x") : "") && check());`);
    refused(`add((${S} ? ("x") : "") === given);`);
    refused(`add((${S} ? ("x") : "") ? 1 : 2);`);
    refused(`function f() {\n  const why = ${S} ? ("x") : "";\n  if (why) check();\n}`);
    refused(`function f() {\n  return ${S} ? ("x") : "";\n}`);
    refused(`const why = (): string => (${S} ? ("x") : "");\nif (why()) check();`);
  });

  test("a fault is named by its file and line", () => {
    expect(read(`const a = 1;\nif (KASH_DIAG) check();`).faults).toEqual(["x.ts:3 KASH_DIAG is used outside the one pattern"]);
  });
});
