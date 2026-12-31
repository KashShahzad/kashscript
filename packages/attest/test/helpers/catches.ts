/**
 * KS-B2's guard over a package's source: every `catch` there lets the runtime's own failure to make room through first
 * (`rethrowIfOutOfRoom`), or is one the package's test names, with its reason. So a `catch` written later cannot turn
 * *could not read* into *no* without a test that says so.
 *
 * KS-B3 asks the same of an algorithm the runtime does not have. WebCrypto says so of a promise, so each `catch` round
 * an `await` lets it through by name, or is one the test names with the reason why none reaches it. Both are kept here.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

/**
 * A source without its comments. They are found with TypeScript's own parser, between one word of the language and the
 * next: the sign that begins one may stand in a pattern, in a text or in another comment, and hides nothing there (KS-B3).
 */
function withoutComments(source: string, name: string): string {
  const file = ts.createSourceFile(name, source.replaceAll("\r\n", "\n"), ts.ScriptTarget.Latest, true);
  const kept: string[] = [];
  const look = (n: ts.Node): void => {
    if (ts.isJSDoc(n)) return;
    const parts = n.getChildren(file);
    if (parts.length > 0) return parts.forEach(look);
    const begins = n.getStart(file);
    kept.push(file.text.slice(n.pos, begins).replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, ""), file.text.slice(begins, n.end));
  };
  look(file);
  return kept.join("");
}

/** What stands first in each `catch` of a source that does not ask `rethrowIfOutOfRoom` of what it caught, or how it is written where this guard cannot read it. */
export function untoldIn(source: string, name = "source.ts"): readonly string[] {
  const code = withoutComments(source, name);
  const untold: string[] = [];
  let read = 0;
  const told = (caught: string | undefined, first: string): boolean => caught !== undefined && caught !== "" && first.startsWith(`rethrowIfOutOfRoom(${caught});`);
  for (const m of code.matchAll(/(?<!\.)\bcatch\b\s*(?:\(\s*(\w+)[^)]*\)\s*)?\{\s*([^\n]*)/g)) {
    read++;
    if (!told(m[1], m[2]!)) untold.push(m[2]!.trim());
  }
  for (const m of code.matchAll(/\.catch\(\s*(?:async\s*)?\(?\s*(\w*)[^)=]*\)?\s*=>\s*\{?\s*([^\n]*)/g)) {
    read++;
    if (!told(m[1], m[2]!)) untold.push(`.catch ${m[2]!.trim()}`);
  }
  const written = [...code.matchAll(/\bcatch\b\s*[({]/g)].length;
  if (written !== read) untold.push(`${written} written and ${read} read`);
  return untold;
}

/** The functions that ask a caught error whether the runtime has the algorithm at all, and let it through where it has not. */
const ASKS_OF_AN_ALGORITHM = /\b(?:isAlgorithmUnsupported|rethrowIfUnavailable|runtimesOwn)\(/;

/** Whether a block awaits anything itself: what a function made inside it awaits is that function's. */
function awaits(block: ts.Node): boolean {
  let found = false;
  const look = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return;
    if (ts.isAwaitExpression(n) || (ts.isForOfStatement(n) && n.awaitModifier !== undefined)) found = true;
    else ts.forEachChild(n, look);
  };
  look(block);
  return found;
}

/**
 * What stands first, after the ask for room, in each `catch` round an `await`, and in each handler given to a promise's
 * `catch`, that does not ask of an algorithm. Read with TypeScript's own parser, since which `try` awaits is a matter of
 * where it begins and ends.
 */
export function untoldOfAnAlgorithmIn(source: string, name = "source.ts"): readonly string[] {
  const file = ts.createSourceFile(name, source.replaceAll("\r\n", "\n"), ts.ScriptTarget.Latest, true);
  const untold: string[] = [];
  const first = (body: ts.Node): string => {
    if (!ts.isBlock(body)) return body.getText().split("\n")[0]!;
    const said = body.statements.find((s) => !/^rethrowIfOutOfRoom\(\w+\);$/.test(s.getText()));
    return said === undefined ? "nothing" : said.getText().split("\n")[0]!;
  };
  const look = (n: ts.Node): void => {
    if (ts.isTryStatement(n) && n.catchClause !== undefined && awaits(n.tryBlock) && !ASKS_OF_AN_ALGORITHM.test(n.catchClause.block.getText())) untold.push(first(n.catchClause.block));
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "catch" && n.arguments.length === 1) {
      const given = n.arguments[0]!;
      if (!ASKS_OF_AN_ALGORITHM.test(given.getText())) untold.push(`.catch ${first(ts.isArrowFunction(given) || ts.isFunctionExpression(given) ? given.body : given)}`);
    }
    ts.forEachChild(n, look);
  };
  look(file);
  return untold;
}

/** What a guard finds in every file under a folder: `<file>: <first line>`, and ` ×n` where a file has several alike. */
function under(src: string, inFile: (source: string, name: string) => readonly string[]): readonly string[] {
  const times = new Map<string, number>();
  for (const file of readdirSync(src, { recursive: true, encoding: "utf8" })) {
    if (!/\.tsx?$/.test(file) || /\.(?:test|d)\.tsx?$/.test(file)) continue;
    for (const first of inFile(readFileSync(join(src, file), "utf8"), file)) {
      const place = `${file.replaceAll("\\", "/")}: ${first}`;
      times.set(place, (times.get(place) ?? 0) + 1);
    }
  }
  return [...times].map(([place, n]) => (n === 1 ? place : `${place} ×${n}`)).sort();
}

export const untoldUnder = (src: string): readonly string[] => under(src, untoldIn);
export const untoldOfAnAlgorithmUnder = (src: string): readonly string[] => under(src, untoldOfAnAlgorithmIn);
