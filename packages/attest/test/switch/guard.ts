/**
 * KS-B1 — reads source and names every `KASH_DIAG` that is neither the one declaration line nor part of the one
 * pattern, `(typeof KASH_DIAG === "undefined") || KASH_DIAG ? (<a sentence>) : ""`, its value taken as text. The file
 * is read with TypeScript's own parser, so a bracket inside a string or a template closes nothing. Every mention
 * counts, a comment's and a string's included. predicate's guard reads this file too.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";

const DECLARATION = "declare const KASH_DIAG: boolean | undefined;";
const CONDITION = '(typeof KASH_DIAG === "undefined") || KASH_DIAG';

export interface Read {
  /** How many switches follow the pattern. */
  readonly switches: number;
  /** `file:line why`, one for each line that does not. */
  readonly faults: readonly string[];
}

/** A string, a template, or such things joined or chosen between: nothing that could be a verdict. */
function isSentence(e: ts.Expression): boolean {
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isTemplateExpression(e)) return true;
  if (ts.isParenthesizedExpression(e)) return isSentence(e.expression);
  if (ts.isBinaryExpression(e)) return e.operatorToken.kind === ts.SyntaxKind.PlusToken && isSentence(e.left) && isSentence(e.right);
  return ts.isConditionalExpression(e) && isSentence(e.whenTrue) && isSentence(e.whenFalse);
}

/**
 * Why a sentence's value is not only taken as text where it stands, or null when it is: it is handed to a call, held in
 * a member or a list, or held in a `const` (or given by one's arrow) whose every use is again one of these.
 */
function notTakenAsText(node: ts.Expression, seen: Set<ts.Node>): string | null {
  let at: ts.Node = node;
  for (;;) {
    const up: ts.Node = at.parent;
    const builds =
      ts.isParenthesizedExpression(up) ||
      (ts.isConditionalExpression(up) && up.condition !== at) ||
      (ts.isBinaryExpression(up) && up.operatorToken.kind === ts.SyntaxKind.PlusToken) ||
      ts.isTemplateSpan(up) ||
      ts.isTemplateExpression(up);
    if (!builds) break;
    at = up;
  }
  const up = at.parent;
  if ((ts.isCallExpression(up) || ts.isNewExpression(up)) && up.arguments?.includes(at as ts.Expression)) return null;
  if (ts.isPropertyAssignment(up) && up.initializer === at) return null;
  if (ts.isShorthandPropertyAssignment(up) || ts.isArrayLiteralExpression(up)) return null;
  if (ts.isVariableDeclaration(up) && up.initializer === at) return usedAsText(up, false, seen);
  if (ts.isArrowFunction(up) && up.body === at && ts.isVariableDeclaration(up.parent)) return usedAsText(up.parent, true, seen);
  return `its value is used by ${ts.SyntaxKind[up.kind]}, not taken as text`;
}

/** Every use of a `const` that holds a sentence (or, `called`, gives one), in the block or file that declares it. */
function usedAsText(held: ts.VariableDeclaration, called: boolean, seen: Set<ts.Node>): string | null {
  if (seen.has(held)) return null;
  seen.add(held);
  if (!ts.isIdentifier(held.name) || !ts.isVariableDeclarationList(held.parent) || (held.parent.flags & ts.NodeFlags.Const) === 0) return "a sentence is held by something other than one named const";
  const statement = held.parent.parent;
  if (ts.getCombinedModifierFlags(held) & ts.ModifierFlags.Export) return "a sentence is exported, so its uses cannot be read here";
  const name = held.name.text;
  let why: string | null = null;
  const visit = (n: ts.Node): void => {
    if (why !== null) return;
    if (ts.isIdentifier(n) && n.text === name && n !== held.name) {
      const up = n.parent;
      const isAName = (ts.isPropertyAccessExpression(up) && up.name === n) || (ts.isPropertyAssignment(up) && up.name === n) || ((ts.isParameter(up) || ts.isPropertySignature(up)) && up.name === n);
      if (!isAName) {
        if (!called) why = notTakenAsText(n, seen);
        else why = ts.isCallExpression(up) && up.expression === n ? notTakenAsText(up, seen) : "a function that gives a sentence is used other than by calling it";
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(statement.parent);
  return why;
}

export function readSwitches(text: string, file: string): Read {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const lineOf = (offset: number): number => source.getLineAndCharacterOfPosition(offset).line + 1;
  const faults = new Map<number, string>();
  const fault = (offset: number, why: string): void => {
    if (!faults.has(lineOf(offset))) faults.set(lineOf(offset), why);
  };
  const mentions = [...text.matchAll(/KASH_DIAG/g)].map((m) => m.index);
  const accounted = new Set<number>();
  const account = (from: number, to: number): void => {
    for (const i of mentions) if (i >= from && i < to) accounted.add(i);
  };
  let declarations = 0;
  let switches = 0;

  const visit = (node: ts.Node): void => {
    if (ts.isVariableStatement(node) && node.getText(source) === DECLARATION) {
      declarations += 1;
      if (declarations > 1) fault(node.getStart(source), "the switch is declared twice");
      account(node.getStart(source), node.getEnd());
    }
    if (ts.isConditionalExpression(node) && node.condition.getText(source) === CONDITION) {
      const at = node.getStart(source);
      const sentence = node.whenTrue;
      if (node.whenFalse.getText(source) !== '""') fault(at, 'the other side of the switch is not ""');
      else if (!ts.isParenthesizedExpression(sentence) || !isSentence(sentence.expression)) fault(at, "what the switch keeps is not a sentence in brackets");
      else {
        const why = notTakenAsText(node, new Set());
        if (why === null) switches += 1;
        else fault(at, why);
      }
      account(node.condition.getStart(source), node.condition.getEnd());
    }
    ts.forEachChild(node, visit);
  };
  visit(source);

  for (const i of mentions) if (!accounted.has(i)) fault(i, "KASH_DIAG is used outside the one pattern");
  return { switches, faults: [...faults].sort(([a], [b]) => a - b).map(([line, why]) => `${file}:${line} ${why}`) };
}

/** Every `.ts` file under `src`, read; file names are relative to it. */
export function readSource(src: string): Read & { readonly files: number } {
  const files = (readdirSync(src, { recursive: true }) as string[]).filter((name) => name.endsWith(".ts")).map((name) => name.split("\\").join("/")).sort();
  const reads = files.map((name) => readSwitches(readFileSync(join(src, name), "utf8"), `${relative(join(src, ".."), src).split("\\").join("/")}/${name}`));
  return { files: files.length, switches: reads.reduce((n, r) => n + r.switches, 0), faults: reads.flatMap((r) => r.faults) };
}
