#!/usr/bin/env bun
/**
 * scripts/node-names.ts: the last step of an open package's build, after `tsc`.
 *
 *   bun ../../scripts/node-names.ts        in a package's folder, over its `dist/`
 *
 * The sources import each other as `./x`, which Bun and a bundler read and Node does not (`ERR_MODULE_NOT_FOUND`). `tsc`
 * writes an import as it stands, so the built files said `./x` too. This writes the file's full name in the built `.js`
 * and `.d.ts`: `./x.js`, or `./x/index.js` where `x` is a folder. Nothing else in a file is touched, and an import that
 * leads to no built file fails the build. `scripts/check-node.ts` loads what comes out in Node.
 */

import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import ts from "typescript";

/** Each module a file names, where it stands in the text: `import`, `export … from`, `import()`, and a type's `import()`. */
function namesIn(path: string, text: string): readonly ts.StringLiteralLike[] {
  const found: ts.StringLiteralLike[] = [];
  const visit = (node: ts.Node): void => {
    const name =
      ts.isImportDeclaration(node) || ts.isExportDeclaration(node) ? node.moduleSpecifier
      : ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword ? node.arguments[0]
      : ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) ? node.argument.literal
      : undefined;
    if (name !== undefined && ts.isStringLiteralLike(name)) found.push(name);
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true));
  return found;
}

/** The text with every relative import by its file's full name. */
export function withFullNames(path: string, text: string): string {
  const built = path.endsWith(".d.ts") ? ".d.ts" : ".js";
  let out = text;
  for (const name of [...namesIn(path, text)].reverse()) {
    if (!/^\.\.?(\/|$)/.test(name.text)) continue;
    const there = (file: string): boolean => existsSync(join(dirname(path), file));
    if (/\.(js|json)$/.test(name.text) && there(name.text.replace(/\.js$/, built))) continue;
    // `tsc` leaves a `.ts` in a `.d.ts` as it was written. `.`, `..` and a name that ends in a slash are folders.
    const bare = name.text.replace(/\.ts$/, "");
    const stem = bare.replace(/\/$/, "");
    const folder = stem !== bare || /(^|\/)\.\.?$/.test(stem);
    const full = !folder && there(stem + built) ? `${stem}.js` : there(`${stem}/index${built}`) ? `${stem}/index.js` : null;
    if (full === null) throw new Error(`${path}: "${name.text}" leads to no built file`);
    out = `${out.slice(0, name.getStart() + 1)}${full}${out.slice(name.getEnd() - 1)}`;
  }
  return out;
}

if (import.meta.main) {
  const dist = join(process.cwd(), "dist");
  let changed = 0;
  for (const file of readdirSync(dist, { recursive: true, encoding: "utf8" })) {
    if (!/\.(js|d\.ts)$/.test(file)) continue;
    const path = join(dist, file);
    const text = readFileSync(path, "utf8");
    const out = withFullNames(path, text);
    if (out === text) continue;
    writeFileSync(path, out);
    changed++;
  }
  console.log(`✓ ${changed} built files name what they import in full`);
}
