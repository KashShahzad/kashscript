/**
 * What a bundle carries (BUD-2). A page that reads a checkpoint does not carry
 * the DST registry, and `package.json`'s `sideEffects` says what is true: only
 * the command line's entry does anything on being imported.
 */

import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import ts from "typescript";
import { decodeEnvelopePayload } from "../src/holder";

const root = join(import.meta.dir, "..");
const src = join(root, "src");

const sources = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const at = join(dir, name);
    return statSync(at).isDirectory() ? sources(at) : at.endsWith(".ts") ? [at] : [];
  });

/**
 * Bundles a page that imports `name` from one of the package's entries, and gives back the text. In a process of its
 * own: `Bun.build` inside the test runner crashes Bun 1.2.5 part-way through this suite.
 */
function bundle(entry: string, name: string): string {
  const dir = mkdtempSync(join(tmpdir(), "attest-shake-"));
  try {
    const page = join(dir, "page.ts");
    writeFileSync(page, `import { ${name} } from ${JSON.stringify(join(src, entry).replace(/\\/g, "/"))}; (globalThis as Record<string, unknown>).kept = ${name};\n`);
    const r = Bun.spawnSync([process.execPath, "build", page, "--target=browser"], { cwd: root });
    if (!r.success) throw new Error(r.stderr.toString());
    return r.stdout.toString();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("a page that reads a checkpoint", () => {
  test("carries the checkpoint reader and not the DST registry, the log's entry forms or the OpenTimestamps witness", () => {
    const text = bundle("log/index", "verifyCheckpoint");
    expect(text).toContain("kashscript-log-checkpoint/1");
    for (const absent of ["kash-record-v1", "module-manifest/2", "OpenTimestamps"]) expect(text).not.toContain(absent);
  });

  test("the registry still comes with a page that asks for it", () => {
    expect(bundle("dst", "isRegisteredDst")).toContain("kash-record-v1");
  });
});

/** Every module of this package that `from` reaches by its imports, types aside: what a bundler without `sideEffects` keeps. */
function reached(from: string, seen = new Set<string>()): Set<string> {
  const file = [`${from}.ts`, join(from, "index.ts"), from].find((f) => f.endsWith(".ts") && existsSync(f))!;
  if (seen.has(file)) return seen;
  seen.add(file);
  const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.ES2022, true);
  for (const st of sf.statements) {
    const spec = ts.isImportDeclaration(st) && !st.importClause?.isTypeOnly ? st.moduleSpecifier : ts.isExportDeclaration(st) && !st.isTypeOnly ? st.moduleSpecifier : undefined;
    if (spec && ts.isStringLiteral(spec) && spec.text.startsWith(".")) reached(join(dirname(file), spec.text), seen);
  }
  return seen;
}

test("the checkpoint reader imports neither the DST registry nor the trust list, by any path", () => {
  const files = [...reached(join(src, "log", "checkpoint.ts"))].map((f) => relative(src, f).replace(/\\/g, "/"));
  expect(files).toContain("envelope-payload.ts");
  expect(files).not.toContain("dst.ts");
  expect(files).not.toContain("holder/trust-list.ts");
});

describe("sideEffects", () => {
  const listed: string[] = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).sideEffects;

  test("names the command line's entry, as source and as published, and nothing else", () => {
    expect(listed).toEqual(["./src/bin/attest.ts", "./dist/bin/attest.js"]);
  });

  test("is true: no other module imports for effect or runs a statement at its top level", () => {
    const acting: string[] = [];
    for (const file of sources(src)) {
      const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.ES2022, true);
      for (const st of sf.statements) {
        const bare = ts.isImportDeclaration(st) && st.importClause === undefined;
        const runs = ts.isExpressionStatement(st) || ts.isIfStatement(st) || ts.isForStatement(st) || ts.isForOfStatement(st) || ts.isForInStatement(st) || ts.isWhileStatement(st) || ts.isDoStatement(st) || ts.isTryStatement(st) || ts.isBlock(st) || ts.isSwitchStatement(st) || ts.isThrowStatement(st);
        if (bare || runs) acting.push(relative(root, file).replace(/\\/g, "/"));
      }
    }
    expect([...new Set(acting)]).toEqual(["src/bin/attest.ts"]);
  });
});

test("decodeEnvelopePayload is still exported, and still never throws", () => {
  expect(decodeEnvelopePayload({ payload: btoa('{"a":1}') })).toEqual({ a: 1 });
  for (const bad of [null, [], "x", {}, { payload: 1 }, { payload: "!!" }, { payload: btoa("{") }]) expect(decodeEnvelopePayload(bad)).toBeNull();
});
