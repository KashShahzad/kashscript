/**
 * bundle.test.ts — the seat package is the device's half alone (OS-11 (1/2), 4 of 4; ruled 2026-12-01; this repository's
 * own since OS-11 (2/2), ADR-0041): no manifest, no cartridge and no act's name in it.
 *
 * Read from the bundle itself, never from a package.json: Bun's bundler builds the package for a browser, and every
 * module it loads is recorded. Each must be the package's own source, or attest's or identity-core's; none may be a
 * manifest, the manifest's package or anything under a cartridges folder; and the built text may hold no act's name of
 * any manifest this repository holds: the format's four samples and every valid manifest in its conformance cases. Each
 * is planted once, and must fail. A host that uses the package keeps its own copy of this test, reading the manifests in
 * force for it against the installed package.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { MONEY_SAMPLE, PEOPLE_SAMPLE, STOCK_SAMPLE, UPKEEP_SAMPLE } from "../../module-manifest/fixtures/index.ts";

const HERE = import.meta.dir;
const ENTRY = join(HERE, "..", "src", "index.ts");

/** One bundle, built in a process of its own (bundle-of.ts): Bun 1.2.5 on Windows panics on several builds in one. */
function bundleOf(entry: string): { readonly inputs: readonly string[]; readonly text: string } {
  const r = spawnSync(process.execPath, [join(HERE, "bundle-of.ts"), entry], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`the bundle of ${entry} was not built: ${r.stderr}`);
  return JSON.parse(r.stdout) as { inputs: string[]; text: string };
}

/** Every valid manifest in the format's conformance cases (specs/tck/module-manifest@2): read, signed and required ones. */
function manifestsOfTheCases(): Array<{ readonly acts?: Readonly<Record<string, unknown>> }> {
  type Held = { readonly acts?: Readonly<Record<string, unknown>> };
  const file = JSON.parse(readFileSync(join(HERE, "..", "..", "..", "specs", "tck", "module-manifest@2", "cases.json"), "utf8")) as {
    readonly cases: ReadonlyArray<{ readonly valid: boolean; readonly input: { readonly manifest?: Held; readonly envelope?: { readonly payload: string }; readonly others?: ReadonlyArray<{ readonly manifest: Held }> } }>;
  };
  return file.cases
    .filter((c) => c.valid)
    .flatMap((c) => [
      ...(c.input.others ?? []).map((o) => o.manifest),
      ...(c.input.manifest === undefined ? [] : [c.input.manifest]),
      ...(c.input.envelope === undefined ? [] : [JSON.parse(Buffer.from(c.input.envelope.payload, "base64").toString("utf8")) as Held]),
    ]);
}

/** The acts of every manifest this repository holds: the format's four samples, and the conformance cases' manifests. */
const ACTS: readonly string[] = [
  ...new Set([STOCK_SAMPLE, UPKEEP_SAMPLE, PEOPLE_SAMPLE, MONEY_SAMPLE, ...manifestsOfTheCases()].flatMap((m) => Object.keys(m.acts ?? {}))),
];

/** What the bundle may load: the package's own source and the two kernel packages it names. */
const ALLOWED_INPUTS: readonly RegExp[] = [/\/packages\/seat\/src\//, /\/packages\/attest\/src\//, /\/packages\/identity-core\/src\//, /\/node_modules\/@kashscript\/(attest|identity-core)\//];

const FORBIDDEN_INPUTS: ReadonlyArray<readonly [string, RegExp]> = [
  ["a manifest", /\.manifest(\.dsse)?\.json$|\.words\.[a-zA-Z-]+\.json$/],
  ["the manifest's package", /\/packages\/module-manifest\/|@kashscript\/module-manifest/],
  ["a cartridge", /\/cartridges\//],
];

function problemsOf(b: { readonly inputs: readonly string[]; readonly text: string }): string[] {
  const out: string[] = [];
  for (const input of b.inputs) {
    for (const [what, re] of FORBIDDEN_INPUTS) if (re.test(input)) out.push(`${what}: ${input}`);
    if (!ALLOWED_INPUTS.some((re) => re.test(input))) out.push(`not the package's own or the kernel's: ${input}`);
  }
  for (const act of ACTS) for (const q of ['"', "'", "`"]) if (b.text.includes(`${q}${act}${q}`)) out.push(`an act's name: ${act}`);
  return [...new Set(out)];
}

const planted: string[] = [];
function plant(name: string, source: string): string {
  const p = join(HERE, name);
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, source);
  planted.push(p);
  return p;
}
afterAll(() => {
  for (const p of planted) rmSync(p, { force: true });
  rmSync(join(HERE, "planted-cartridges"), { recursive: true, force: true });
});

describe("★ the seat package holds no manifest, no cartridge and no act's name, read from its bundle", () => {
  test("its bundle loads the package's own files, attest's and identity-core's, and nothing else", () => {
    const b = bundleOf(ENTRY);
    expect(ACTS.length).toBeGreaterThanOrEqual(8);
    expect(b.inputs.filter((i) => i.includes("/packages/seat/src/")).length).toBeGreaterThanOrEqual(12);
    expect(problemsOf(b)).toEqual([]);
  });

  describe("it bites: each planted import fails it", () => {
    test("a manifest's file", () => {
      plant("planted.manifest.json", JSON.stringify({ acts: { "planted.act": {} } }));
      const b = bundleOf(plant("planted-manifest.ts", `export * from "../src/index.ts";\nimport m from "./planted.manifest.json";\nexport const planted = m;\n`));
      expect(problemsOf(b).some((p) => p.startsWith("a manifest"))).toBe(true);
    });
    test("the manifest's package", () => {
      const b = bundleOf(plant("planted-package.ts", `export * from "../src/index.ts";\nexport { NONE_IN_FORCE } from "@kashscript/module-manifest";\n`));
      expect(problemsOf(b).some((p) => p.startsWith("the manifest's package"))).toBe(true);
    });
    test("a cartridge", () => {
      plant("planted-cartridges/cartridges/planted.ts", `export const CARTRIDGE = 1;\n`);
      const b = bundleOf(plant("planted-cartridge.ts", `export * from "../src/index.ts";\nexport { CARTRIDGE } from "./planted-cartridges/cartridges/planted.ts";\n`));
      expect(problemsOf(b).some((p) => p.startsWith("a cartridge"))).toBe(true);
    });
    test("another package of ours", () => {
      const b = bundleOf(plant("planted-other.ts", `export * from "../src/index.ts";\nexport { FeelContext } from "@kashscript/predicate/feel";\n`));
      expect(problemsOf(b).some((p) => p.startsWith("not the package's own or the kernel's") && p.includes("/packages/predicate/"))).toBe(true);
    });
    test("an act's name", () => {
      const act = ACTS[0]!;
      const b = bundleOf(plant("planted-act.ts", `export * from "../src/index.ts";\nexport const ACT = ${JSON.stringify(act)};\n`));
      expect(problemsOf(b)).toContain(`an act's name: ${act}`);
    });
  });
});
