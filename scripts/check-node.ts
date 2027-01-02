#!/usr/bin/env bun
/**
 * scripts/check-node.ts: every open package loads in plain Node, as npm would hand it over.
 *
 *   bun scripts/check-node.ts              every package in scripts/trusted-publishing.json
 *   bun scripts/check-node.ts --built      the same, on the `dist/` that is there already
 *
 * It builds each package, packs it as the publish does, installs the packs by `npm install` in a new folder outside the
 * repository, and there runs `node -e "import(…)"` once for each name a package exports. A process each: which file is
 * loaded first differs by the name, and two files that import each other may load from one side and not from the other.
 *
 * Exit: 0 when every export loads or is on NOT_IN_NODE and fails as it says there; 1 otherwise.
 */

import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mutateAndPack } from "./publish-to-npmjs";

const ROOT = join(import.meta.dir, "..");
/** The exports that are no library for Node, and what each says there. */
const NOT_IN_NODE: Readonly<Record<string, string>> = {
  "@kashscript/identity-zkp/worker": "self is not defined", // a browser's worker
  "@kashscript/kash": "Usage: kash", // the command line itself: it loads, and prints its help
};

const slugs = (JSON.parse(readFileSync(join(ROOT, "scripts", "trusted-publishing.json"), "utf8")) as { moved: readonly string[] }).moved;
const built = process.argv.includes("--built");
const began = Date.now();
const since = (): string => `${Math.round((Date.now() - began) / 1000)} s`;

/** One program run to its end: its exit code, and what it said. */
const run = (program: string, args: readonly string[], cwd: string): Promise<{ readonly code: number | null; readonly said: string }> =>
  new Promise((done) => {
    const p = spawn(program, args, { cwd });
    let said = "";
    for (const out of [p.stdout, p.stderr]) out.on("data", (d: Buffer) => (said += d.toString()));
    p.on("close", (code) => done({ code, said }));
  });
/** Each of these, a few at a time. */
async function each<T>(items: readonly T[], atOnce: number, work: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: atOnce }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await work(item);
  }));
}

const folder = mkdtempSync(join(tmpdir(), "kash-node-"));
try {
  // A package's build reads the others' sources and never their `dist/`, so the order is free.
  if (!built) await each(slugs, 3, async (slug) => {
    const dir = join(ROOT, "packages", slug);
    rmSync(join(dir, "dist"), { recursive: true, force: true });
    const { code, said } = await run("bun", ["run", "build"], dir);
    if (code !== 0) throw new Error(`${slug} does not build:\n${said}`);
  });
  const dependencies: Record<string, string> = {};
  const exported: string[] = [];
  for (const slug of slugs) {
    const dir = join(ROOT, "packages", slug);
    const { tarball, packed } = mutateAndPack(dir);
    mkdirSync(join(folder, "packs"), { recursive: true });
    copyFileSync(join(dir, tarball), join(folder, "packs", tarball));
    rmSync(join(dir, tarball));
    dependencies[packed.name] = `file:./packs/${tarball}`;
    exported.push(...Object.keys(packed.exports ?? {}).map((name) => packed.name + name.slice(1)));
  }
  console.log(`${slugs.length} packages packed, ${since()}`);

  writeFileSync(join(folder, "package.json"), JSON.stringify({ private: true, dependencies }, null, 2));
  // On Windows npm is a script that only cmd runs. Its words are fixed, and no shell reads them anywhere else.
  const words = ["npm", "install", "--no-audit", "--no-fund", "--ignore-scripts"];
  const [program, ...rest] = process.platform === "win32" ? ["cmd.exe", "/d", "/c", ...words] : words;
  const install = spawnSync(program!, rest, { cwd: folder, encoding: "utf8" });
  if (install.status !== 0) throw new Error(`npm install:\n${install.stdout}${install.stderr}`);
  console.log(`installed in an empty folder, ${since()}`);

  let bad = 0;
  const answers = new Map<string, string | null>();
  await each(exported, 4, async (name) => {
    const { code, said } = await run("node", ["-e", `import(${JSON.stringify(name)}).then(() => process.exit(0), (e) => { console.error(e.code ?? e.name, e.message); process.exit(1); })`], folder);
    answers.set(name, code === 0 ? null : said.trim().split("\n")[0]!.slice(0, 240));
  });
  for (const name of exported) {
    const said = answers.get(name)!;
    const expected = NOT_IN_NODE[name];
    const ok = expected === undefined ? said === null : said !== null && said.includes(expected);
    if (!ok) bad++;
    console.log(`${ok ? "✓" : "✗"} ${name}${said === null ? "" : `   ${said}`}`);
  }
  console.log(`${exported.length - bad} of ${exported.length} exports as they should be, node ${spawnSync("node", ["--version"], { encoding: "utf8" }).stdout.trim()}, ${since()}`);
  process.exitCode = bad === 0 ? 0 : 1;
} finally {
  rmSync(folder, { recursive: true, force: true });
}
