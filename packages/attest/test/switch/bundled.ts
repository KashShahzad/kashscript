/**
 * KS-B1 — building a file both ways and using what was built: the switch named as a host's release defines it
 * (`false`), and not named at all (`unset`). Each build is `bundle.ts`, in a process of its own. predicate's switch
 * test reads this file too.
 */
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const MODES = ["unset", "false"] as const;
export type Mode = (typeof MODES)[number];

/** A process of this same Bun, its output read whole. */
async function bun(args: readonly string[], cwd?: string): Promise<{ readonly status: number; readonly said: string }> {
  const p = Bun.spawn([process.execPath, ...args], { ...(cwd === undefined ? {} : { cwd }), stdout: "pipe", stderr: "pipe" });
  const [out, err, status] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { status, said: `${out}\n${err}` };
}

/** `entry` built one way into `<dir>/<mode>/<name>`; the built text and where it is. */
export async function build(entry: string, dir: string, name: string, mode: Mode): Promise<{ readonly file: string; readonly text: string }> {
  mkdirSync(join(dir, mode), { recursive: true });
  const file = join(dir, mode, name);
  const r = await bun([join(import.meta.dir, "bundle.ts"), entry, file, mode]);
  if (r.status !== 0) throw new Error(`the bundle of ${entry} was not built: ${r.said}`);
  return { file, text: readFileSync(file, "utf8") };
}

/**
 * A case test of another package, built one way and run: each case must reach the verdict and codes its file states,
 * so a run that passes whole both ways gave the same verdicts both ways. Its own words are that test's business.
 */
export async function runBuiltTest(entry: string, dir: string, mode: Mode): Promise<{ readonly status: number; readonly pass: number; readonly fail: number; readonly failed: readonly string[]; readonly text: string }> {
  const built = await build(entry, dir, "cases.test.js", mode);
  const r = await bun(["test", "--timeout", "120000"], join(dir, mode));
  const count = (word: string): number => Number(new RegExp(`^ *(\\d+) ${word}$`, "m").exec(r.said)?.[1] ?? Number.NaN);
  return { status: r.status, pass: count("pass"), fail: count("fail"), failed: r.said.split("\n").filter((l) => l.startsWith("(fail)")), text: built.text };
}
