/** `attest`, from its source, in a child process whose WebCrypto has not this algorithm (KS-B3): how it ended, and whether anything it printed called something a failure. */

import { spawnSync } from "node:child_process";
import { join } from "node:path";
import type { Lacking } from "./no-algorithm";

const PKG = join(import.meta.dir, "..", "..");

export interface Ended {
  readonly status: number | null;
  /** A line of either stream that reads as a verdict against the file. */
  readonly against: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

export function attestWithout(alg: Lacking, args: readonly string[]): Ended {
  const r = spawnSync(process.execPath, ["--preload", "./test/helpers/without.ts", "src/bin/attest.ts", ...args], { cwd: PKG, encoding: "utf8", env: { ...process.env, WITHOUT: alg } });
  const [stdout, stderr] = [r.stdout ?? "", r.stderr ?? ""];
  return { status: r.status, against: /FAIL|NOT |PENDING|TAMPER/.test(stdout + stderr), stdout, stderr };
}
