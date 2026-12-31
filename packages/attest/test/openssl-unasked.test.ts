/**
 * KS-B3: a token's signature that `openssl` never judged is not one that does not verify.
 *
 * The check answered `false` where the program could not be started, or said nothing of the signature. So a caller that
 * keeps a token only when it verifies (`kash log witness --tsa-root`) said *does not verify* of a good one. Now the check
 * throws, and a witness's verdict that rests on it stays `unchecked`, as it always was for a check that throws.
 */

import { afterAll, beforeAll, describe, expect, it, mock } from "bun:test";
import * as programs from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { opensslAvailable, opensslRfc3161Check } from "../src/bin/openssl";
import { readRfc3161Token } from "../src/witness/rfc3161";

/** As this machine has them, before a test takes one away: a mocked module changes what was imported of it too. */
const real = { ...programs };
const { spawnSync } = real;

let dir = "";
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "attest-openssl-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** What the check says in a process that finds its programs in this folder alone, or where this one does. */
function asked(path: string | null): unknown {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => path === null || name.toLowerCase() !== "path"));
  const r = spawnSync(process.execPath, [join(import.meta.dir, "helpers", "ask-openssl.ts")], { encoding: "utf8", env: path === null ? env : { ...env, PATH: path } });
  return JSON.parse(r.stdout);
}

describe("a time-stamp token's signature", () => {
  it("where there is no memory to start openssl for a moment: that comes through as itself, and openssl is not said to be missing", async () => {
    const V = join(import.meta.dir, "vectors", "log");
    const tsr = new Uint8Array(readFileSync(join(V, "original", "witness", "4.tsr")));
    const { digestHex } = await readRfc3161Token(tsr);
    const refusal = Object.assign(new Error("spawnSync openssl ENOMEM"), { code: "ENOMEM" });
    mock.module("node:child_process", () => ({ ...real, spawnSync: () => ({ error: refusal, status: null, signal: null, stdout: null, stderr: null }) }));
    const said = async (call: () => unknown) => Promise.resolve().then(call).catch((e: unknown) => e);
    try {
      expect(await said(() => opensslAvailable())).toBe(refusal);
      expect(await said(() => opensslRfc3161Check(join(V, "sample-tsa-root.crt")).check(tsr, digestHex))).toBe(refusal);
    } finally {
      mock.module("node:child_process", () => real);
    }
  });

  it("where openssl is not there: it was not judged, which is no verdict", () => {
    const none = "openssl could not be started";
    expect(asked(join(dir, "nothing"))).toEqual({ there: false, answer: none, another: none, state: "unchecked" });
  });

  it("where what stands in its name says nothing of a signature: the same", () => {
    const bin = join(dir, "bin");
    mkdirSync(bin);
    if (process.platform === "win32") copyFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "where.exe"), join(bin, "openssl.exe"));
    else writeFileSync(join(bin, "openssl"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    const none = "openssl gave no verdict";
    expect(asked(bin)).toEqual({ there: false, answer: none, another: none, state: "unchecked" });
  });

  it.skipIf(!opensslAvailable())("where it is there: judged, as before, and one over another digest does not verify", () => {
    expect(asked(null)).toEqual({ there: true, answer: true, another: false, state: "final" });
  });
});
