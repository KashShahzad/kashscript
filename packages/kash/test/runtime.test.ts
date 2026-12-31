/**
 * What this runtime cannot do is said of the runtime (KS-B3). A file that kash read in a moment without memory, or on a
 * runtime that has not the algorithm a signature needs, was not judged. So kash calls no good record, key, list or log
 * bad for it, says of no project that something is missing from it, and writes over nobody's file for it.
 *
 * Everything runs in this process, against stubs where a command would go online. Every key and record is a simulation
 * (d11).
 */

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, promises as fs, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { acceptCountersignRequest, assembleCountersignBundle, createCountersignRequest } from "@kashscript/identity-server";
import { buildCohortClaim, cohortSubject, sha256HexOf, type CountersignBundle, type FetchBytes } from "@kashscript/attest";
import { newLogSalt, saltedRecordHash } from "@kashscript/attest/log";

import { acceptanceBy, accepted, alsoSignedBy, bundleOf, party, requestBy, type Party } from "../../attest/test/helpers/acceptances";
import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { saidLacking, type Lacking } from "../../attest/test/helpers/no-algorithm";
import { refusing, untrueOf } from "../../attest/test/helpers/no-room";
import { readPendingRecord } from "../src/cohort";
import { runCountersign } from "../src/commands/countersign";
import { runLogAdd, runLogCheckpoint, runLogInit, runLogProof, runLogWitness } from "../src/commands/log";
import { planInstall } from "../src/inject/dependencies";
import { verifyBlueprint } from "../src/inject";
import { BLUEPRINTS } from "../src/inject/blueprints";
import { applyJsonPatches } from "../src/inject/transformer";
import { createKey, fileIO, listKeys, loadKey } from "../src/keystore/store";
import * as pack from "../src/pack";
import { safeWriteFile } from "../src/utils/backup";
import { readJsonFile } from "../src/utils/files";
import { PKG, removeDir, tempDir } from "./helpers";

const HOUR = 3_600;
const now = (): number => Math.floor(Date.now() / 1000);

/** Run a command with what it prints caught, and say what it printed, or throw what it threw. */
async function printed(run: () => Promise<void>): Promise<readonly string[]> {
  const said: string[] = [];
  const [out, err] = [process.stdout.write, process.stderr.write];
  process.stdout.write = ((chunk: unknown) => said.push(String(chunk)) > 0) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => said.push(String(chunk)) > 0) as typeof process.stderr.write;
  try {
    await run();
  } finally {
    process.stdout.write = out;
    process.stderr.write = err;
  }
  return said;
}

let root = "";
let ks = "";
let pending = "";
let link = "";
let log = "";
let attestation = "";
let project = "";

beforeAll(async () => {
  root = tempDir("runtime");
  ks = join(root, "keys");
  for (const name of ["station", "publisher", "teacher"]) await createKey(name, ks);
  const [station, teacher, learner] = [await loadKey("station", ks), await loadKey("teacher", ks), await party()];

  // A record its teacher's organisation signed, which waits for the station.
  const subject = cohortSubject(await claimBy(teacher.did, station.did, learner.did));
  const signingKey = { did: teacher.did, publicKey: teacher.publicKey, privateKey: teacher.privateKey, custody: "subject-generated" } as const;
  const { request, compactB64u } = await createCountersignRequest({ subject, requesterDid: teacher.did, requesterPrivateKey: teacher.privateKey, statement: "Countersign that the holder finished the cohort." });
  const byTeacher = await acceptCountersignRequest({ request, subject, signingKey });
  if (!byTeacher.ok) throw new Error(byTeacher.reason);
  pending = write("pending.json", assembleCountersignBundle({ subject: byTeacher.envelope, request, acceptances: [byTeacher.acceptance] }));
  link = compactB64u;

  // A log with one entry in its one signed head.
  log = join(root, "log");
  attestation = write("attestation.json", { v: 1, kind: "attestation", issuer: station.did, salted: await saltedRecordHash(newLogSalt(), "ab".repeat(32)), claimedAtUnix: now() + 60 });
  await printed(async () => {
    await runLogInit(log, { name: "runtime", keystore: ks });
    await runLogAdd(log, [attestation]);
    await runLogCheckpoint(log, { keystore: ks });
  });

  project = join(root, "project");
  await fs.mkdir(project);
  await fs.writeFile(join(project, "package.json"), JSON.stringify({ name: "sample-project", dependencies: { "@kashscript/whiffin": "^0.2.0" } }));
}, 120_000);
afterAll(() => removeDir(root));

function write(name: string, value: unknown): string {
  const path = join(root, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

async function claimBy(teacherOrgDid: string, stationDid: string, holderDid: string) {
  return buildCohortClaim({
    holderDid,
    teacherOrgDid,
    stationDid,
    syllabus: { id: `${teacherOrgDid}/syllabus/sample`, version: "1.0", hash: await sha256HexOf("sample syllabus (simulation)") },
    finishedAt: "2026-09-25T12:00:00.000Z",
    expiresAt: "2029-09-25T12:00:00.000Z",
  });
}

describe("a moment without memory", () => {
  it("says nothing of a good file: what it holds, or the runtime's own error", async () => {
    const pkg = join(project, "package.json");
    const lines = join(root, "attestations.jsonl");
    writeFileSync(lines, `${readFileSync(attestation, "utf8")}\n`);
    const nobody = { keystore: join(root, "no-keys") };
    expect(
      await untrueOf({
        "a JSON file": () => readJsonFile(pending, "the record"),
        "a record to countersign": () => readPendingRecord(readJsonFile(pending, "the record"), "the record").claim,
        // Both files are read before the key is looked for, and there is none: what is said of the files stands alone.
        "a carried link beside its record": () => printed(() => runCountersign({ link, record: pending, yes: true, ...nobody })),
        "one entry's proof": () => printed(() => runLogProof(log, "0")),
        "an entry the log holds": () => printed(() => runLogAdd(log, [attestation])),
        "the same entry as a line": () => printed(() => runLogAdd(log, [lines])),
        "what a product still needs": () => planInstall(pkg, [{ name: "@kashscript/whiffin", version: "^0.2.0" }, { name: "@kashscript/terms", version: "^0.1.0" }]),
        "whether a product is integrated": () => verifyBlueprint(BLUEPRINTS.whiffin, project),
        "a change to package.json": () => applyJsonPatches(pkg, [{ path: "private", value: true }], { dryRun: true }),
      }),
    ).toEqual({});
  });

  it("does not call a person's own key bad, in the list or at the moment it is to sign", async () => {
    expect(
      await untrueOf({
        "the keys in the keystore": () => listKeys(ks).map((k) => [k.name, k.did, k.problem]),
        "a key": async () => (await loadKey("station", ks)).did,
      }),
    ).toEqual({});
  });

  // By KS-B3's fresh read: the list of `catch`es at the end says this of one of them, and no test held it.
  it("does not say that a new key could not be written: its own error comes through, and nothing is left in the key's place", async () => {
    const [theirs, refusal, real] = [join(root, "late-keys"), new RangeError("Out of memory"), fileIO.writeSecret];
    let end: unknown = "it was made";
    fileIO.writeSecret = () => {
      throw refusal;
    };
    try {
      await createKey("late", theirs);
    } catch (e) {
      end = e;
    } finally {
      fileIO.writeSecret = real;
    }
    expect([end === refusal, listKeys(theirs)]).toEqual([true, []]);
    expect((await createKey("late", theirs)).name).toBe("late");
  });

  it("does not call a pack's file no JSON", async () => {
    // A folder with its first file alone: that one is read, and the next is missing.
    const dir = join(root, "pack");
    await fs.mkdir(dir);
    writeFileSync(join(dir, "pack.json"), "{}");
    const { said } = await refusing(0, () => pack.buildPack(dir));
    expect(said).toStartWith("threw KashCliError PACK_INVALID: pack.json");
    expect(await untrueOf({ "a pack": () => pack.buildPack(dir) })).toEqual({});
  });

  it("writes over nobody's file: where it could not tell whether one is there, it stops", async () => {
    const file = join(root, "theirs.txt");
    const real = fs.access;
    // The runtime's own words, and the operating system's code for the same.
    for (const refusal of [new RangeError("Out of memory"), Object.assign(new Error("ENOMEM: not enough memory, access"), { code: "ENOMEM", errno: -12, syscall: "access" })]) {
      writeFileSync(file, "theirs");
      fs.access = (() => Promise.reject(refusal)) as typeof fs.access;
      let end: unknown = "it was written";
      try {
        await safeWriteFile(file, "ours");
      } catch (e) {
        end = e;
      } finally {
        fs.access = real;
      }
      expect([readFileSync(file, "utf8"), end === refusal]).toEqual(["theirs", true]);
    }
  });
});

describe("an algorithm the runtime does not have", () => {
  it("does not call a person's own key one that does not check out", async () => {
    const { did } = await loadKey("station", ks);
    expect(await saidLacking("Ed25519", () => loadKey("station", ks))).toBe("ALG_UNAVAILABLE");
    expect(await saidLacking("P-256", async () => (await loadKey("station", ks)).did)).toBe(did);
  });

  it("says nothing of a log's head: no proof is written, and nothing is sent", async () => {
    const out = join(root, "proof.json");
    const asked: string[] = [];
    const network: FetchBytes = async (url) => {
      asked.push(url);
      return { ok: false, status: 503, bytes: async () => new Uint8Array(0) };
    };
    expect(await saidLacking("Ed25519", () => printed(() => runLogProof(log, "0", { out })))).toBe("ALG_UNAVAILABLE");
    expect(await saidLacking("Ed25519", () => printed(() => runLogWitness(log, { calendar: ["https://a.calendar.sample.example"], fetch: network })))).toBe("ALG_UNAVAILABLE");
    expect([existsSync(out), asked]).toEqual([false, []]);
    // An algorithm this log does not use is not missed.
    expect(await saidLacking("P-256", async () => (await printed(() => runLogProof(log, "0"))).join(""))).toContain('"leafIndex": 0');
  });

  it("says nothing of a head it has just signed", async () => {
    const { issuer } = JSON.parse(readFileSync(attestation, "utf8")) as { readonly issuer: string };
    const { subtle } = crypto;
    const real = subtle.importKey;
    let reads = 0;
    let most = Number.POSITIVE_INFINITY;
    subtle.importKey = ((...args: unknown[]) =>
      ++reads > most ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : (real as (...a: unknown[]) => Promise<CryptoKey>).apply(subtle, args)) as typeof subtle.importKey;
    const signed = async (n: number): Promise<unknown> => {
      const salted = await saltedRecordHash(newLogSalt(), "cd".repeat(32));
      const file = write(`more-${n}.json`, { v: 1, kind: "attestation", issuer, salted, claimedAtUnix: now() + 60 });
      await printed(() => runLogAdd(log, [file]));
      reads = 0;
      return printed(() => runLogCheckpoint(log, { keystore: ks })).then(() => "signed", (e: { readonly code?: unknown }) => e.code);
    };
    try {
      expect(await signed(1)).toBe("signed");
      most = reads - 1; // the last key it reads is the log's, to check the head it signed
      expect(await signed(2)).toBe("ALG_UNAVAILABLE");
    } finally {
      subtle.importKey = real;
    }
  });

  it("says nothing of a record whose teacher's organisation signs with the key it lacks, and writes none", async () => {
    const [station, teacher, learner] = [await loadKey("station", ks), await party("ES256"), await party()];
    const subject = await alsoSignedBy(cohortSubject(await claimBy(teacher.did, station.did, learner.did)), teacher);
    const request = await requestBy(teacher, subject, { issuedAtUnix: now() - 60, expiresAtUnix: now() + HOUR });
    const record = write("es256.json", bundleOf(subject, request, [await acceptanceBy(teacher, request, { signedAtUnix: now() - 30 })]));
    const out = join(root, "es256-out.json");
    const countersign = () => printed(() => runCountersign({ link: record, keystore: ks, out, yes: true }));
    expect(await saidLacking("P-256", countersign)).toBe("ALG_UNAVAILABLE");
    expect(existsSync(out)).toBe(false);
    await countersign();
    expect(existsSync(out)).toBe(true);

    // The same of the finished record, where only another key on it needs that algorithm: it is signed, not judged, and not written.
    const [org, chip] = [await loadKey("teacher", ks), await party("ES256")];
    const byOrg: Party = { did: org.did, name: org.did, dsse: { ...org, keyid: org.did }, event: { alg: "ed25519", privateKey: org.privateKey } };
    const beside = await alsoSignedBy(await alsoSignedBy(cohortSubject(await claimBy(org.did, station.did, learner.did)), byOrg), chip);
    const plain = await requestBy(byOrg, beside, { issuedAtUnix: now() - 60, expiresAtUnix: now() + HOUR });
    const third = write("beside.json", bundleOf(beside, plain, [await acceptanceBy(byOrg, plain, { signedAtUnix: now() - 30 })]));
    const thirdOut = join(root, "beside-out.json");
    const again = () => printed(() => runCountersign({ link: third, keystore: ks, out: thirdOut, yes: true }));
    expect(await saidLacking("P-256", again)).toBe("ALG_UNAVAILABLE");
    expect(existsSync(thirdOut)).toBe(false);
  });

  it("says nothing of an approval a practice host gave", async () => {
    // The check `kash pack install` makes of what a host answers, once for each kind of approval.
    const { mustCheck } = pack as { readonly mustCheck?: (bundle: CountersignBundle, what: string) => Promise<void> };
    expect(typeof mustCheck).toBe("function");
    for (const [alg, lacks] of [["Ed25519", "Ed25519"], ["ES256", "P-256"]] as const satisfies readonly (readonly ["Ed25519" | "ES256", Lacking])[]) {
      const { bundle, request, record } = await accepted(alg);
      expect(await saidLacking(lacks, () => mustCheck!(bundle, "the approved milestone"))).toBe("ALG_UNAVAILABLE");
      expect(await mustCheck!(bundle, "the approved milestone")).toBeUndefined();
      const unaccepted = bundleOf(record, request, []);
      await expect(mustCheck!(unaccepted, "the approved milestone")).rejects.toThrow("Offline verification of the approved milestone failed: ");
    }
  });
});

describe("the command itself", () => {
  /** `kash`, from its source, in a child process that this file is loaded into first. */
  const kash = (preload: string, env: Record<string, string>, args: readonly string[]) => {
    const r = spawnSync(process.execPath, ["--preload", preload, "src/bin/kash.ts", ...args], { cwd: PKG, encoding: "utf8", env: { ...process.env, ...env } });
    return [r.status, r.stdout, r.stderr];
  };

  it("says in one plain line what the runtime could not do, with nothing against the file", () => {
    expect(kash("../attest/test/helpers/without.ts", { WITHOUT: "Ed25519" }, ["log", "proof", log, "0"])).toEqual([
      1,
      "",
      "✗ This runtime cannot run a signature algorithm this needs, so nothing was judged. That says nothing against the file or the key. Run kash in Node 22+ or Bun.\n",
    ]);
    // `log.json` is read, and the machine has no room for it.
    expect(kash("./test/no-room-for.ts", { NO_ROOM_FOR: '"logId"' }, ["log", "proof", log, "0"])).toEqual([
      1,
      "",
      "✗ This machine had no memory to give for a moment, so kash stopped. That says nothing against the file or the key. Run it again.\n",
    ]);
  });
});

describe("the source", () => {
  const SRC = join(PKG, "src");
  /** Each `catch` that does not let the runtime's own shortage through first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "bin/kash.ts: .catch const cannot = cannotHere(err);": "the end of the command: says in plain words what the runtime could not do",
    "commands/log.ts: failures.push(`OpenTimestamps: ${(err as Error).message}`);": "names what went wrong, in its own words, beside what the other witness did",
    "commands/log.ts: failures.push(`RFC 3161: ${(err as Error).message}`);": "the same",
    "commands/rollback.ts: errCount++;": "names the file that was not put back, with the reason in its own words, and goes on to the next",
    "commands/status.ts: warn(`Could not scan environment: ${(err as Error).message}`);": "says that it could not look, and why",
    "commands/verify.ts: if (err instanceof KashCliError) {": "prints kash's own refusal, and throws every other error",
    "keystore/permissions.ts: return null;": "says that who can read the file is not known, which is never `private` and never `exposed`",
    "keystore/permissions.ts: return result(\"unknown\", \"posix-mode\", `chmod failed (${(err as Error).message})`);": "the same",
    "keystore/permissions.ts: return result(\"unknown\", \"posix-mode\", `could not read the mode (${(err as Error).message})`);": "the same",
    "keystore/store.ts: try {": "takes its own empty file away first, and then lets the shortage through",
    "keystore/store.ts: }": "the taking away itself: the first error is the one to report",
    "utils/files.ts: if ((err as NodeJS.ErrnoException).code === \"EEXIST\") throw exists();": "asks of one code, and throws every other error",
  };
  /** Those round an `await` that do not ask of an algorithm: none reaches the first three, and the rest wait for a file alone. */
  const NO_ALGORITHM: readonly string[] = [
    "bin/kash.ts: .catch const cannot = cannotHere(err);", // asks it, in a function of its own
    "commands/log.ts: if (err instanceof AttestError) throw new KashCliError(`${what}: ${err.message}`, \"RECORD_INVALID\", err);", // turns attest's own refusals, and throws every other error
    "commands/trust.ts: if (err instanceof AttestError) throw new KashCliError(err.message, \"RECORD_INVALID\", err);", // the same
    "commands/add.ts: nothing",
    "commands/add.ts: return { ok: true, via: \"no-op (no typecheck/build script + no tsconfig.json)\", exitCode: 0 };",
    "commands/log.ts: failures.push(`OpenTimestamps: ${(err as Error).message}`);",
    "commands/log.ts: failures.push(`RFC 3161: ${(err as Error).message}`);",
    "commands/log.ts: .catch throw new Error(`the token's signature was not checked: ${(err as Error).message}. It was not kept`, { cause: err });", // openssl's own work, and said to be unchecked
    "commands/rollback.ts: const e = err as NodeJS.ErrnoException;",
    "commands/rollback.ts: errCount++;",
    "commands/status.ts: warn(`Could not scan environment: ${(err as Error).message}`);",
    "inject/dependencies.ts: throw new KashCliError(`Cannot read ${pkgPath}.`, \"INVALID_INPUT\", err);",
    "inject/index.ts: nothing ×2",
    "inject/index.ts: return false;",
    "inject/scaffold.ts: return false;",
    "inject/targeting.ts: continue;",
    "inject/targeting.ts: nothing",
    "inject/targeting.ts: throw new KashCliError(",
    "inject/transformer.ts: const e = err as NodeJS.ErrnoException;",
    "pack.ts: throw new KashCliError(",
    "utils/backup.ts: exists = false;",
    "utils/backup.ts: throw new KashCliError(`Cannot back up missing file: ${filePath}`, \"UNSAFE_WRITE\", err);",
    "utils/env.ts: nothing",
    "utils/env.ts: return false;",
  ];

  it("no `catch` takes what the runtime cannot do for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(SRC)).toEqual(Object.keys(LEFT).sort());
    expect(untoldOfAnAlgorithmUnder(SRC)).toEqual([...NO_ALGORITHM].sort());
  });
});
