// KS-H1 (WS-7's F4, the fresh review) — kept out of the public repository until the fixed versions were on npm
// (2026-12-05; KS-B2, step 8).
//
// The review of d8ab872 found routes around the rule, each closed here test-first:
//   1. a name written to look like a did:kash or did:key that does not parse (an unseen character, an upper-case method, a
//      path or query, a letter from another script) was a label, so a key file could pass it beside anybody's key;
//   2. a caller's resolver was held to the rule for a bare envelope and the attestation record only — not for a held
//      SD-JWT, Kash-Event or Indus token, nor verifySdJwt and verifyStatusList, which predicate's readers use;
//   3. the CLI's Indus token path took a key file's key for a did:kash kid;
//   4. a very long name made the check quadratic;
//   and the CLI printed names as they came, so a name could write lines of its own.

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { signEvent } from "@kashscript/identity-core";
import { verifyAuditBundle } from "../../src/bundle";
import { verifyIndusToken } from "../../src/compat/indus-token";
import { type DsseSigner } from "../../src/dsse";
import { bytesToBase64Url, signRaw } from "../../src/ed25519";
import { makeKeyResolver, recordIdOf, verifyHeldRecord, type HeldRecord, type KeyResolver } from "../../src/holder";
import { createStatusBitstring, encodeStatusList, signStatusList, verifyStatusList } from "../../src/holder/status-list";
import { issueSdJwt, verifySdJwt } from "../../src/sd-jwt";
import { resolveDidKey, resolveVerificationKey } from "../../src/signing";
import { key, recordAs, type Key } from "../helpers/audit-export";

const PKG = join(import.meta.dir, "..", "..");
const WIN = process.platform === "win32";
const SLOW = 60_000;
const NOW = 1_780_000_000;
const signerOf = (k: Key, keyid: string): DsseSigner => ({ keyid, privateKey: k.kp.privateKey, publicKey: k.kp.publicKey });
const ctx = (resolveKey: KeyResolver) => ({ resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: NOW, exportedAtUnix: null });

/** A resolver that answers the victim's did:kash, in any spelling, with the forger's key, and nothing else. */
const lyingFor = (victim: Key, forger: Key): KeyResolver => (kid) =>
  kid.split("#")[0] === victim.did ? { keyid: kid, publicKey: forger.kp.publicKey, type: "Ed25519", source: "held-key" } : null;

/** Spellings that read as the victim's did:kash and do not parse as a key. */
function lookAlikes(victim: Key): string[] {
  const body = victim.did.slice("did:kash:".length);
  const latin = "aeopcxyABEHKMPTX";
  const cyrillic = "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0410\u0412\u0415\u041d\u041a\u041c\u0420\u0422\u0425";
  const i = [...body].findIndex((c) => latin.includes(c));
  const homoglyph = i === -1 ? null : `did:kash:${body.slice(0, i)}${cyrillic[latin.indexOf(body[i]!)]}${body.slice(i + 1)}`;
  return [
    `${victim.did}\u200b`,
    `${victim.did}\u2060`,
    `\u200b${victim.did}`,
    `${victim.did}\u00a0`,
    `${victim.did}\u202e`,
    `${victim.did}/`,
    `${victim.did}?x`,
    `DID:KASH:${body}`,
    `did:KASH:${body}`,
    `did:k\u0430sh:${body}`, // a Cyrillic a in the prefix
    `d\u0131d:kash:${body}`, // a dotless i
    `\uff44\uff49\uff44:kash:${body}`, // full-width letters, which NFKC reads as Latin
    ...(homoglyph === null ? [] : [homoglyph]),
  ];
}

/* ── 1. a name written to look like a key ─────────────────────────── */

describe("review · a name written as a did:kash or did:key that does not parse", () => {
  it("as the signer, beside another key, from the file or a key file: refused as SIGNER_MISNAMED, named as nobody", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    for (const name of lookAlikes(victim)) {
      const record = await recordAs({ name, by: forger });
      const fromFile = await verifyAuditBundle(record);
      expect({ name: JSON.stringify(name), ok: fromFile.ok, reason: fromFile.reason, signers: fromFile.dsseVerifiedKeyids }).toEqual({ name: JSON.stringify(name), ok: false, reason: "SIGNER_MISNAMED", signers: [] });
      const given = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[name, forger.hex]]), requireSignerDid: name });
      expect({ name: JSON.stringify(name), ok: given.ok, reason: given.reason, signers: given.dsseVerifiedKeyids }).toEqual({ name: JSON.stringify(name), ok: false, reason: "SIGNER_MISNAMED", signers: [] });
    }
  });

  it("only in a key file, the file never listing it", async () => {
    const [victim, forger, clerk] = await Promise.all([key(), key(), key()]);
    const name = `${victim.did}\u200b`;
    const record = await recordAs({ name, by: forger, steps: [{ actor: clerk.did, by: clerk }], listed: [[clerk.did, clerk.hex]] });
    const r = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[name, forger.hex]]), requireSignerDid: name });
    expect({ ok: r.ok, reason: r.reason, signers: r.dsseVerifiedKeyids }).toEqual({ ok: false, reason: "SIGNER_MISNAMED", signers: [] });
  });

  it("as a row's actor in a record its host signed honestly", async () => {
    const [host, victim, forger] = await Promise.all([key(), key(), key()]);
    const record = await recordAs({ name: host.did, by: host, steps: [{ actor: host.did, by: host }, { actor: `${victim.did}\u200b`, by: forger }] });
    const r = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[host.did, host.hex]]), requireSignerDid: host.did });
    expect({ ok: r.ok, reason: r.reason }).toEqual({ ok: false, reason: "SIGNER_MISNAMED" });
  });

  it("a resolver's answer for one, in the holder: verifies nothing", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const name = `${victim.did}\u200b`;
    const { signEnvelope } = await import("../../src/dsse");
    const env = await signEnvelope({ practice: true }, "application/vnd.indorania.practice+json", signerOf(forger, name));
    const held = { manifest: {}, artifact: { kind: "dsse", value: env } } as unknown as HeldRecord;
    const anyKey: KeyResolver = (kid) => (kid === name ? { keyid: kid, publicKey: forger.kp.publicKey, type: "Ed25519", source: "held-key" } : null);
    expect((await verifyHeldRecord(held, ctx(anyKey))).signatureOk).toBe(false);
  });
});

/* ── 2. a caller's resolver, on every kind it answers for ─────────── */

describe("review · a resolver that answers a did:kash with another key, on every kind", () => {
  it("verifySdJwt: refused, and not as the victim's", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const sd = await issueSdJwt({ claims: { iss: victim.did, vct: "https://example.invalid/practice", iat: NOW - 10 }, signer: { privateKey: forger.kp.privateKey, publicKey: forger.kp.publicKey } });
    const r = await verifySdJwt(sd, { resolveKey: lyingFor(victim, forger), requireKeyBinding: false, nowSec: NOW });
    expect(r.ok).toBe(false);
  });

  it("a held SD-JWT: its signature is not counted", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const vct = "https://example.invalid/practice";
    const sd = await issueSdJwt({ claims: { iss: victim.did, vct, iat: NOW - 10 }, signer: { privateKey: forger.kp.privateKey, publicKey: forger.kp.publicKey } });
    const artifact = { kind: "sd-jwt" as const, value: sd };
    const held = {
      manifest: {
        recordId: await recordIdOf(artifact), issuer: victim.did, relationship: null,
        type: { tag: vct, family: "sd-jwt-vct", attestation: "issuer-signed" },
        receivedAtUnix: NOW, expiresAtUnix: null, retentionSource: "none-declared", status: null, listing: "unlisted", keptUnlistedAtUnix: NOW,
      },
      artifact,
    } as unknown as HeldRecord;
    const r = await verifyHeldRecord(held, ctx(lyingFor(victim, forger)));
    expect({ ok: r.ok, signatureOk: r.signatureOk }).toEqual({ ok: false, signatureOk: false });
  });

  it("a held Kash-Event: its signature is not counted", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const dst = "application/vnd.review.practice+json";
    const header = { iss: victim.did, at: "2026-12-05T12:00:00Z" };
    const body = { practice: true };
    const event = { header, body, signature: await signEvent(header, body, forger.kp.privateKey, { dst }) };
    const artifact = { kind: "kash-event" as const, value: event };
    const held = {
      manifest: {
        recordId: await recordIdOf(artifact as never), issuer: victim.did, relationship: null,
        type: { tag: dst, family: "kash-event", attestation: "issuer-signed" },
        receivedAtUnix: NOW, expiresAtUnix: null, retentionSource: "none-declared", status: null, listing: "unlisted", keptUnlistedAtUnix: NOW,
      },
      artifact,
    } as unknown as HeldRecord;
    const r = await verifyHeldRecord(held, ctx(lyingFor(victim, forger)));
    expect({ ok: r.ok, signatureOk: r.signatureOk }).toEqual({ ok: false, signatureOk: false });
  });

  it("a held Indus token: its signature is not counted", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const held = { manifest: {}, artifact: { kind: "indus-token", value: await indusToken(victim.did, forger) } } as unknown as HeldRecord;
    expect((await verifyHeldRecord(held, ctx(lyingFor(victim, forger)))).signatureOk).toBe(false);
  });

  it("verifyStatusList: refused", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const env = await signStatusList(
      { format: "kashscript-status-list/1", type: "BitstringStatusList", id: "https://example.invalid/status/1", issuer: victim.did, statusPurpose: "revocation", encodedList: await encodeStatusList(createStatusBitstring()), issuedAtUnix: NOW - 10, validUntilUnix: null } as never,
      signerOf(forger, victim.did),
    );
    expect((await verifyStatusList(env, { resolveKey: lyingFor(victim, forger), nowSec: NOW })).ok).toBe(false);
  });
});

describe("review · the holder's default resolver, on its own", () => {
  it("a list or the holder's keys that carry a name written as a key it is not: no answer; a label: as before", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const [listed, held] = lookAlikes(victim);
    const resolve = makeKeyResolver(
      new Map([[listed!, { publicKey: forger.kp.publicKey, pinned: true }], ["visa:listed", { publicKey: forger.kp.publicKey, pinned: true }]]),
      new Map([[held!, forger.kp.publicKey], ["visa:held", forger.kp.publicKey]]),
    );
    expect(resolve(listed!)).toBeNull();
    expect(resolve(held!)).toBeNull();
    expect(resolve("visa:listed")?.source).toBe("trust-list");
    expect(resolve("visa:held")?.source).toBe("held-key");
    expect(resolve(victim.did)?.source).toBe("self-certifying");
  });
});

/* ── 3. an Indus token whose kid is a did:kash ────────────────────── */

async function indusToken(kid: string, by: Key, now: number = NOW): Promise<string> {
  const enc = new TextEncoder();
  const h = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", kid })));
  const b = bytesToBase64Url(enc.encode(JSON.stringify({ iat: now - 10, exp: now + 3600 })));
  const input = new Uint8Array([...enc.encode("indus.poe.v1.qr"), 0, ...enc.encode(h), ...enc.encode("."), ...enc.encode(b)]);
  return `IPOE1.${h}.${b}.${bytesToBase64Url(await signRaw(input, by.kp.privateKey, by.kp.publicKey))}`;
}

describe("review · an Indus token whose kid names a key", () => {
  it("checked with another key: not ok; with its own: as before", async () => {
    const [victim, forger] = await Promise.all([key(), key()]);
    const misnamed = await verifyIndusToken(await indusToken(victim.did, forger), forger.kp.publicKey, { nowSec: NOW });
    expect(misnamed.ok).toBe(false);
    const honest = await verifyIndusToken(await indusToken(forger.did, forger), forger.kp.publicKey, { nowSec: NOW });
    expect({ ok: honest.ok, signatureOk: honest.signatureOk, reason: honest.reason }).toEqual({ ok: true, signatureOk: true, reason: null });
  });
});

/* ── 4. a very long name ──────────────────────────────────────────── */

/** What a call answers, and how many base58 digits it turned into a number on the way: identity-core makes a `BigInt` of each. */
async function reading<T>(call: () => T | Promise<T>): Promise<{ readonly said: T; readonly digits: number }> {
  const real = globalThis.BigInt;
  let digits = 0;
  globalThis.BigInt = new Proxy(real, {
    apply(make, self, args: [bigint]) {
      digits++;
      return Reflect.apply(make, self, args) as bigint;
    },
  });
  try {
    return { said: await call(), digits };
  } finally {
    globalThis.BigInt = real;
  }
}

describe("review · a very long name", () => {
  // One character past the longest name that can be a key (`LONGEST_KEY_DID` in src/signing.ts), and many, in either spelling.
  const LONGEST = 128;
  const LONG = ["did:kash:", "did:key:z"].flatMap((method) => [LONGEST + 1, 7 * LONGEST].map((length) => method.padEnd(length, "2")));

  it("each resolve function refuses it before decoding any of it", async () => {
    for (const resolve of [resolveDidKey, resolveVerificationKey]) {
      for (const did of LONG) expect([did.length, await reading(() => [resolve(did), resolve(`${did}#k`)])]).toEqual([did.length, { said: [null, null], digits: 0 }]);
    }
  });

  it("listed in a file beside a key, it costs what any label costs", async () => {
    const signer = await key();
    const check = async (names: readonly string[]) => {
      const record = await recordAs({ name: signer.did, by: signer, listed: [signer.did, ...names].map((name) => [name, signer.hex] as const) });
      const { said, digits } = await reading(() => verifyAuditBundle(record));
      return { ok: said.ok, digits };
    };
    const labels = await check(LONG.map((_, i) => `visa:${i}`));
    expect([labels.ok, labels.digits > 0]).toEqual([true, true]);
    expect(await check(LONG)).toEqual(labels);
  });
});

/* ── the command line ─────────────────────────────────────────────── */

describe("review · attest verify", () => {
  let dir = "";
  let lookAlike = "", lookAlikeKey = "", indus = "", indusKey = "", indusHonest = "", indusHonestKey = "", ansi = "";
  let victimDid = "";
  beforeAll(async () => {
    const b = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
    if (b.status !== 0) throw new Error(`build:bin failed: ${b.stderr || b.stdout}`);
    dir = mkdtempSync(join(tmpdir(), "attest-misnamed-review-"));
    const [victim, forger] = await Promise.all([key(), key()]);
    victimDid = victim.did;
    const name = `${victim.did}\u200b`;
    lookAlike = join(dir, "lookalike.json");
    writeFileSync(lookAlike, JSON.stringify(await recordAs({ name, by: forger })));
    lookAlikeKey = join(dir, "lookalike.key");
    writeFileSync(lookAlikeKey, `${name} ${forger.hex}\n`);
    indus = join(dir, "indus.txt");
    writeFileSync(indus, await indusToken(victim.did, forger, Math.floor(Date.now() / 1000)));
    indusHonest = join(dir, "indus-honest.txt");
    writeFileSync(indusHonest, await indusToken(forger.did, forger, Math.floor(Date.now() / 1000)));
    indusHonestKey = join(dir, "indus-honest.key");
    writeFileSync(indusHonestKey, `${forger.did} ${forger.hex}\n`);
    indusKey = join(dir, "indus.key");
    writeFileSync(indusKey, `${victim.did} ${forger.hex}\n`);
    ansi = join(dir, "ansi.json");
    writeFileSync(ansi, JSON.stringify(await recordAs({ name: `visa:1\n  who signed         : ${victim.did}\nRESULT: PASS\u001b[8m`, by: forger })));
  }, SLOW);
  afterAll(() => {
    if (dir !== "") rmSync(dir, { recursive: true, force: true });
  });

  const run = (cmd: "node" | "bun", args: readonly string[]) => {
    const bin = cmd === "node" ? "dist/bin/attest.js" : "src/bin/attest.ts";
    const r = spawnSync(cmd, [bin, "verify", ...args], { cwd: PKG, encoding: "utf8", shell: WIN });
    return { status: r.status, stdout: r.stdout ?? "" };
  };

  for (const cmd of ["node", "bun"] as const) {
    it(`${cmd}: a look-alike name and a key file beside another key: exit 1, the unseen character shown`, () => {
      const r = run(cmd, [lookAlike, "--key", lookAlikeKey]);
      expect(r.status).toBe(1);
      expect(r.stdout).toContain("reason             : SIGNER_MISNAMED");
      expect(r.stdout).not.toContain("\u200b");
      expect(r.stdout).not.toContain("RESULT: PASS");
    }, SLOW);

    it(`${cmd}: an Indus token whose did:kash kid is checked with a key file's other key: exit 1`, () => {
      expect(run(cmd, [indusHonest, "--key", indusHonestKey]).status).toBe(0); // the same token, its own key: as before
      const r = run(cmd, [indus, "--key", indusKey]);
      expect(r.status).toBe(1);
      expect(r.stdout).not.toContain("RESULT: PASS");
      expect(r.stdout).not.toContain(victimDid); // not even as the name it claims
    }, SLOW);

    it(`${cmd}: a name that carries a newline and a terminal escape writes no line of its own`, () => {
      const r = run(cmd, [ansi]);
      expect(r.stdout).not.toContain("\u001b");
      const lines = r.stdout.split("\n").filter((l) => l.length > 0);
      expect(lines.filter((l) => l.startsWith("RESULT:"))).toHaveLength(1);
      expect(lines.at(-1)).toMatch(/^RESULT: /);
      expect(lines.filter((l) => l.startsWith("  who signed"))).toHaveLength(0);
    }, SLOW);
  }
});
