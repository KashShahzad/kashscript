// KS-H1 (WS-7's F4) — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// A did:kash or did:key name is a key. Indorania's WS-7 review (F4, 2026-12-04; its ADR-0007's note) found that an audit
// export which lists such a name beside another key, or a key file that pairs it with another key, checked as signed under
// that name. The founder ruled the kernel's part into KS-H1: such a name is held to its own key, and a record that says
// otherwise is refused with a reason of its own; a key read from the file stays marked as read from the file; a name that
// names no key keeps today's behaviour; every honest record passes as before. The honest side is in ../names-held.test.ts.

import { beforeAll, afterAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveDidP256, generateP256KeyPair, toDidKey } from "@kashscript/identity-core";
import { ATTESTATION_DST, verifyAttestationRecord, type AttestationBody } from "../../src/attestation";
import { verifyAuditBundle, type AuditBundleVerifyReport } from "../../src/bundle";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../../src/dsse";
import { base64ToBytes, bytesToBase64 } from "../../src/ed25519";
import { verifyHeldRecord, type HeldRecord, type KeyResolver } from "../../src/holder";
import { resolveVerificationKey, signBytes } from "../../src/signing";
import { key, recordAs, type Key } from "../helpers/audit-export";

const PKG = join(import.meta.dir, "..", "..");
const WIN = process.platform === "win32";
const SLOW = 60_000;
const NOW = (JSON.parse(readFileSync(join(import.meta.dir, "..", "vectors", "exchange", "context.v1.json"), "utf8")) as { nowUnix: number }).nowUnix;

const signerOf = (k: Key, keyid: string): DsseSigner => ({ keyid, privateKey: k.kp.privateKey, publicKey: k.kp.publicKey });

/** The envelope with one more signature over the same bytes. */
async function alsoSignedBy(e: DsseEnvelope, s: DsseSigner): Promise<DsseEnvelope> {
  const sig = await signBytes(s, pae(e.payloadType, base64ToBytes(e.payload)), "der");
  return { ...e, signatures: [...e.signatures, { keyid: s.keyid, sig: bytesToBase64(sig) }] };
}

/** Refused for the name, and the name is never reported as a signer. */
function misnamed(r: AuditBundleVerifyReport, name: string): void {
  expect(r.ok).toBe(false);
  expect(r.reason).toBe("SIGNER_MISNAMED");
  expect(r.dsseVerifiedKeyids).not.toContain(name);
}

/* ── the audit export ──────────────────────────────────────────────── */

describe("a name that is a key · a did:kash or did:key name beside another key, in the file", () => {
  it("as the envelope's signer, under each spelling of the name: refused as SIGNER_MISNAMED, named as nobody", async () => {
    const [somebody, forger] = await Promise.all([key(), key()]);
    for (const name of [somebody.did, `${somebody.did}#host`, toDidKey(somebody.did)]) {
      const record = await recordAs({ name, by: forger });
      misnamed(await verifyAuditBundle(record), name);
      misnamed(await verifyAuditBundle(record, { requireSignerDid: name }), name);
    }
  });

  it("a P-256 did:kash beside an Ed25519 key", async () => {
    const [p, forger] = await Promise.all([generateP256KeyPair(), key()]);
    const name = deriveDidP256(p.publicKey);
    misnamed(await verifyAuditBundle(await recordAs({ name, by: forger })), name);
  });

  it("as a row's actor, in a record its host signed honestly — with or without the host's key given", async () => {
    const [host, somebody, forger] = await Promise.all([key(), key(), key()]);
    const record = await recordAs({ name: host.did, by: host, steps: [{ actor: host.did, by: host }, { actor: somebody.did, by: forger }] });
    for (const opts of [{}, { trustedKeysByDid: new Map([[host.did, host.hex]]), requireSignerDid: host.did }]) {
      const r = await verifyAuditBundle(record, opts);
      expect(r.ok).toBe(false);
      expect(r.reason).toBe("SIGNER_MISNAMED");
      expect(r.dsseVerifiedKeyids).toEqual([host.did]);
    }
  });
});

describe("a name that is a key · a key file that pairs a did:kash with another key", () => {
  it("over a file that does the same: refused as SIGNER_MISNAMED, held to that name or not", async () => {
    const [somebody, forger] = await Promise.all([key(), key()]);
    const record = await recordAs({ name: somebody.did, by: forger });
    const given = new Map([[somebody.did, forger.hex]]);
    misnamed(await verifyAuditBundle(record, { trustedKeysByDid: given }), somebody.did);
    misnamed(await verifyAuditBundle(record, { trustedKeysByDid: given, requireSignerDid: somebody.did }), somebody.did);
  });

  it("over a file that never lists the name: the key file alone does not make the record theirs", async () => {
    const [somebody, forger, clerk] = await Promise.all([key(), key(), key()]);
    const record = await recordAs({ name: somebody.did, by: forger, steps: [{ actor: clerk.did, by: clerk }], listed: [[clerk.did, clerk.hex]] });
    const r = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[somebody.did, forger.hex]]), requireSignerDid: somebody.did });
    misnamed(r, somebody.did);
  });
});

describe("a name that is a key · a key read from the file stays marked as read from the file", () => {
  it("a key given for one name while another name's key, from the file, is what verified", async () => {
    const [a, b] = await Promise.all([key(), key()]);
    const record = await recordAs({ name: b.did, by: b });
    const forA = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[a.did, a.hex]]) });
    expect(forA.ok).toBe(true);
    expect(forA.selfAsserted).toBe(true);
    const held = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[a.did, a.hex]]), requireSignerDid: b.did });
    expect(held.ok).toBe(true);
    expect(held.selfAsserted).toBe(true);
    expect((await verifyAuditBundle(record, { trustedKeysByDid: new Map([[b.did, b.hex]]) })).selfAsserted).toBe(false);
  });

  it("two signatures, one under a key given and one under a key from the file: still integrity only, until both are given", async () => {
    const [a, b] = await Promise.all([key(), key()]);
    const once = await recordAs({ name: a.did, by: a, listed: [[a.did, a.hex], [b.did, b.hex]] });
    const both = await alsoSignedBy(once, signerOf(b, b.did));
    const forA = await verifyAuditBundle(both, { trustedKeysByDid: new Map([[a.did, a.hex]]) });
    expect(forA.ok).toBe(true);
    expect([...forA.dsseVerifiedKeyids].sort()).toEqual([a.did, b.did].sort());
    expect(forA.selfAsserted).toBe(true);
    const forBoth = await verifyAuditBundle(both, { trustedKeysByDid: new Map([[a.did, a.hex], [b.did, b.hex]]) });
    expect(forBoth.selfAsserted).toBe(false);
  });
});

/* ── the command line, under node from dist and under bun from source ── */

describe("a name that is a key · attest verify", () => {
  let dir = "";
  let misnamedFile = "";
  let honestFile = "";
  let keyFileForA = "";
  let somebodyDid = "";
  let signerB = "";
  beforeAll(async () => {
    const b = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
    if (b.status !== 0) throw new Error(`build:bin failed: ${b.stderr || b.stdout}`);
    dir = mkdtempSync(join(tmpdir(), "attest-misnamed-"));
    const [s, forger, a, bKey] = await Promise.all([key(), key(), key(), key()]);
    somebodyDid = s.did;
    signerB = bKey.did;
    misnamedFile = join(dir, "misnamed.json");
    writeFileSync(misnamedFile, JSON.stringify(await recordAs({ name: s.did, by: forger })));
    honestFile = join(dir, "honest.json");
    writeFileSync(honestFile, JSON.stringify(await recordAs({ name: bKey.did, by: bKey })));
    keyFileForA = join(dir, "a.key");
    writeFileSync(keyFileForA, `${a.did} ${a.hex}\n`);
  }, SLOW);
  afterAll(() => {
    if (dir !== "") rmSync(dir, { recursive: true, force: true });
  });

  const SIGNED = /^ {2}(who signed|claims signed by) {1,}: /;
  const CHECKED = /^ {2}what was checked {3}: /;
  const NOT_PROVEN = /^ {2}does not prove {5}: /;
  const plainOf = (stdout: string): string[] => stdout.split("\n").filter((l) => SIGNED.test(l) || CHECKED.test(l) || NOT_PROVEN.test(l));
  const run = (cmd: "node" | "bun", args: readonly string[]) => {
    const bin = cmd === "node" ? "dist/bin/attest.js" : "src/bin/attest.ts";
    const r = spawnSync(cmd, [bin, "verify", ...args], { cwd: PKG, encoding: "utf8", shell: WIN });
    return { status: r.status, stdout: r.stdout ?? "", out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
  };

  for (const cmd of ["node", "bun"] as const) {
    it(`${cmd}: a file that lists somebody's did:kash beside another key is refused, exit 1, and names nobody`, () => {
      const r = run(cmd, [misnamedFile]);
      expect(r.status).toBe(1);
      expect(r.out).toContain("reason             : SIGNER_MISNAMED");
      expect(r.out).toContain("RESULT: FAIL");
      expect(r.out).not.toContain(somebodyDid);
      const plain = plainOf(r.stdout);
      expect(plain).toHaveLength(3);
      for (const l of plain) {
        expect(l).not.toMatch(/trusted/i);
        expect(l).not.toMatch(/reason|fault|FAIL/);
      }
    }, SLOW);

    it(`${cmd}: a key given for one name, and the signer's from the file: INTEGRITY ONLY, exit 3`, () => {
      const r = run(cmd, [honestFile, "--key", keyFileForA, "--signer-did", signerB]);
      expect(r.status).toBe(3);
      expect(r.out).toContain("RESULT: INTEGRITY ONLY");
      expect(plainOf(r.stdout).join("\n")).toContain("came from the file");
    }, SLOW);
  }
});

/* ── the caller's own resolver ─────────────────────────────────────── */

const booking = (issuer: string, counterparty: string): AttestationBody => ({
  issuer,
  kind: "receipt",
  outcome: "accepted",
  reference: { kind: "agreement", sha256: "a7c3e9f1b5d7a3c9e1f5b7d3a9c5e1f7b3d9a5c1e7f3b9d5a1c7e3f9b5d1a7c3", version: 1 },
  statement: "Two nights, delivered as booked.",
  profile: "booking.delivered/1",
  counterparty,
  grade: 1,
  claimedAt: "2026-11-16T11:00:00Z",
  expiresAt: "2028-11-16T11:00:00Z",
  practice: true,
});

describe("a name that is a key · a resolver that answers a did:kash with another key", () => {
  it("an attestation record: the issuer's signature is not counted, so the record does not check", async () => {
    const [issuer, client, forger] = await Promise.all([key(), key(), key()]);
    const once = await signEnvelope(booking(issuer.did, client.did), ATTESTATION_DST, signerOf(forger, issuer.did), { canonical: true });
    const record = await alsoSignedBy(once, signerOf(client, client.did));
    // Honestly signed, the same record checks: the shape is not what fails.
    const honest = await alsoSignedBy(await signEnvelope(booking(issuer.did, client.did), ATTESTATION_DST, signerOf(issuer, issuer.did), { canonical: true }), signerOf(client, client.did));
    expect((await verifyAttestationRecord(honest)).ok).toBe(true);
    const lying = (kid: string) => (kid.split("#")[0] === issuer.did ? { type: "Ed25519" as const, publicKey: forger.kp.publicKey } : resolveVerificationKey(kid));
    const r = await verifyAttestationRecord(record, { resolveKey: lying });
    expect(r.ok).toBe(false);
    expect(r.problems.map((p) => p.code)).toContain("ISSUER_SIGNATURE");
  });

  it("a held record: the signature is not counted under that name", async () => {
    const [somebody, forger] = await Promise.all([key(), key()]);
    const PRACTICE = "application/vnd.indorania.practice+json";
    const env = await signEnvelope({ practice: true, note: "Practice record — not a real-world fact." }, PRACTICE, signerOf(forger, somebody.did));
    const held = {
      manifest: {
        recordId: "0".repeat(64), issuer: somebody.did, relationship: somebody.did,
        type: { tag: PRACTICE, family: "dsse-type", attestation: "issuer-signed" },
        receivedAtUnix: NOW, expiresAtUnix: null, retentionSource: "none-declared", status: null, listing: "unlisted", keptUnlistedAtUnix: NOW,
      },
      artifact: { kind: "dsse", value: env },
    } as HeldRecord;
    const lying: KeyResolver = (kid) => (kid === somebody.did ? { keyid: kid, publicKey: forger.kp.publicKey, type: "Ed25519", source: "held-key" } : null);
    const r = await verifyHeldRecord(held, { resolveKey: lying, trustLists: [], statusLists: [], revocations: [], nowSec: NOW, exportedAtUnix: null });
    expect(r.signatureOk).toBe(false);
  });
});
