// ============================================================================
// KS-A1 — `attest verify` on a declared decision (decision.declared/1), under
// plain Node with the network switched off (ADR-0050 §2.8): the worked example
// with the fund's key and its receipt prints the declarer and the receipt's
// issuer as two values; without the receipt it says so; without the key, with
// another receipt, or a did:kash declarer no pinned list lists, it fails; a
// plain receipt is still read by the record of truth's own path. KS-A1b: a
// did:web receipt's own key (--receipt-key), which name each key answers for,
// a plain message for a file that is no key, and the files read as text.
// ============================================================================

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { bytesToHex } from "../src/chain";
import { base64ToBytes, bytesToBase64 } from "../src/ed25519";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../src/dsse";
import { signBytes } from "../src/signing";
import { TRUST_LIST_FORMAT, signTrustList } from "../src/holder";
import { ATTESTATION_DST, payloadSha256, type AttestationBody } from "../src/attestation";

const PKG = join(import.meta.dir, "..");
const WIN = process.platform === "win32";
const BIN = "dist/bin/attest.js";
const GUARD = "./test/offline-guard.cjs";
const EXAMPLE = "../../specs/attestation/examples/decision-declared";
const OTHER_RECEIPT = "../../specs/attestation/examples/receipt-booking/record.dsse.json";

interface Context {
  readonly declarer: string;
  readonly declarerPublicKeyHex: string;
  readonly receipt: string;
  readonly receiptIssuer: string;
  readonly record: string;
}
const ctx = JSON.parse(readFileSync(join(PKG, EXAMPLE, "context.json"), "utf8")) as Context;

function runNode(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync("node", ["--require", GUARD, BIN, ...args], { cwd: PKG, encoding: "utf8", shell: WIN });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

const SIGNED = /^ {2}(who signed|claims signed by) {1,}: /;
const CHECKED = /^ {2}what was checked {3}: /;
const NOT_PROVEN = /^ {2}does not prove {5}: /;
/** The three plain lines directly before RESULT, inside the wording rules other tools rely on (bin-node-smoke.test.ts). */
function expectPlainLayer(stdout: string): void {
  const lines = stdout.split("\n").filter((l) => l.length > 0);
  const last = lines.length - 1;
  expect(lines[last]).toMatch(/^RESULT: /);
  expect(lines[last - 3]).toMatch(SIGNED);
  expect(lines[last - 2]).toMatch(CHECKED);
  expect(lines[last - 1]).toMatch(NOT_PROVEN);
  for (const l of lines.slice(last - 3, last)) {
    expect(l).not.toMatch(/trusted/i);
    expect(l).not.toMatch(/reason|fault|FAIL/);
  }
}

beforeAll(() => {
  const build = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
  if (build.status !== 0) throw new Error(`build:bin failed:\n${build.stderr || build.stdout}`);
}, 120_000);

describe("attest verify — a declared decision (KS-A1)", () => {
  it("the worked example with the fund's key and its receipt: the declarer, and the receipt's issuer under another name (exit 0)", () => {
    const r = runNode(["verify", `${EXAMPLE}/record.dsse.json`, "--key", ctx.declarerPublicKeyHex, "--receipt", `${EXAMPLE}/receipt.dsse.json`]);
    expect(r.stderr).not.toContain("offline-guard");
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("Declared decision (decision.declared/1, application/vnd.kash.attestation+json)");
    expect(r.stdout).toContain(`  declarer           : ${ctx.declarer} (a did:web: an organisation signing as itself on its own domain)`);
    expect(r.stdout).toContain("  attests            : assurance — accepted (practice)");
    expect(r.stdout).toContain(`  receipt            : ${ctx.receipt}`);
    expect(r.stdout).toContain(`  receipt's issuer   : ${ctx.receiptIssuer} — another name than the declarer's`);
    expect(r.stdout).toContain(`  content id         : ${ctx.record}`);
    expect(r.stdout).not.toContain("  problem");
    expect(r.stdout).toContain("whether the declarer and the receipt's producer are independent");
    expect(r.stdout).toContain("RESULT: PASS");
    expectPlainLayer(r.stdout);
  }, 60_000);

  it("without --receipt it checks, and says the receipt's issuer was not presented (exit 0)", () => {
    const r = runNode(["verify", `${EXAMPLE}/record.dsse.json`, "--key", ctx.declarerPublicKeyHex]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("  receipt's issuer   : not presented — pass --receipt <file>");
    expect(r.stdout).toContain("RESULT: PASS");
    expectPlainLayer(r.stdout);
  }, 60_000);

  it("without --key the fund's signature cannot be checked: ISSUER_SIGNATURE (exit 1)", () => {
    const r = runNode(["verify", `${EXAMPLE}/record.dsse.json`, "--receipt", `${EXAMPLE}/receipt.dsse.json`]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("  problem            : ISSUER_SIGNATURE");
    expect(r.stdout).toContain("RESULT: FAIL");
    expectPlainLayer(r.stdout);
  }, 60_000);

  it("another receipt beside it: RECEIPT_MISMATCH, and no issuer for it (exit 1)", () => {
    const r = runNode(["verify", `${EXAMPLE}/record.dsse.json`, "--key", ctx.declarerPublicKeyHex, "--receipt", OTHER_RECEIPT]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("  problem            : RECEIPT_MISMATCH");
    expect(r.stdout).toContain("  receipt's issuer   : unknown — the receipt presented does not check here (see the problems below)");
    expect(r.stdout).toContain("RESULT: FAIL");
  }, 60_000);

  it("a did:kash declarer: refused unless a --trust-list whose publisher is pinned lists it for the tag (exit 1, then 0)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "attest-declared-"));
    try {
      const [fund, publisher] = [await generateKeyPair(), await generateKeyPair()];
      const fundDid = deriveDid(fund.publicKey);
      const publisherDid = deriveDid(publisher.publicKey);
      const now = Math.floor(Date.now() / 1000);
      const body: AttestationBody = {
        issuer: fundDid,
        kind: "assurance",
        outcome: "accepted",
        reference: { kind: "attestation", sha256: ctx.receipt },
        statement: "Decided on the receipt this record names, under no published rule.",
        profile: "decision.declared/1",
        claimedAt: "2026-12-21T10:05:00Z",
        expiresAt: "2028-12-21T10:05:00Z",
        practice: true,
      };
      const record: DsseEnvelope = await signEnvelope(body, ATTESTATION_DST, { keyid: fundDid, privateKey: fund.privateKey, publicKey: fund.publicKey }, { canonical: true });
      const list = await signTrustList(
        {
          format: TRUST_LIST_FORMAT,
          listId: "sample-declarers",
          version: 1,
          publisher: publisherDid,
          issuedAtUnix: now - 60,
          validFromUnix: now - 3_600,
          validUntilUnix: now + 3_600,
          floor: { version: "VISION §4 draft, 2026-10-18" },
          issuers: [{ issuerId: fundDid, label: "A fund (sample)", keys: [], dsts: [ATTESTATION_DST], validFromUnix: now - 3_600, validUntilUnix: now + 3_600 }],
        },
        { keyid: publisherDid, privateKey: publisher.privateKey, publicKey: publisher.publicKey },
      );
      const recordFile = join(dir, "record.dsse.json");
      const listFile = join(dir, "trust-list.dsse.json");
      writeFileSync(recordFile, JSON.stringify(record));
      writeFileSync(listFile, JSON.stringify(list));

      const alone = runNode(["verify", recordFile, "--receipt", `${EXAMPLE}/receipt.dsse.json`]);
      expect(alone.status).toBe(1);
      expect(alone.stdout).toContain(`  declarer           : ${fundDid} (not shown to be an organisation)`);
      expect(alone.stdout).toContain("  problem            : DECLARER_NOT_AN_ORGANISATION");
      const unpinned = runNode(["verify", recordFile, "--receipt", `${EXAMPLE}/receipt.dsse.json`, "--trust-list", listFile]);
      expect(unpinned.status).toBe(1);
      expect(unpinned.stdout).toContain("  problem            : DECLARER_NOT_AN_ORGANISATION");
      const listed = runNode(["verify", recordFile, "--receipt", `${EXAMPLE}/receipt.dsse.json`, "--trust-list", listFile, "--trust-publisher", publisherDid]);
      expect(listed.status).toBe(0);
      expect(listed.stdout).toContain(`  declarer           : ${fundDid} (listed for this tag by a trust list you pinned)`);
      expect(listed.stdout).toContain(`  receipt's issuer   : ${ctx.receiptIssuer} — another name than the declarer's`);
      expect(listed.stdout).toContain("RESULT: PASS");
      expectPlainLayer(listed.stdout);
      // It names its own key, so a --key given with it is not used, and changes nothing (KS-A1b).
      const keyed = runNode(["verify", recordFile, "--receipt", `${EXAMPLE}/receipt.dsse.json`, "--trust-list", listFile, "--trust-publisher", publisherDid, "--key", ctx.declarerPublicKeyHex]);
      expect({ status: keyed.status, stdout: keyed.stdout }).toEqual({ status: 0, stdout: listed.stdout });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  it("the receipt itself is still read by the record of truth's own path", () => {
    const r = runNode(["verify", `${EXAMPLE}/receipt.dsse.json`]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("Attestation record (application/vnd.kash.attestation+json)");
    expect(r.stdout).not.toContain("Declared decision");
    expect(r.stdout).toContain("RESULT: PASS");
  }, 60_000);
});

describe("attest verify — a declared decision's two keys, and its files (KS-A1b)", () => {
  const FUND = "did:web:declarer.example";
  const AGENCY = "did:web:agency.example";
  /** A fragment that is free words, which no line may print. */
  const WORDS = "alice-smith-born-1990";
  let dir: string;
  let receipt: DsseEnvelope;
  let record: DsseEnvelope;
  let fundHex: string;
  let agencyHex: string;

  const at = (name: string): string => join(dir, name);
  const save = (name: string, value: unknown): string => {
    writeFileSync(at(name), typeof value === "string" ? value : JSON.stringify(value));
    return at(name);
  };
  const signer = (k: KashKeyPair, keyid: string): DsseSigner => ({ keyid, privateKey: k.privateKey, publicKey: k.publicKey });
  const withSignature = async (e: DsseEnvelope, by: DsseSigner): Promise<DsseEnvelope> => {
    const sig = await signBytes(by, pae(e.payloadType, base64ToBytes(e.payload)), "der");
    return { ...e, signatures: [...e.signatures, { keyid: by.keyid, sig: bytesToBase64(sig) }] };
  };
  const declarationBy = (issuer: string, sha256: string): AttestationBody => ({
    issuer,
    kind: "assurance",
    outcome: "accepted",
    reference: { kind: "attestation", sha256 },
    statement: "Decided on the receipt this record names, under no published rule.",
    profile: "decision.declared/1",
    claimedAt: "2026-12-21T10:05:00Z",
    expiresAt: "2028-12-21T10:05:00Z",
    practice: true,
  });
  const codesOf = (stdout: string): string[] => [...new Set([...stdout.matchAll(/^ {2}problem {12}: ([A-Z_]+)/gm)].map((m) => m[1]!))].sort();

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "attest-declared-keys-"));
    const [fund, agency, client] = [await generateKeyPair(), await generateKeyPair(), await generateKeyPair()];
    fundHex = bytesToHex(fund.publicKey);
    agencyHex = bytesToHex(agency.publicKey);
    const clientDid = deriveDid(client.publicKey);
    // An agency that signs as its own did:web, under a key its DID document lists; its client signs with a key of its own.
    const accepted: AttestationBody = {
      issuer: AGENCY,
      kind: "receipt",
      outcome: "accepted",
      reference: { kind: "artefact", sha256: "3f1c9a52e6b07d48a1e2c5f9b8d4a6017e3c2b9f5d8a1e4c7b0f3a6d9e2c5b81" },
      statement: "Milestone 2, delivered and accepted.",
      profile: "client-signoff/1",
      counterparty: clientDid,
      grade: 1,
      claimedAt: "2026-12-20T14:30:00Z",
      expiresAt: "2031-12-20T14:30:00Z",
      practice: true,
    };
    receipt = await withSignature(await signEnvelope(accepted, ATTESTATION_DST, signer(client, clientDid), { canonical: true }), signer(agency, `${AGENCY}#key-1`));
    save("receipt.json", receipt);
    const sha = await payloadSha256(receipt);
    record = await signEnvelope(declarationBy(FUND, sha), ATTESTATION_DST, signer(fund, FUND), { canonical: true });
    save("record.json", record);
    save("record-fragment.json", await signEnvelope(declarationBy(FUND, sha), ATTESTATION_DST, signer(fund, `${FUND}#key-2`), { canonical: true }));
    save("record-words.json", await signEnvelope(declarationBy(AGENCY, sha), ATTESTATION_DST, signer(agency, `${AGENCY}#${WORDS}`), { canonical: true }));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("a did:web receipt: its issuer's key comes from --receipt-key, and without one the line says which flag gives it", () => {
    const base = ["verify", at("record.json"), "--key", fundHex, "--receipt", at("receipt.json")];
    const without = runNode(base);
    expect({ status: without.status, codes: codesOf(without.stdout) }).toEqual({ status: 1, codes: ["RECEIPT_DOES_NOT_CHECK"] });
    expect(without.stdout).toMatch(/^ {2}receipt's issuer {3}: unknown — .*--receipt-key/m);
    const given = runNode([...base, "--receipt-key", agencyHex]);
    expect(given.stderr).toBe("");
    expect({ status: given.status, codes: codesOf(given.stdout) }).toEqual({ status: 0, codes: [] });
    expect(given.stdout).toContain(`  declarer           : ${FUND} (a did:web: an organisation signing as itself on its own domain)`);
    expect(given.stdout).toContain(`  receipt's issuer   : ${AGENCY} — another name than the declarer's`);
    expect(given.stdout).toContain("that each key given is the one its domain publishes");
    expectPlainLayer(given.stdout);
    // The declarer's key answers for nobody else, and nor does the receipt's.
    for (const [key, receiptKey] of [[agencyHex, agencyHex], [fundHex, fundHex]] as const) {
      expect(runNode(["verify", at("record.json"), "--key", key, "--receipt", at("receipt.json"), "--receipt-key", receiptKey]).status).toBe(1);
    }
    // A did:kash is its own key: the worked example's receipt is one's, and a key given for it is not used.
    const kash = runNode(["verify", `${EXAMPLE}/record.dsse.json`, "--key", ctx.declarerPublicKeyHex, "--receipt", `${EXAMPLE}/receipt.dsse.json`, "--receipt-key", agencyHex]);
    expect({ status: kash.status, codes: codesOf(kash.stdout) }).toEqual({ status: 0, codes: [] });
    expect(kash.stdout).toContain(`  receipt's issuer   : ${ctx.receiptIssuer} — another name than the declarer's`);
    const alone = runNode(["verify", at("record.json"), "--key", fundHex, "--receipt-key", agencyHex]);
    expect(alone.status).toBe(2);
    expect(alone.stderr).toContain("--receipt-key is for a receipt's issuer: hand in the receipt too, with --receipt <file>");
  }, 60_000);

  it("a key in a file, after a keyid, answers for that keyid alone; 64 hex characters answer for the declarer's bare name, and for the receipt's issuer under any", () => {
    const verify = (file: string, key: string, receiptKey: string) => {
      const r = runNode(["verify", at(file), "--key", key, "--receipt", at("receipt.json"), "--receipt-key", receiptKey]);
      return { status: r.status, codes: codesOf(r.stdout) };
    };
    const [own, other] = [save("fund-key-2.txt", `${FUND}#key-2 ${fundHex}\n`), save("fund-key-3.txt", `${FUND}#key-3 ${fundHex}\n`)];
    const [agencyKey, agencyOther] = [save("agency-key-1.txt", `${AGENCY}#key-1 ${agencyHex}`), save("agency-key-9.txt", `${AGENCY}#key-9 ${agencyHex}`)];
    const bareFile = save("fund-key.txt", `${fundHex.toUpperCase()}\r\n`);
    expect(verify("record.json", bareFile, agencyKey)).toEqual({ status: 0, codes: [] });
    expect(verify("record.json", save("fund-bare.txt", `${FUND} ${fundHex}`), agencyHex)).toEqual({ status: 0, codes: [] });
    expect(verify("record.json", fundHex, agencyOther)).toEqual({ status: 1, codes: ["RECEIPT_DOES_NOT_CHECK"] });
    // Under a fragment: the file that names it says the DID document lists it, and the 64 characters alone do not.
    expect(verify("record-fragment.json", own, agencyHex)).toEqual({ status: 0, codes: [] });
    for (const key of [fundHex, bareFile, other]) expect({ key, ...verify("record-fragment.json", key, agencyHex) }).toEqual({ key, status: 1, codes: ["DECLARED_SIGNERS", "ISSUER_SIGNATURE"] });
    // The receipt's own issuer declares under free words: its key, given for the receipt, does not let them stand.
    const words = runNode(["verify", at("record-words.json"), "--key", agencyHex, "--receipt", at("receipt.json"), "--receipt-key", agencyHex]);
    expect({ status: words.status, codes: codesOf(words.stdout) }).toEqual({ status: 1, codes: ["DECLARED_SIGNERS", "ISSUER_SIGNATURE"] });
    expect(words.stdout).not.toContain(WORDS);
  }, 60_000);

  it("a file that is no Ed25519 key, a JWKS among them, stops with a plain message that repeats none of it (exit 2)", () => {
    const x = Buffer.from(fundHex, "hex").toString("base64url");
    const jwks = { keys: [{ kty: "OKP", crv: "Ed25519", kid: `${FUND}#key-2`, x, note: WORDS }] };
    const given: readonly (readonly [string, string])[] = [
      ["a JWKS", save("jwks.json", jwks)],
      ["a JWKS over many lines", save("jwks-pretty.json", JSON.stringify(jwks, null, 2))],
      ["a P-256 key", save("p256.txt", `02${fundHex}`)],
      ["three words", save("three.txt", `${WORDS} ${FUND} ${fundHex}`)],
      ["an empty file", save("empty.txt", "")],
      ["a key cut short", fundHex.slice(0, 62)],
      ["no such file", at("absent.txt")],
    ];
    for (const [name, value] of given) {
      for (const flags of [["--key", value], ["--key", fundHex, "--receipt-key", value]]) {
        const r = runNode(["verify", at("record.json"), ...flags, "--receipt", at("receipt.json")]);
        const flag = flags[flags.length - 2]!;
        expect({ name, flag, status: r.status, stdout: r.stdout }).toEqual({ name, flag, status: 2, stdout: "" });
        expect(r.stderr).toContain(`${flag} takes an Ed25519 public key`);
        expect(r.stderr).toContain("A JWKS is read for an Indus token alone");
        for (const never of [WORDS, x, "even length", "    at "]) expect({ name, never, there: r.stderr.includes(never) }).toEqual({ name, never, there: false });
        if (value.startsWith(fundHex.slice(0, 62))) expect(r.stderr).not.toContain(value);
      }
    }
  }, 120_000);

  it("the files are read as text: a member named twice fails, and members DSSE does not define change nothing that prints", () => {
    const run = (recordFile: string, receiptFile: string) => runNode(["verify", recordFile, "--key", fundHex, "--receipt", receiptFile, "--receipt-key", agencyHex]);
    const twice = (e: DsseEnvelope): string => JSON.stringify(e).replace("{", `{"payload":"${Buffer.from(WORDS).toString("base64")}",`);
    const good = run(at("record.json"), at("receipt.json"));
    expect(good.status).toBe(0);

    const declared = run(save("record-twice.json", twice(record)), at("receipt.json"));
    expect({ status: declared.status, codes: codesOf(declared.stdout) }).toEqual({ status: 1, codes: ["MALFORMED"] });
    expect(declared.stdout).toContain("payload is named twice");
    expect(declared.stdout).toContain("nothing in it was read");
    expect(declared.stdout).not.toContain("  declarer ");
    expect(declared.stdout).not.toContain("the declarer's signature over a canonical body");
    expectPlainLayer(declared.stdout);
    const beside = run(at("record.json"), save("receipt-twice.json", twice(receipt)));
    expect({ status: beside.status, codes: codesOf(beside.stdout) }).toEqual({ status: 1, codes: ["RECEIPT_NOT_A_RECEIPT"] });
    expect(beside.stdout).toContain("payload is named twice");

    const carry = (e: DsseEnvelope) => ({ note: WORDS, ...e, signatures: e.signatures.map((s) => ({ ...s, who: WORDS })) });
    const carried = run(save("record-carried.json", JSON.stringify(carry(record), null, 2)), save("receipt-carried.json", carry(receipt)));
    expect({ status: carried.status, stdout: carried.stdout }).toEqual({ status: 0, stdout: good.stdout });
    expect(carried.stdout).not.toContain(WORDS);
  }, 60_000);
});
