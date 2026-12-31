// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// The kernel counts only keys somebody is shown to hold (WS-7; Indorania's ADR-0007). An ECDSA signature does not cover the key
// it is checked with, so a P-256 signature can be made to fit keys nobody holds. A key counts when it is Ed25519, or when
// something it signed names it: the record, the request or an acceptance. Every path that counts or compares signers is held
// to it here, with WS-7's three kinds of file (fixtures/, made once) and the shapes beside them (shapes.ts).

import { beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  deriveDid,
  deriveDidP256,
  ecdsaDerToRaw,
  ecdsaRawToDer,
  generateKeyPair,
  generateP256KeyPair,
  kashEventSigningInput,
  signEvent,
  signEventWith,
  type KashKeyPair,
} from "@kashscript/identity-core";
import { readCountersigned } from "../../src/attestation";
import { sha256Hex } from "../../src/chain";
import {
  COUNTERSIGN_BUNDLE_FORMAT,
  DST_COUNTERSIGN_ACCEPTANCE,
  DST_COUNTERSIGN_REQUEST,
  countersignRequestDigest,
  verifyCountersignBundle,
  type CountersignBundle,
  type CountersignVerifyReport,
} from "../../src/countersign";
import { pae, signEnvelope, type DsseEnvelope } from "../../src/dsse";
import { base64ToBytes, bytesToBase64, signRaw } from "../../src/ed25519";
import {
  SESSION_EVENT_SPEC,
  SESSION_RECEIPT_FORMAT,
  sessionGenesisSha256,
  signSessionEvent,
  verifySessionReceipt,
  type SessionEventPayload,
} from "../../src/exchange";
import { HOLDER_EXPORT_FORMAT, makeKeyResolver, verifyHeldRecord, verifyHolderExport, type HeldRecord, type HolderExport } from "../../src/holder";
import { buildCohortClaim, cohortSubject, verifyCohortRecord } from "../../src/profiles";
import { DST_KEY_CLAIM, draftHelperClaim, signHelperSet, verifyKeyClaim, withApprovals, type SuccessionSigner } from "../../src/succession";
import { fromNobody, twinOf } from "./p256";
import { FIELDS, HONEST, REFUSED, bundleOf, person, phone } from "./shapes";

const PKG = join(import.meta.dir, "..", "..");
const WIN = process.platform === "win32";
const SLOW = 60_000;

const FIX = join(import.meta.dir, "fixtures");
type Expected = { must: "no" | "both"; requester: string; signed: string[]; ghosts: string[]; countersigner: string | null };
const EXPECTED = JSON.parse(readFileSync(join(FIX, "expected.json"), "utf8")) as Record<string, Expected>;
const NAMES = Object.keys(EXPECTED);
const fixture = (name: string): CountersignBundle => JSON.parse(readFileSync(join(FIX, `${name}.json`), "utf8")) as CountersignBundle;
const rel = (name: string): string => `test/ks-h1/fixtures/${name}.json`;
const sorted = (a: readonly string[]): string[] => [...a].sort();
const LEFT_OUT = /not counted/;

function heldOnly(r: CountersignVerifyReport, e: { signed: readonly string[]; ghosts: readonly string[] }): void {
  for (const g of e.ghosts) expect(r.subjectVerifiedKeyids).not.toContain(g);
  for (const k of r.subjectVerifiedKeyids) expect(e.signed).toContain(k);
  expect(r.independentSignatureCount).toBe(r.subjectVerifiedKeyids.length);
}

describe("KS-H1 · WS-7's three kinds of file", () => {
  it("there are three, made once, with every key nobody holds written down", () => {
    expect(sorted(NAMES)).toEqual(["one-key-and-a-key-nobody-holds", "one-key-and-another-nobody-holds", "two-parties-and-keys-nobody-holds"]);
    for (const n of NAMES) expect(EXPECTED[n]!.ghosts.length).toBeGreaterThan(0);
  });

  for (const name of NAMES.filter((n) => EXPECTED[n]!.must === "no")) {
    it(`${name}: refused as KEY_NOT_SHOWN_HELD, one key counted`, async () => {
      const r = await verifyCountersignBundle(fixture(name));
      expect(r.ok).toBe(false);
      expect(r.reason).toBe("KEY_NOT_SHOWN_HELD");
      expect(r.twoSignatureProof).toBe(false);
      expect(r.subjectVerifiedKeyids).toEqual(EXPECTED[name]!.signed);
      expect(r.independentSignatureCount).toBe(1);
      expect(r.subjectSignatureOk).toBe(true);
      heldOnly(r, EXPECTED[name]!);
      expect(r.notes.some((n) => LEFT_OUT.test(n))).toBe(true);
    });

    it(`${name}: the requester did not sign, and the note that says so names only the key counted`, async () => {
      const r = await verifyCountersignBundle(fixture(name));
      expect(r.requesterSignedSubject).toBe(false);
      const note = r.notes.find((n) => n.startsWith("the requester did not sign the subject"));
      expect(note).toBeDefined();
      for (const k of EXPECTED[name]!.signed) expect(note).toContain(k);
      for (const g of EXPECTED[name]!.ghosts) expect(note).not.toContain(g);
    });
  }

  it("two-parties-and-keys-nobody-holds: still signed by both, the two who signed counted and nobody else", async () => {
    const e = EXPECTED["two-parties-and-keys-nobody-holds"]!;
    const r = await verifyCountersignBundle(fixture("two-parties-and-keys-nobody-holds"));
    expect(r.ok).toBe(true);
    expect(r.reason).toBeNull();
    expect(r.twoSignatureProof).toBe(true);
    expect(sorted(r.subjectVerifiedKeyids)).toEqual(sorted(e.signed));
    expect(r.independentSignatureCount).toBe(2);
    expect(r.requesterSignedSubject).toBe(true);
    expect(r.acceptances.find((a) => a.countersignerDid === e.countersigner)).toMatchObject({ ok: true, independent: true, countersignedSubject: true });
    heldOnly(r, e);
    const note = r.notes.find((n) => LEFT_OUT.test(n));
    expect(note).toBeDefined();
    for (const g of e.ghosts) expect(note).toContain(g);
  });
});

/* ── every other path that counts ──────────────────────────────────────── */

const T0 = Math.floor(Date.UTC(2026, 8, 26, 12) / 1000);
function held(kind: "countersign-bundle" | "dsse", value: unknown, issuer: string, attestation: "countersigned" | "issuer-signed"): HeldRecord {
  return {
    manifest: {
      recordId: "0".repeat(64),
      issuer,
      relationship: issuer,
      type: { tag: "application/vnd.indorania.practice+json", family: "dsse-type", attestation },
      receivedAtUnix: T0 + 600,
      expiresAtUnix: null,
      retentionSource: "none-declared",
      status: null,
      listing: "unlisted",
      keptUnlistedAtUnix: T0 + 600,
    },
    artifact: { kind, value } as HeldRecord["artifact"],
  } as HeldRecord;
}
const ctx = () => ({ resolveKey: makeKeyResolver(new Map(), new Map()), trustLists: [], statusLists: [], revocations: [], nowSec: T0 + 700, exportedAtUnix: null });

describe("KS-H1 · the holder", () => {
  for (const name of ["one-key-and-a-key-nobody-holds", "one-key-and-another-nobody-holds", "two-parties-and-keys-nobody-holds"]) {
    it(`${name}: a wallet holds it as the kernel counts it`, async () => {
      const e = EXPECTED[name]!;
      const r = await verifyHeldRecord(held("countersign-bundle", fixture(name), e.requester, "countersigned"), ctx());
      for (const g of e.ghosts) expect(r.keySources.map((k) => k.keyid)).not.toContain(g);
      if (e.must === "no") {
        expect(r.signatureOk).toBe(false);
        expect(r.attestation).not.toBe("countersigned");
        expect(r.ok).toBe(false);
      } else {
        expect(r.signatureOk).toBe(true);
        expect(r.attestation).toBe("countersigned");
        expect(sorted(r.keySources.map((k) => k.keyid))).toEqual(sorted(e.signed));
      }
    });
  }

  it("an export holding all three: only the two-party record is countersigned", async () => {
    const records = NAMES.map((n) => held("countersign-bundle", fixture(n), EXPECTED[n]!.requester, "countersigned"));
    const x: HolderExport = { formatVersion: HOLDER_EXPORT_FORMAT, exportedAtUnix: T0 + 800, records, keySuccession: [], trustLists: [], statusLists: [], revocations: [], heldKeys: [], encryptedKeyBackup: null };
    const r = await verifyHolderExport(x, { nowSec: T0 + 900 });
    expect(r.records).toHaveLength(3);
    const by = Object.fromEntries(NAMES.map((n, i) => [n, r.records[i]!]));
    expect(by["one-key-and-a-key-nobody-holds"]!.attestation).not.toBe("countersigned");
    expect(by["one-key-and-another-nobody-holds"]!.attestation).not.toBe("countersigned");
    expect(by["two-parties-and-keys-nobody-holds"]!.attestation).toBe("countersigned");
    expect(r.ok).toBe(false);
  });

  it("a bare envelope that one key signed, with a key nobody holds beside it, is not said to count as countersigned", async () => {
    const a = await generateKeyPair();
    const record = { practice: true, note: "Practice record — not a real-world fact." };
    const env = await signEnvelope(record, "application/vnd.indorania.practice+json", { keyid: deriveDid(a.publicKey), privateKey: a.privateKey, publicKey: a.publicKey });
    const n = await fromNobody(pae(env.payloadType, base64ToBytes(env.payload)), "a bare envelope");
    const padded: DsseEnvelope = { ...env, signatures: [...env.signatures, { keyid: deriveDidP256(n.publicKey), sig: bytesToBase64(ecdsaRawToDer(n.raw)) }] };
    const r = await verifyHeldRecord(held("dsse", padded, deriveDid(a.publicKey), "issuer-signed"), ctx());
    expect(r.signatureOk).toBe(true);
    expect(r.notes.join(" | ")).not.toContain("would count as countersigned");
    // Two keys somebody holds still get the note, as before.
    const b = await generateKeyPair();
    const second = await signEnvelope(record, env.payloadType, { keyid: deriveDid(b.publicKey), privateKey: b.privateKey, publicKey: b.publicKey });
    const both: DsseEnvelope = { ...env, signatures: [...env.signatures, ...second.signatures] };
    const r2 = await verifyHeldRecord(held("dsse", both, deriveDid(a.publicKey), "issuer-signed"), ctx());
    expect(r2.notes.join(" | ")).toContain("would count as countersigned");
  });
});

describe("KS-H1 · copies: a key nobody holds is never a party who may issue one", () => {
  for (const name of ["one-key-and-a-key-nobody-holds", "one-key-and-another-nobody-holds", "two-parties-and-keys-nobody-holds"]) {
    it(name, async () => {
      const e = EXPECTED[name]!;
      const r = await readCountersigned(fixture(name));
      for (const g of e.ghosts) expect(r.eligibleIssuers).not.toContain(g);
    });
  }
});

/* ── the cohort profile: a refusal never turns into a yes ──────────────── */

interface Party extends KashKeyPair {
  readonly did: string;
}
async function edParty(): Promise<Party> {
  const kp = await generateKeyPair();
  return { ...kp, did: deriveDid(kp.publicKey) };
}
const FINISHED = "2026-09-25T12:00:00.000Z";
const FINISHED_UNIX = Date.parse(FINISHED) / 1000;

async function cohortRecord(): Promise<{ bundle: CountersignBundle; teacher: Party; station: Party }> {
  const holder = await edParty();
  const teacher = await edParty();
  const station = await edParty();
  const claim = buildCohortClaim({
    holderDid: holder.did,
    teacherOrgDid: teacher.did,
    stationDid: station.did,
    syllabus: { id: `${teacher.did}/syllabus/web-foundations`, version: "1.0", hash: await sha256Hex(new TextEncoder().encode("syllabus 1.0 (practice)")) },
    finishedAt: FINISHED,
    expiresAt: "2029-09-25T12:00:00.000Z",
  });
  const subject = cohortSubject(claim);
  const payloadBytes = base64ToBytes(subject.payload);
  const digest = await sha256Hex(payloadBytes);
  const issuedAtUnix = FINISHED_UNIX + 3_600;
  const body = {
    requestId: `csr_${"c1".repeat(16)}`,
    requesterDid: teacher.did,
    subjectPayloadType: subject.payloadType,
    subjectDigestSha256: digest,
    statement: "Countersign that the holder of the key named in this record finished the cohort under this syllabus version.",
    disclosures: [{ label: "Syllabus", value: "web-foundations, version 1.0" }],
    nonceB64: bytesToBase64(new Uint8Array(32).fill(7)),
    issuedAtUnix,
    expiresAtUnix: issuedAtUnix + 14 * 86_400,
    relationshipContext: "cohort-demo",
    withdrawalFeed: null,
  };
  const header = { typ: "countersign-request", v: 1 };
  const request = { header, body, signature: await signEvent(header, body, teacher.privateKey, { dst: DST_COUNTERSIGN_REQUEST }) };
  const requestDigestSha256 = await countersignRequestDigest(request);
  const signatures = [...subject.signatures];
  const acceptances = [];
  for (const by of [teacher, station]) {
    signatures.push({ keyid: by.did, sig: bytesToBase64(await signRaw(pae(subject.payloadType, payloadBytes), by.privateKey, by.publicKey)) });
    const accBody = { act: "countersign" as const, requestId: body.requestId, requestDigestSha256, subjectPayloadType: subject.payloadType, subjectDigestSha256: digest, countersignerDid: by.did, keyCustody: "subject-generated" as const, signedAtUnix: issuedAtUnix + 60 };
    const accHeader = { typ: "countersign", v: 1 };
    acceptances.push({ header: accHeader, body: accBody, signature: await signEvent(accHeader, accBody, by.privateKey, { dst: DST_COUNTERSIGN_ACCEPTANCE }) });
  }
  return { bundle: { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: { ...subject, signatures }, request, acceptances, withdrawal: null } as CountersignBundle, teacher, station };
}

describe("KS-H1 · the cohort profile", () => {
  it("a key nobody holds written onto a cohort record is still somebody else's signature there, and is not counted", async () => {
    const { bundle } = await cohortRecord();
    const honest = await verifyCohortRecord(bundle);
    expect(honest.ok).toBe(true);
    const message = pae(bundle.subject.payloadType, base64ToBytes(bundle.subject.payload));
    const n = await fromNobody(message, "a cohort record");
    const ghost = deriveDidP256(n.publicKey);
    const padded = { ...bundle, subject: { ...bundle.subject, signatures: [...bundle.subject.signatures, { keyid: ghost, sig: bytesToBase64(ecdsaRawToDer(n.raw)) }] } };
    const r = await verifyCohortRecord(padded);
    expect(r.ok).toBe(false);
    expect(r.violations.some((v) => v.code === "UNEXPECTED_SIGNER" && v.path === "subject.signatures")).toBe(true);
    expect(r.countersign.subjectVerifiedKeyids).not.toContain(ghost);
    expect(r.countersign.independentSignatureCount).toBe(2);
  });
});

/* ── the command line, under node from dist and under bun from source ── */

function run(cmd: "node" | "bun", name: string): { status: number | null; out: string } {
  const args = cmd === "node" ? ["dist/bin/attest.js", "verify", rel(name)] : ["src/bin/attest.ts", "verify", rel(name)];
  const r = spawnSync(cmd, args, { cwd: PKG, encoding: "utf8", shell: WIN });
  return { status: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

describe("KS-H1 · attest verify", () => {
  beforeAll(() => {
    const b = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
    if (b.status !== 0) throw new Error(`build:bin failed: ${b.stderr || b.stdout}`);
  }, SLOW);

  for (const cmd of ["node", "bun"] as const) {
    for (const name of ["one-key-and-a-key-nobody-holds", "one-key-and-another-nobody-holds"]) {
      it(`${cmd}: ${name} is refused, exit 1, one key counted`, () => {
        const r = run(cmd, name);
        expect(r.status).toBe(1);
        expect(r.out).toContain("signatures on it   : 1 distinct key(s) over the same bytes");
        expect(r.out).toContain("two-signature proof: NO");
        expect(r.out).toMatch(LEFT_OUT);
        expect(r.out).toContain("RESULT: FAIL");
        for (const g of EXPECTED[name]!.ghosts) expect(r.out).not.toContain(`countersigned by   : ${g}`);
      }, SLOW);
    }
    it(`${cmd}: two-parties-and-keys-nobody-holds passes, two keys counted`, () => {
      const r = run(cmd, "two-parties-and-keys-nobody-holds");
      expect(r.status).toBe(0);
      expect(r.out).toContain("signatures on it   : 2 distinct key(s) over the same bytes");
      expect(r.out).toContain("two-signature proof: yes");
      expect(r.out).toContain("RESULT: PASS");
    }, SLOW);
  }
});

/* ── the paths that were bound already, held to it ─────────────────────── */

describe("KS-H1 · paths already bound by naming", () => {
  it("a session receipt: a key nobody holds beside the establishment's signature is a foreign signer, never the person", async () => {
    const est = await generateP256KeyPair();
    const per = await generateKeyPair();
    const estDid = deriveDidP256(est.publicKey);
    const perDid = deriveDid(per.publicKey);
    const sessionId = "ses_ksh1";
    const payload: SessionEventPayload = {
      spec: SESSION_EVENT_SPEC,
      sessionId,
      seq: 0,
      prevSha256: await sessionGenesisSha256(sessionId),
      kind: "open",
      atUnix: T0,
      by: "establishment",
      body: { profile: "flow+process", parties: { establishment: estDid, person: perDid }, consent: { records: [], asks: [] }, place: "a desk" },
    } as SessionEventPayload;
    const line = await signSessionEvent(payload, { keyid: estDid, alg: "ES256", privateKey: est.privateKey, publicKey: est.publicKey });
    const raw = ecdsaDerToRaw(base64ToBytes(line.signatures[0]!.sig));
    const twin = await twinOf(pae(line.payloadType, base64ToBytes(line.payload)), raw, est.publicKey);
    const withTwin: DsseEnvelope = { ...line, signatures: [...line.signatures, { keyid: deriveDidP256(twin), sig: line.signatures[0]!.sig }] };
    const receipt = { formatVersion: SESSION_RECEIPT_FORMAT, sessionId, profile: "flow+process", parties: { establishment: estDid, person: perDid }, events: [withTwin], anchor: null };
    const r = await verifySessionReceipt(receipt as never, { nowSec: T0 + 10 });
    expect(r.proof).toBe(false);
    expect(r.state).toBe("pending");
    expect(r.faults.map((f) => f.fault)).toContain("FOREIGN_SIGNER");
  }, SLOW);

  it("a helper quorum: the key a helper's approval also fits is not one of the helpers the prior key named", async () => {
    const ed = async () => {
      const k = await generateKeyPair();
      return { k, did: deriveDid(k.publicKey) };
    };
    const prior = await ed();
    const h0 = await generateP256KeyPair();
    const h0Did = deriveDidP256(h0.publicKey);
    const h1 = await ed();
    const h2 = await ed();
    const successor = await generateP256KeyPair();
    const sE = (x: { k: KashKeyPair; did: string }): SuccessionSigner => ({ alg: "ed25519", did: x.did, privateKey: x.k.privateKey });
    const set = await signHelperSet({ subject: sE(prior), helpers: [h0Did, h1.did, h2.did], need: 2, sequence: 1, issuedAtUnix: T0 - 1000, expiresAtUnix: null });
    const draft = await draftHelperClaim({ helperSet: set, successor: { alg: "es256", did: deriveDidP256(successor.publicKey), privateKey: successor.privateKey, publicKey: successor.publicKey }, claimedAtUnix: T0 });
    const sig = await signEventWith(draft.header, draft.body, { alg: "es256", privateKey: h0.privateKey, publicKey: h0.publicKey }, { dst: DST_KEY_CLAIM, encoding: "hex" });
    const raw = Uint8Array.from(sig.sig.match(/../g)!, (h) => Number.parseInt(h, 16));
    const twin = await twinOf(kashEventSigningInput(draft.header, draft.body, DST_KEY_CLAIM), raw, h0.publicKey);
    const claim = withApprovals(draft, [{ did: h0Did, signature: sig }, { did: deriveDidP256(twin), signature: sig }]);
    const r = await verifyKeyClaim(claim);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("BELOW_QUORUM");
    expect(r.helpers).toMatchObject({ counted: 1 });
  }, SLOW);
});

/* ── WS-7's shapes, remade: the refused, the fields, the honest ────────── */

describe("KS-H1 · records made to look signed by two", () => {
  for (const [name, make] of Object.entries(REFUSED)) {
    it(name, async () => {
      const m = await make();
      const r = await verifyCountersignBundle(m.bundle);
      expect(r.twoSignatureProof).toBe(false);
      expect(r.ok).toBe(false);
      expect(["KEY_NOT_SHOWN_HELD", "NOT_COUNTERSIGNED"]).toContain(r.reason!);
      expect(r.independentSignatureCount).toBeLessThan(2);
      heldOnly(r, m);
    }, SLOW);
  }
  it("where two or more keys verify and fewer than two are held, the reason is KEY_NOT_SHOWN_HELD", async () => {
    const r = await verifyCountersignBundle((await REFUSED["one key on the record, and the other key its one signature fits, asked for by a third"]()).bundle);
    expect(r.reason).toBe("KEY_NOT_SHOWN_HELD");
    const r2 = await verifyCountersignBundle((await REFUSED["one key on the record and every key its signature can be made to fit, asked for by another phone"]()).bundle);
    expect(r2.reason).toBe("KEY_NOT_SHOWN_HELD");
  }, SLOW);
});

describe("KS-H1 · no field of the report names a key nobody holds as a signer", () => {
  it("an acceptance in its name, which cannot verify: countersignedSubject is false", async () => {
    const m = await FIELDS["an honest record, and an acceptance in the name of a key nobody holds, which cannot verify"]();
    const r = await verifyCountersignBundle(m.bundle);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("ACCEPTANCE_SIGNATURE_INVALID");
    const theirs = r.acceptances.find((a) => a.countersignerDid === m.ghosts[0]);
    expect(theirs).toMatchObject({ acceptanceSignatureOk: false, countersignedSubject: false });
    heldOnly(r, m);
    expect(r.independentSignatureCount).toBe(2);
  }, SLOW);
  it("a request in its name, which cannot verify: requesterSignedSubject is false", async () => {
    const m = await FIELDS["a request in the name of a key nobody holds, which cannot verify"]();
    const r = await verifyCountersignBundle(m.bundle);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("REQUEST_SIGNATURE_INVALID");
    expect(r.requesterDid).toBe(m.ghosts[0]!);
    expect(r.requesterSignedSubject).toBe(false);
    heldOnly(r, m);
  }, SLOW);
});

describe("KS-H1 · records two holders really signed count as they did", () => {
  for (const [name, make] of Object.entries(HONEST)) {
    it(name, async () => {
      const m = await make();
      const r = await verifyCountersignBundle(m.bundle);
      expect(r.reason).toBeNull();
      expect(r.ok).toBe(true);
      expect(r.twoSignatureProof).toBe(true);
      expect(sorted(r.subjectVerifiedKeyids)).toEqual(sorted(m.signed));
      expect(r.independentSignatureCount).toBe(m.signed.length);
      expect(r.notes.some((n) => LEFT_OUT.test(n))).toBe(false);
      expect(r.acceptances.find((a) => a.countersignerDid === m.countersigner)).toMatchObject({ ok: true, independent: true });
    }, SLOW);
  }

  it("one phone has signed and nothing names it yet: its one signature is still counted, never lowered to none", async () => {
    const r = await person();
    const a = await phone();
    const m = await bundleOf({ requester: r, signers: [a], acceptors: [] });
    const v = await verifyCountersignBundle(m.bundle);
    expect(v.reason).toBe("NOT_COUNTERSIGNED");
    expect(v.subjectVerifiedKeyids).toEqual(m.signed);
    expect(v.independentSignatureCount).toBe(1);
    expect(v.notes.some((n) => LEFT_OUT.test(n))).toBe(false);
  }, SLOW);

  it("one side has signed, and keys nobody holds are written beside it: still waiting, one key counted", async () => {
    const a = await phone();
    const m = await bundleOf({ requester: a, signers: [a], acceptors: [], ghosts: ["twin", "nobody"] });
    const v = await verifyCountersignBundle(m.bundle);
    expect(v.reason).toBe("NOT_COUNTERSIGNED");
    expect(v.subjectVerifiedKeyids).toEqual(m.signed);
    expect(v.independentSignatureCount).toBe(1);
  }, SLOW);

  it("a payload that is not JSON is still judged by its bytes: a P-256 key the bytes name counts", async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    const text = new TextEncoder().encode(`done by ${a.id}, accepted by the other side`);
    const env = { payloadType: "application/vnd.indorania.practice+json", payload: bytesToBase64(text), signatures: [] as { keyid: string; sig: string }[] };
    const message = pae(env.payloadType, text);
    const { signP256 } = await import("@kashscript/identity-core");
    for (const s of [a, b]) env.signatures.push({ keyid: s.id, sig: bytesToBase64(ecdsaRawToDer(await signP256(message, s.keys.privateKey, s.keys.publicKey))) });
    const m = await bundleOf({ requester: r, signers: [b], acceptors: [b] });
    const digest = await sha256Hex(text);
    // Re-ask over these bytes, and let b accept: a is named in them, b accepted.
    const body = { ...(m.bundle.request.body as object), subjectDigestSha256: digest } as Record<string, unknown>;
    const header = m.bundle.request.header as Record<string, unknown>;
    const request = { header, body, signature: await signEvent(header, body, r.keys.privateKey, { dst: DST_COUNTERSIGN_REQUEST }) };
    const accBody = { ...(m.bundle.acceptances[0]!.body as object), requestDigestSha256: await countersignRequestDigest(request as never), subjectDigestSha256: digest } as Record<string, unknown>;
    const accHeader = m.bundle.acceptances[0]!.header as Record<string, unknown>;
    const acceptance = { header: accHeader, body: accBody, signature: await signEventWith(accHeader, accBody, { alg: "es256", privateKey: b.keys.privateKey, publicKey: b.keys.publicKey }, { dst: DST_COUNTERSIGN_ACCEPTANCE }) };
    const v = await verifyCountersignBundle({ formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: env, request, acceptances: [acceptance] } as never);
    expect(v.ok).toBe(true);
    expect(v.independentSignatureCount).toBe(2);
  }, SLOW);
});
