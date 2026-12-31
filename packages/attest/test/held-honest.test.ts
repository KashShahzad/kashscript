// KS-H1: attest counts a signer only when somebody is shown to hold its key — an Ed25519 key, or a P-256 key that something it
// signed names (the record, the request or an acceptance). Honest bundles report exactly what they reported before; a P-256
// key that neither asked nor accepted, on a record that does not name it, is not counted; and a profile that refuses an extra
// signer keeps refusing it.

import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  deriveDid,
  deriveDidP256,
  ecdsaRawToDer,
  generateKeyPair,
  generateP256KeyPair,
  signEvent,
  signEventWith,
  signP256,
  type KashKeyPair,
} from "@kashscript/identity-core";
import { sha256Hex } from "../src/chain";
import {
  COUNTERSIGN_BUNDLE_FORMAT,
  DST_COUNTERSIGN_ACCEPTANCE,
  DST_COUNTERSIGN_REQUEST,
  countersignRequestDigest,
  verifyCountersignBundle,
  type CountersignBundle,
  type CountersignFailureReason,
} from "../src/countersign";
import { pae } from "../src/dsse";
import { base64ToBytes, bytesToBase64, signRaw } from "../src/ed25519";
import { buildCohortClaim, cohortSubject, verifyCohortRecord } from "../src/profiles";

const HONEST = join(import.meta.dir, "vectors", "held-honest");
/** What KS-B2 added to a report: every fault, and each acceptance's place in the bundle. Pinned in `added.json`. */
const ADDED = ["reasons", "index"];

describe("honest bundles report what they reported before (vectors/held-honest)", () => {
  const files = readdirSync(HONEST).filter((f) => f.endsWith(".bundle.json")).sort();
  const added = JSON.parse(readFileSync(join(HONEST, "added.json"), "utf8")) as Record<string, { reasons: readonly CountersignFailureReason[]; index: number[] }>;
  it("six of them", () => expect(files).toHaveLength(6));
  for (const file of files) {
    it(file, async () => {
      const report = await verifyCountersignBundle(JSON.parse(readFileSync(join(HONEST, file), "utf8")) as CountersignBundle);
      const pinned: unknown = JSON.parse(readFileSync(join(HONEST, file.replace(/\.bundle\.json$/, ".report.json")), "utf8"));
      expect(JSON.stringify(report, (key, value: unknown) => (ADDED.includes(key) ? undefined : value))).toBe(JSON.stringify(pinned));
      expect(report.ok).toBe(true);
      expect(report.twoSignatureProof).toBe(true);
      // What KS-B2 added is pinned beside them (KS-B3): an honest bundle has no fault, and its acceptances stand in the bundle's order.
      expect({ reasons: report.reasons, index: report.acceptances.map((a) => a.index) }).toEqual(added[file.replace(/\.bundle\.json$/, "")]!);
    });
  }
});

/* ── real keys only: what the rule costs, and what it keeps ────────────── */

const TYPE = "application/vnd.indorania.practice+json";
const AT = Math.floor(Date.UTC(2026, 8, 26, 12) / 1000);
type Key = { readonly id: string; readonly kind: "ed25519" | "p256"; readonly privateKey: Uint8Array; readonly publicKey: Uint8Array };
async function org(): Promise<Key> {
  const k = await generateKeyPair();
  return { id: deriveDid(k.publicKey), kind: "ed25519", ...k };
}
async function phone(): Promise<Key> {
  const k = await generateP256KeyPair();
  return { id: deriveDidP256(k.publicKey), kind: "p256", ...k };
}
const eventBy = (header: Record<string, unknown>, body: unknown, k: Key, dst: string) =>
  k.kind === "ed25519" ? signEvent(header, body, k.privateKey, { dst: dst as never }) : signEventWith(header, body, { alg: "es256", privateKey: k.privateKey, publicKey: k.publicKey }, { dst: dst as never });

/** A practice record the signers sign, the requester asks about, and the acceptors accept. */
async function bundle(requester: Key, signers: readonly Key[], acceptors: readonly Key[], names: readonly string[] = []): Promise<CountersignBundle> {
  const payload = new TextEncoder().encode(JSON.stringify({ practice: true, note: "Practice record — not a real-world fact.", ...(names.length > 0 ? { actors: names } : {}) }));
  const message = pae(TYPE, payload);
  const signatures = [];
  for (const s of signers) {
    const sig = s.kind === "ed25519" ? await signRaw(message, s.privateKey, s.publicKey) : ecdsaRawToDer(await signP256(message, s.privateKey, s.publicKey));
    signatures.push({ keyid: s.id, sig: bytesToBase64(sig) });
  }
  const digest = await sha256Hex(payload);
  const body = {
    requestId: `csr_${"ab".repeat(16)}`,
    requesterDid: requester.id,
    subjectPayloadType: TYPE,
    subjectDigestSha256: digest,
    statement: "Practice: both sides sign this record.",
    disclosures: [],
    nonceB64: bytesToBase64(new Uint8Array(32).fill(3)),
    issuedAtUnix: AT - 60,
    expiresAtUnix: AT + 86_400,
    relationshipContext: "practice",
    withdrawalFeed: null,
  };
  const header = { type: "countersign-request", version: 1 };
  const request = { header, body, signature: await eventBy(header, body, requester, DST_COUNTERSIGN_REQUEST) };
  const acceptances = [];
  for (const a of acceptors) {
    const accHeader = { type: "countersign-acceptance", version: 1 };
    const accBody = { act: "countersign" as const, requestId: body.requestId, requestDigestSha256: await countersignRequestDigest(request as never), subjectPayloadType: TYPE, subjectDigestSha256: digest, countersignerDid: a.id, keyCustody: "subject-generated" as const, signedAtUnix: AT };
    acceptances.push({ header: accHeader, body: accBody, signature: await eventBy(accHeader, accBody, a, DST_COUNTERSIGN_ACCEPTANCE) });
  }
  return { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: { payloadType: TYPE, payload: bytesToBase64(payload), signatures }, request, acceptances } as unknown as CountersignBundle;
}

describe("a P-256 key counts when something it signed names it", () => {
  it("an organisation asks, two phones sign, one accepts, and the record names neither: one key is counted, and the bundle says why", async () => {
    const r = await org();
    const a = await phone();
    const b = await phone();
    const v = await verifyCountersignBundle(await bundle(r, [a, b], [b]));
    expect(v.ok).toBe(false);
    expect(v.reason).toBe("KEY_NOT_SHOWN_HELD");
    expect(v.subjectVerifiedKeyids).toEqual([b.id]);
    expect(v.independentSignatureCount).toBe(1);
    expect(v.twoSignatureProof).toBe(false);
    expect(v.notes.join(" | ")).toContain(a.id);
  });

  it("the same record naming the phone that did not accept: both are counted", async () => {
    const r = await org();
    const a = await phone();
    const b = await phone();
    const v = await verifyCountersignBundle(await bundle(r, [a, b], [b], [a.id]));
    expect(v.ok).toBe(true);
    expect(v.subjectVerifiedKeyids).toEqual([a.id, b.id]);
    expect(v.independentSignatureCount).toBe(2);
  });

  it("the phone that asks is shown to hold its key by its own request; an Ed25519 key needs nothing more", async () => {
    const a = await phone();
    const e = await org();
    const v = await verifyCountersignBundle(await bundle(a, [a, e], [e]));
    expect(v.ok).toBe(true);
    expect(v.independentSignatureCount).toBe(2);
    expect(v.requesterSignedSubject).toBe(true);
  });
});

describe("the acceptances' own signatures are read first, and the first fault in bundle order is still the reason", () => {
  it("a malformed acceptance after one that does not check, and before it", async () => {
    const b = await phone();
    const honest = await bundle(await org(), [await org(), b], [b]);
    const acc = honest.acceptances[0]!;
    const tampered = { ...acc, body: { ...acc.body, signedAtUnix: acc.body.signedAtUnix + 1 } };
    const after = await verifyCountersignBundle({ ...honest, acceptances: [tampered, 42] } as unknown as CountersignBundle);
    expect(after.reason).toBe("ACCEPTANCE_SIGNATURE_INVALID");
    const before = await verifyCountersignBundle({ ...honest, acceptances: [42, tampered] } as unknown as CountersignBundle);
    expect(before.reason).toBe("MALFORMED_BUNDLE");
  });
});

describe("a profile that refuses an extra signer keeps refusing it", () => {
  interface Party extends KashKeyPair {
    readonly did: string;
  }
  const party = async (): Promise<Party> => {
    const k = await generateKeyPair();
    return { ...k, did: deriveDid(k.publicKey) };
  };

  it("a cohort record with a third, real P-256 signature that nothing names: still UNEXPECTED_SIGNER, and that key is not counted", async () => {
    const [holder, teacher, station] = [await party(), await party(), await party()];
    const finished = "2026-09-25T12:00:00.000Z";
    const claim = buildCohortClaim({
      holderDid: holder.did,
      teacherOrgDid: teacher.did,
      stationDid: station.did,
      syllabus: { id: `${teacher.did}/syllabus/web-foundations`, version: "1.0", hash: await sha256Hex(new TextEncoder().encode("syllabus 1.0 (practice)")) },
      finishedAt: finished,
      expiresAt: "2029-09-25T12:00:00.000Z",
    });
    const subject = cohortSubject(claim);
    const payloadBytes = base64ToBytes(subject.payload);
    const digest = await sha256Hex(payloadBytes);
    const issuedAtUnix = Date.parse(finished) / 1000 + 3_600;
    const body = {
      requestId: `csr_${"c2".repeat(16)}`,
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
    const message = pae(subject.payloadType, payloadBytes);
    const signatures = [...subject.signatures];
    const acceptances = [];
    for (const by of [teacher, station]) {
      signatures.push({ keyid: by.did, sig: bytesToBase64(await signRaw(message, by.privateKey, by.publicKey)) });
      const accBody = { act: "countersign" as const, requestId: body.requestId, requestDigestSha256, subjectPayloadType: subject.payloadType, subjectDigestSha256: digest, countersignerDid: by.did, keyCustody: "subject-generated" as const, signedAtUnix: issuedAtUnix + 60 };
      const accHeader = { typ: "countersign", v: 1 };
      acceptances.push({ header: accHeader, body: accBody, signature: await signEvent(accHeader, accBody, by.privateKey, { dst: DST_COUNTERSIGN_ACCEPTANCE }) });
    }
    const third = await phone();
    signatures.push({ keyid: third.id, sig: bytesToBase64(ecdsaRawToDer(await signP256(message, third.privateKey, third.publicKey))) });
    const record = { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: { ...subject, signatures }, request, acceptances, withdrawal: null };
    const r = await verifyCohortRecord(record);
    expect(r.ok).toBe(false);
    expect(r.violations.some((v) => v.code === "UNEXPECTED_SIGNER" && v.path === "subject.signatures" && v.message.includes(third.id))).toBe(true);
    expect(r.countersign.ok).toBe(true);
    expect(r.countersign.subjectVerifiedKeyids).not.toContain(third.id);
    expect(r.countersign.independentSignatureCount).toBe(2);
  });
});
