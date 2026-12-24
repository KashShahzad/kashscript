/**
 * KS-A1, step 1 (ADR-0050 §2): `decision.declared/1`, an organisation's own assurance on one receipt, as a
 * profile of the one record type. The conformance cases (`specs/attestation/tck/decision.declared@1`) reach
 * their results; the reader's own refusals — the signers, a receipt presented beside it — are made here with
 * fresh keys; and the worked example (`specs/attestation/examples/decision-declared/`, generated once by
 * `scripts/declared-decision-example.ts`) is what the spec says it is. KS-A1b: the signed conformance cases
 * (`records.json` beside the bodies, written once by `scripts/declared-decision-records.ts`) reach theirs.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalizeBytes, deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64 } from "../src/ed25519";
import { hexToBytes } from "../src/chain";
import { pae, parseEnvelope, signEnvelope, type DsseEnvelope, type DsseSigner } from "../src/dsse";
import { signBytes, type VerifyKey } from "../src/signing";
import { TRUST_LIST_FORMAT, recordIdOf, signTrustList, verifyTrustList, type TrustListPayload } from "../src/holder";
import {
  ATTESTATION_DST,
  DECLARED_DECISION_PROFILE,
  DECLARED_DECISION_STATEMENT,
  checkDeclaredDecision,
  isDeclaredDecision,
  payloadSha256,
  verifyAttestationRecord,
  verifyDeclaredDecision,
  type AttestationBody,
  type DeclaredDecisionFaultCode,
  type DeclaredDecisionProblemCode,
} from "../src/attestation";

const SPECS = join(import.meta.dir, "..", "..", "..", "specs");
const EXAMPLES = join(SPECS, "attestation", "examples");
const TCK = join(SPECS, "attestation", "tck", "decision.declared@1", "cases.json");
const readJson = <T = unknown>(...p: string[]): T => JSON.parse(readFileSync(join(...p), "utf8")) as T;
const NOW = 1_795_100_000;
const DAY = 86_400;
const WEB = "did:web:declarer.example";

type Party = KashKeyPair & { readonly did: string; readonly keyid: string };
async function party(): Promise<Party> {
  const k = await generateKeyPair();
  const did = deriveDid(k.publicKey);
  return { ...k, did, keyid: did };
}
const webSigner = (k: KashKeyPair, keyid = WEB): DsseSigner => ({ keyid, privateKey: k.privateKey, publicKey: k.publicKey });
/** The caller's key for a did:web, which it fetched itself: this reader never fetches. */
const webKey = (k: KashKeyPair, did = WEB) => (keyid: string): VerifyKey | null => (keyid.split("#")[0] === did ? k.publicKey : null);

async function withSignature(e: DsseEnvelope, signer: DsseSigner): Promise<DsseEnvelope> {
  const sig = await signBytes(signer, pae(e.payloadType, base64ToBytes(e.payload)), "der");
  return { ...e, signatures: [...e.signatures, { keyid: signer.keyid, sig: bytesToBase64(sig) }] };
}
/** A receipt, as the record of truth is made: the counterparty signs, then the issuer. */
async function receiptOf(issuer: DsseSigner & { readonly did?: string }, issuerDid: string, client: Party): Promise<DsseEnvelope> {
  const body: AttestationBody = {
    issuer: issuerDid,
    kind: "receipt",
    outcome: "accepted",
    reference: { kind: "artefact", sha256: "3f1c9a52e6b07d48a1e2c5f9b8d4a6017e3c2b9f5d8a1e4c7b0f3a6d9e2c5b81" },
    statement: "Milestone 2, delivered and accepted.",
    profile: "client-signoff/1",
    counterparty: client.did,
    grade: 1,
    claimedAt: "2026-11-16T14:30:00Z",
    expiresAt: "2031-11-16T14:30:00Z",
    practice: true,
  };
  return withSignature(await signEnvelope(body, ATTESTATION_DST, client, { canonical: true }), issuer);
}
const declaration = (issuer: string, receipt: string, over: Partial<AttestationBody> = {}): AttestationBody => ({
  issuer,
  kind: "assurance",
  outcome: "accepted",
  reference: { kind: "attestation", sha256: receipt },
  statement: DECLARED_DECISION_STATEMENT,
  profile: DECLARED_DECISION_PROFILE,
  claimedAt: "2026-11-20T09:00:00Z",
  expiresAt: "2027-11-20T09:00:00Z",
  practice: true,
  ...over,
});
const declared = (body: AttestationBody, signer: DsseSigner) => signEnvelope(body, ATTESTATION_DST, signer, { canonical: true });
const codes = (r: { readonly problems: readonly { readonly code: string }[] }) => [...new Set(r.problems.map((p) => p.code))].sort();

/** An agency's receipt for its client, and a fund's key for its did:web. */
async function world() {
  const [agency, client, fund] = await Promise.all([party(), party(), generateKeyPair()]);
  const receipt = await receiptOf(agency, agency.did, client);
  return { agency, client, fund, receipt, sha: await payloadSha256(receipt) };
}

async function listFor(issuerId: string, dsts: readonly string[] = [ATTESTATION_DST]) {
  const publisher = await party();
  const payload: TrustListPayload = {
    format: TRUST_LIST_FORMAT,
    listId: "sample-declarers",
    version: 1,
    publisher: publisher.did,
    issuedAtUnix: NOW - 10,
    validFromUnix: NOW - DAY,
    validUntilUnix: NOW + DAY,
    floor: { version: "VISION §4 draft, 2026-10-18" },
    issuers: [{ issuerId, label: "A fund (sample)", keys: [], dsts: [...dsts], validFromUnix: NOW - DAY, validUntilUnix: NOW + DAY }],
  };
  const envelope = await signTrustList(payload, { keyid: publisher.did, privateKey: publisher.privateKey, publicKey: publisher.publicKey });
  return { publisher, envelope };
}

/* ── the conformance cases ─────────────────────────────────────────── */

interface Cases {
  readonly profile: string;
  readonly lexicon: string;
  readonly cases: readonly { readonly name: string; readonly valid: boolean; readonly faults?: readonly string[]; readonly listed?: boolean; readonly body: unknown }[];
}

describe("the conformance cases (specs/attestation/tck/decision.declared@1)", () => {
  const file = readJson<Cases>(TCK);
  const PROFILE_CODES: readonly DeclaredDecisionFaultCode[] = [
    "DECLARED_PROFILE", "DECLARED_KIND", "DECLARED_OUTCOME", "DECLARED_REFERENCE", "DECLARED_STATEMENT",
    "DECLARED_REASONS", "DECLARED_SUBJECT", "DECLARED_MANDATE", "DECLARED_PERSON_IDENTITY", "DECLARER_NOT_AN_ORGANISATION",
  ];

  test("the file names the profile and the shape, and every profile code is exercised", () => {
    expect(file.profile).toBe(DECLARED_DECISION_PROFILE);
    expect(file.lexicon).toBe("kash.attestation@1.1.0");
    const used = new Set(file.cases.flatMap((c) => c.faults ?? []));
    for (const code of PROFILE_CODES) expect({ code, used: used.has(code) }).toEqual({ code, used: true });
  });

  for (const c of file.cases) {
    test(c.name, () => {
      const r = checkDeclaredDecision(c.body, c.listed === undefined ? {} : { listed: c.listed });
      expect([...new Set(r.faults.map((f): string => f.code))].sort()).toEqual([...(c.faults ?? [])].sort());
      expect(r.ok).toBe(c.valid);
    });
  }
});

interface SignedCases {
  readonly profile: string;
  readonly cases: readonly {
    readonly name: string;
    readonly record: DsseEnvelope | string;
    readonly receipt?: DsseEnvelope | string;
    readonly keys: Readonly<Record<string, string>>;
    readonly trustLists?: readonly DsseEnvelope[];
    readonly pinnedPublishers?: readonly string[];
    readonly at: number;
    readonly valid: boolean;
    readonly problems: readonly string[];
    readonly declarer: string | null;
    readonly receiptIssuer: string | null;
    readonly recordId?: string;
  }[];
}

describe("the signed conformance cases (KS-A1b; decision.declared@1/records.json)", () => {
  const text = readFileSync(join(SPECS, "attestation", "tck", "decision.declared@1", "records.json"), "utf8");
  const file = JSON.parse(text) as SignedCases;

  test("the file names the profile, exercises every refusal KS-A1b added to this reader, and holds no key material", () => {
    expect(file.profile).toBe(DECLARED_DECISION_PROFILE);
    const used = new Set(file.cases.flatMap((c) => c.problems));
    const added: readonly DeclaredDecisionProblemCode[] = ["DECLARED_ON_PRACTICE", "DECLARED_SIGNERS", "MALFORMED", "RECEIPT_NOT_A_RECEIPT"];
    for (const code of added) expect({ code, used: used.has(code) }).toEqual({ code, used: true });
    expect(text).not.toMatch(/private|secret|"d"\s*:|pkcs8|seed/i);
  });

  for (const c of file.cases) {
    test(c.name, async () => {
      const trustLists = await Promise.all((c.trustLists ?? []).map((l) => verifyTrustList(l, { pinnedPublishers: [...(c.pinnedPublishers ?? [])], nowSec: c.at })));
      const r = await verifyDeclaredDecision(c.record, {
        // Each key for that exact keyid, and no other.
        resolveKey: (keyid) => (Object.hasOwn(c.keys, keyid) ? hexToBytes(c.keys[keyid]!) : null),
        trustLists,
        nowSec: c.at,
        ...(c.receipt !== undefined ? { receipt: { record: c.receipt } } : {}),
      });
      expect({ ok: r.ok, problems: codes(r), declarer: r.declarer, receiptIssuer: r.receiptIssuer }).toEqual({
        ok: c.valid, problems: [...c.problems].sort(), declarer: c.declarer, receiptIssuer: c.receiptIssuer,
      });
      if (c.recordId !== undefined) expect(await recordIdOf({ kind: "dsse", value: typeof c.record === "string" ? parseEnvelope(c.record) : c.record })).toBe(c.recordId);
    });
  }
});

/* ── the record reader, with fresh keys ────────────────────────────── */

describe("verifyDeclaredDecision: an organisation's own word on one receipt", () => {
  test("a did:web organisation's declaration checks, and gives the declarer and the receipt's issuer as two values", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const r = await verifyDeclaredDecision(record, { resolveKey: webKey(w.fund), receipt: { record: w.receipt } });
    expect(r.problems).toEqual([]);
    expect(r.ok).toBe(true);
    expect({ declarer: r.declarer, shownBy: r.declarerShownBy, receipt: r.receipt, receiptIssuer: r.receiptIssuer, outcome: r.outcome }).toEqual({
      declarer: WEB, shownBy: "did:web", receipt: w.sha, receiptIssuer: w.agency.did, outcome: "accepted",
    });
    expect(r.contentId).toBe(await payloadSha256(record));
    const words = r.notChecked.join(" | ");
    for (const w of ["witnessed time", "status", "made as declared", "independent", "its domain publishes"]) expect(words).toContain(w);
    expect(words).not.toContain("whether the counterparty is independent");
  });

  test("without its receipt it still checks; the receipt's issuer is null, and a line says why", async () => {
    const w = await world();
    const r = await verifyDeclaredDecision(await declared(declaration(WEB, w.sha), webSigner(w.fund)), { resolveKey: webKey(w.fund) });
    expect(r.ok).toBe(true);
    expect(r.receipt).toBe(w.sha);
    expect(r.receiptIssuer).toBeNull();
    expect(r.notChecked.join(" | ")).toContain("the receipt was not presented");
  });

  test("a did:kash declarer: refused unless a pinned, current trust list lists it for the attestation tag", async () => {
    const w = await world();
    const fund = await party();
    const record = await declared(declaration(fund.did, w.sha), fund);
    expect(codes(await verifyDeclaredDecision(record, { nowSec: NOW }))).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
    const { publisher, envelope } = await listFor(fund.did);
    const pinned = await verifyTrustList(envelope, { pinnedPublishers: [publisher.did], nowSec: NOW });
    const unpinned = await verifyTrustList(envelope, { nowSec: NOW });
    expect(codes(await verifyDeclaredDecision(record, { trustLists: [unpinned], nowSec: NOW }))).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
    const listed = await verifyDeclaredDecision(record, { trustLists: [pinned], nowSec: NOW, receipt: { record: w.receipt } });
    expect(listed.problems).toEqual([]);
    expect({ ok: listed.ok, declarer: listed.declarer, shownBy: listed.declarerShownBy, receiptIssuer: listed.receiptIssuer }).toEqual({ ok: true, declarer: fund.did, shownBy: "trust-list", receiptIssuer: w.agency.did });
    // Read after the entry's window, or listed for another tag only: no listing.
    expect(codes(await verifyDeclaredDecision(record, { trustLists: [pinned], nowSec: NOW + 2 * DAY }))).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
    const other = await listFor(fund.did, ["application/vnd.kash.mandate+json"]);
    const elsewhere = await verifyTrustList(other.envelope, { pinnedPublishers: [other.publisher.did], nowSec: NOW });
    expect(codes(await verifyDeclaredDecision(record, { trustLists: [elsewhere], nowSec: NOW }))).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
  });

  test("a declaration by the receipt's own producer checks, and gives two equal values", async () => {
    const [client, fund] = await Promise.all([party(), generateKeyPair()]);
    const receipt = await receiptOf(webSigner(fund), WEB, client);
    const r = await verifyDeclaredDecision(await declared(declaration(WEB, await payloadSha256(receipt)), webSigner(fund)), { resolveKey: webKey(fund), receipt: { record: receipt } });
    expect(r.problems).toEqual([]);
    expect({ ok: r.ok, declarer: r.declarer, receiptIssuer: r.receiptIssuer }).toEqual({ ok: true, declarer: WEB, receiptIssuer: WEB });
  });

  test("any other key's signature beside the declarer's is DECLARED_SIGNERS, checked or not; the declarer's own under a fragment is its own", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const opts = { resolveKey: webKey(w.fund) };
    expect(codes(await verifyDeclaredDecision(await withSignature(record, w.client), opts))).toEqual(["DECLARED_SIGNERS"]);
    const unchecked = { ...record, signatures: [...record.signatures, { keyid: "did:web:someone-else.example", sig: record.signatures[0]!.sig }] };
    expect(codes(await verifyDeclaredDecision(unchecked, opts))).toEqual(["DECLARED_SIGNERS"]);
    const fragment = await withSignature(record, webSigner(w.fund, `${WEB}#key-2`));
    expect((await verifyDeclaredDecision(fragment, opts)).ok).toBe(true);
  });

  test("the declarer's own signature must check: another key under its name, or no key given for its did:web", async () => {
    const w = await world();
    const stranger = await generateKeyPair();
    expect(codes(await verifyDeclaredDecision(await declared(declaration(WEB, w.sha), webSigner(stranger)), { resolveKey: webKey(w.fund) }))).toEqual(["ISSUER_SIGNATURE"]);
    expect(codes(await verifyDeclaredDecision(await declared(declaration(WEB, w.sha), webSigner(w.fund))))).toEqual(["ISSUER_SIGNATURE"]);
  });

  test("signed under a mandate: DECLARED_MANDATE, beside the mandate the one record type's check asks for", async () => {
    const w = await world();
    const body = declaration(WEB, w.sha, { mandate: { id: `${WEB}/mandate/grants-desk`, hash: "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0" } });
    expect(codes(await verifyDeclaredDecision(await declared(body, webSigner(w.fund)), { resolveKey: webKey(w.fund) }))).toEqual(["DECLARED_MANDATE", "MANDATE_MISSING"]);
  });

  test("the profile's rules are read where the one record type's fail too, each by its own code", async () => {
    const w = await world();
    const r = await verifyDeclaredDecision(await declared(declaration(WEB, w.sha, { outcome: "refused" }), webSigner(w.fund)), { resolveKey: webKey(w.fund) });
    expect(codes(r)).toEqual(["ATTESTATION_INVALID", "DECLARED_OUTCOME"]);
    expect(r.ok).toBe(false);
    expect(r.declarer).toBeNull();
  });

  test("a receipt presented that is not the one named: RECEIPT_MISMATCH", async () => {
    const w = await world();
    const another = await receiptOf(w.agency, w.agency.did, await party());
    const r = await verifyDeclaredDecision(await declared(declaration(WEB, w.sha), webSigner(w.fund)), { resolveKey: webKey(w.fund), receipt: { record: another } });
    expect(codes(r)).toEqual(["RECEIPT_MISMATCH"]);
    expect(r.receiptIssuer).toBeNull();
  });

  test("what is named must be a receipt: a declaration, a trust list, or a countersigned record presented as one is RECEIPT_NOT_A_RECEIPT", async () => {
    const w = await world();
    const opts = { resolveKey: webKey(w.fund) };
    const first = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const onADeclaration = await declared(declaration(WEB, await payloadSha256(first)), webSigner(w.fund));
    expect(codes(await verifyDeclaredDecision(onADeclaration, { ...opts, receipt: { record: first } }))).toEqual(["RECEIPT_NOT_A_RECEIPT"]);
    const { envelope: list } = await listFor(w.agency.did);
    const onAList = await declared(declaration(WEB, await payloadSha256(list)), webSigner(w.fund));
    expect(codes(await verifyDeclaredDecision(onAList, { ...opts, receipt: { record: list } }))).toEqual(["RECEIPT_NOT_A_RECEIPT"]);
    const bundle = readJson<DsseEnvelope>(EXAMPLES, "receipt-booking-countersigned", "record.countersign.json");
    const r = await verifyDeclaredDecision(first, { ...opts, receipt: { record: bundle } });
    expect(codes(r)).toEqual(["RECEIPT_NOT_A_RECEIPT"]);
    expect(r.problems[0]!.message).toContain("countersigned");
  });

  test("a receipt that does not check is RECEIPT_DOES_NOT_CHECK, naming its own codes; its mandate is presented beside it", async () => {
    const w = await world();
    const opts = { resolveKey: webKey(w.fund) };
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const halved = { ...w.receipt, signatures: w.receipt.signatures.filter((s) => s.keyid !== w.client.keyid) };
    const r = await verifyDeclaredDecision(record, { ...opts, receipt: { record: halved } });
    expect(codes(r)).toEqual(["RECEIPT_DOES_NOT_CHECK"]);
    expect(r.problems[0]!.message).toContain("COUNTERPARTY_SIGNATURE");
    expect(r.receiptIssuer).toBeNull();
    // A receipt whose client accepted through a seat's mandate (the RW-14 example): read with the mandate, not without.
    const seated = readJson<DsseEnvelope>(EXAMPLES, "receipt-client-signoff", "record.dsse.json");
    const mandate = readJson<DsseEnvelope>(EXAMPLES, "receipt-client-signoff", "counterparty-mandate.dsse.json");
    const onSeated = await declared(declaration(WEB, await payloadSha256(seated)), webSigner(w.fund));
    const without = await verifyDeclaredDecision(onSeated, { ...opts, receipt: { record: seated } });
    expect(codes(without)).toEqual(["RECEIPT_DOES_NOT_CHECK"]);
    expect(without.problems[0]!.message).toContain("MANDATE_MISSING");
    const withIt = await verifyDeclaredDecision(onSeated, { ...opts, receipt: { record: seated, counterpartyMandate: mandate } });
    expect(withIt.problems).toEqual([]);
    expect(withIt.receiptIssuer).toBe((await verifyAttestationRecord(seated, { counterpartyMandate: mandate })).body!.issuer);
  });

  test("isDeclaredDecision tells a declaration from any other record, and never throws", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    expect(isDeclaredDecision(record)).toBe(true);
    for (const v of [w.receipt, {}, null, "a string", 7, { payloadType: ATTESTATION_DST, payload: "%%%", signatures: [] }, { ...record, payloadType: "application/vnd.kash.mandate+json" }]) {
      expect(isDeclaredDecision(v)).toBe(false);
    }
  });

  test("nothing is fetched: the reader runs with the network gone", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const real = globalThis.fetch;
    globalThis.fetch = (() => {
      throw new Error("a reader called the network");
    }) as unknown as typeof fetch;
    try {
      expect((await verifyDeclaredDecision(record, { resolveKey: webKey(w.fund), receipt: { record: w.receipt } })).ok).toBe(true);
    } finally {
      globalThis.fetch = real;
    }
  });
});

/* ── the worked example ────────────────────────────────────────────── */

interface Context {
  readonly declarer: string;
  readonly declarerPublicKeyHex: string;
  readonly receipt: string;
  readonly receiptIssuer: string;
  readonly receiptSigners: { readonly issuer: string; readonly counterparty: string };
  readonly record: string;
}

describe("the worked example — examples/decision-declared/", () => {
  const dir = join(EXAMPLES, "decision-declared");
  const body = readJson<AttestationBody>(dir, "body.json");
  const record = readJson<DsseEnvelope>(dir, "record.dsse.json");
  const receiptBody = readJson<AttestationBody>(dir, "receipt.body.json");
  const receipt = readJson<DsseEnvelope>(dir, "receipt.dsse.json");
  const context = readJson<Context>(dir, "context.json");
  const key = (keyid: string): VerifyKey | null => (keyid.split("#")[0] === context.declarer ? hexToBytes(context.declarerPublicKeyHex) : null);

  test("the declaration is the canonical payload of a body the profile admits, under the attestation tag", () => {
    expect(checkDeclaredDecision(body)).toEqual({ ok: true, body, faults: [] });
    expect(record.payloadType).toBe(ATTESTATION_DST);
    expect(Buffer.from(base64ToBytes(record.payload)).equals(Buffer.from(canonicalizeBytes(body)))).toBe(true);
    expect(record.signatures.map((s) => s.keyid)).toEqual([context.declarer]);
  });

  test("the receipt is a record of truth that checks, with the client's signature and the agency's, and the declaration names it", async () => {
    expect(Buffer.from(base64ToBytes(receipt.payload)).equals(Buffer.from(canonicalizeBytes(receiptBody)))).toBe(true);
    const r = await verifyAttestationRecord(receipt);
    expect(r.problems).toEqual([]);
    expect(r.contentId).toBe(context.receipt);
    expect(body.reference).toEqual({ kind: "attestation", sha256: context.receipt });
    expect(receipt.signatures.map((s) => s.keyid)).toEqual([context.receiptSigners.counterparty, context.receiptSigners.issuer]);
  });

  test("the reader gives the two values context.json names, and a different declarer from the receipt's producer", async () => {
    const r = await verifyDeclaredDecision(record, { resolveKey: key, receipt: { record: receipt } });
    expect(r.problems).toEqual([]);
    expect({ ok: r.ok, declarer: r.declarer, receipt: r.receipt, receiptIssuer: r.receiptIssuer, contentId: r.contentId }).toEqual({
      ok: true, declarer: context.declarer, receipt: context.receipt, receiptIssuer: context.receiptIssuer, contentId: context.record,
    });
    expect(r.declarer).not.toBe(r.receiptIssuer);
    expect(isDeclaredDecision(record)).toBe(true);
    expect(isDeclaredDecision(receipt)).toBe(false);
  });

  test("without the receipt it checks with one value; without the fund's key it does not check", async () => {
    const alone = await verifyDeclaredDecision(record, { resolveKey: key });
    expect({ ok: alone.ok, receiptIssuer: alone.receiptIssuer }).toEqual({ ok: true, receiptIssuer: null });
    expect(codes(await verifyDeclaredDecision(record))).toEqual(["ISSUER_SIGNATURE"]);
  });
});
