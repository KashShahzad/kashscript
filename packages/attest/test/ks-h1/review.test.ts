/**
 * KS-H1's review, kept private with the rest of `test/ks-h1/` until the fixed versions were on npm. One key, which its
 * holder signs with, named twice, never fills two places: a session receipt's two parties, or an attestation record's
 * issuer side and counterparty side. Each test was red on the code as it was (59f6364). The honest counterparts, two
 * keys in the same shapes, stay in the public `exchange.test.ts` and `attestation.test.ts`.
 */

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decompressP256PublicKey, deriveDid, deriveDidP256, generateKeyPair, generateP256KeyPair, toDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64 } from "../../src/ed25519";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../../src/dsse";
import { makeKeyResolver, recordIdOf, verifyHeldRecord, type HeldRecord, type KeyResolver } from "../../src/holder";
import { resolveVerificationKey, signBytes } from "../../src/signing";
import {
  SESSION_EVENT_SPEC,
  SESSION_RECEIPT_FORMAT,
  cosignSessionEvent,
  sessionEventSha256,
  sessionGenesisSha256,
  signSessionEvent,
  verifySessionReceipt,
  type SessionEventPayload,
} from "../../src/exchange";
import { ATTESTATION_DST, MANDATE_DST, checkMandate, payloadSha256, verifyAttestationRecord, type AttestationBody, type RecordCheckOptions } from "../../src/attestation";

const NOW = (JSON.parse(readFileSync(join(import.meta.dir, "..", "vectors", "exchange", "context.v1.json"), "utf8")) as { nowUnix: number }).nowUnix;
const kjs = (k: KashKeyPair) => ({ privateKey: k.privateKey, publicKey: k.publicKey });
const resolveKey = makeKeyResolver(new Map(), new Map());

describe("a session receipt: one key is one party", () => {
  it("named as both under two spellings, the receipt fails and is never proof; the holder and the wallet never call it countersigned", async () => {
    // A did:kash, its #fragment and its did:key are one key (AU-3, A7-02).
    const ed = await generateKeyPair();
    const edDid = deriveDid(ed.publicKey);
    const p = await generateP256KeyPair();
    const pDid = deriveDidP256(p.publicKey);
    const cases: [string, DsseSigner, DsseSigner][] = [
      ["a did:kash and its #fragment", { keyid: edDid, ...kjs(ed) }, { keyid: `${edDid}#person`, ...kjs(ed) }],
      ["a did:kash and its did:key", { keyid: edDid, ...kjs(ed) }, { keyid: toDidKey(edDid), ...kjs(ed) }],
      ["a P-256 did:kash and its #fragment", { keyid: pDid, alg: "ES256", ...kjs(p) }, { keyid: `${pDid}#person`, alg: "ES256", ...kjs(p) }],
      ["a P-256 did:kash and its did:key", { keyid: pDid, alg: "ES256", ...kjs(p) }, { keyid: toDidKey(pDid), alg: "ES256", ...kjs(p) }],
    ];
    for (const [name, est, per] of cases) {
      const parties = { establishment: est.keyid, person: per.keyid };
      const lines = [
        { kind: "open", by: "establishment", body: { profile: "presence+flow", parties, consent: { records: [], asks: [] }, place: null } },
        { kind: "flow", by: "person", body: { lineItems: ["ab".repeat(32)] } },
        { kind: "close", by: "establishment", body: { total: { amount: "10", currency: "PKR" }, lineItemCount: 1, expiresAtUnix: NOW + 30 * 86_400 } },
      ] as const;
      const events: DsseEnvelope[] = [];
      let prev = await sessionGenesisSha256("ses_one_key");
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i]!;
        const [a, o] = l.by === "establishment" ? [est, per] : [per, est];
        const payload: SessionEventPayload = { spec: SESSION_EVENT_SPEC, sessionId: "ses_one_key", seq: i, prevSha256: prev, kind: l.kind, atUnix: NOW - 60 + i, by: l.by, body: l.body };
        events.push(await cosignSessionEvent(await signSessionEvent(payload, a), o));
        prev = await sessionEventSha256(events[i]!);
      }
      const receipt = { formatVersion: SESSION_RECEIPT_FORMAT, sessionId: "ses_one_key", profile: "presence+flow", parties, events, anchor: null };
      const r = await verifySessionReceipt(receipt, { nowSec: NOW });
      expect(r.faults.map((f) => f.fault), name).toContain("PARTIES_INVALID");
      expect(r.notes.some((n) => n.startsWith("both parties name one key")), name).toBe(true);
      expect(r.ok, name).toBe(false);
      expect(r.proof, name).toBe(false);
      expect(r.events.some((e) => e.bothSigned), name).toBe(false);
      // The holder, and the wallet through it, never call it countersigned.
      const artifact = { kind: "session-receipt" as const, value: receipt };
      const held = await verifyHeldRecord(
        {
          artifact,
          manifest: {
            recordId: await recordIdOf(artifact), issuer: est.keyid, relationship: null,
            type: { tag: "application/vnd.indorania.session-event+json", family: "dsse-type", attestation: "countersigned" },
            receivedAtUnix: NOW, expiresAtUnix: NOW + 30 * 86_400, retentionSource: "record", status: null, listing: "unlisted", keptUnlistedAtUnix: NOW,
          },
        } as never,
        { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: NOW, exportedAtUnix: null },
      );
      expect(held.ok, name).toBe(false);
      expect(held.attestation, name).not.toBe("countersigned");
    }
  });
});

/* ── the attestation record ───────────────────────────────────────── */

type Party = KashKeyPair & { readonly did: string; readonly keyid: string };
async function party(): Promise<Party> {
  const k = await generateKeyPair();
  const did = deriveDid(k.publicKey);
  return { ...k, did, keyid: did };
}
const booking = (issuer: string, counterparty: string, over: Partial<AttestationBody> = {}): AttestationBody => ({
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
  ...over,
});
async function mandateOf(principal: Party, delegate: Party, slug: string): Promise<{ env: DsseEnvelope; citation: { id: string; hash: string } }> {
  const body = {
    id: `${principal.did}/mandate/${slug}`,
    principal: principal.did,
    delegate: { key: delegate.did, kind: "seat", role: "Signer" },
    scope: { kinds: ["receipt"], outcomes: ["accepted", "not-yet"] },
    dates: { from: "2026-09-01T00:00:00Z", until: "2027-08-31T00:00:00Z" },
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "61204", statusListCredential: "https://example.org/status/mandates" },
    practice: true,
  };
  expect(checkMandate(body).ok).toBe(true);
  const env = await signEnvelope(body, MANDATE_DST, principal, { canonical: true });
  return { env, citation: { id: body.id, hash: await payloadSha256(env) } };
}
const once = (body: AttestationBody, signer: DsseSigner): Promise<DsseEnvelope> => signEnvelope(body, ATTESTATION_DST, signer, { canonical: true });
const codes = async (e: DsseEnvelope, o: RecordCheckOptions = {}): Promise<string[]> => (await verifyAttestationRecord(e, o)).problems.map((p) => p.code);

describe("an attestation record: one key never answers for both sides", () => {
  it("not by a mandate to the other side's key, a delegate both name, or a did:web that resolves to the counterparty's key", async () => {
    const [agency, client, seat, notary] = await Promise.all([party(), party(), party(), party()]);

    // The counterparty's mandate names the issuer's own key: one signature, both sides.
    const toAgency = await mandateOf(client, agency, "accept-for-us");
    expect(await codes(await once(booking(agency.did, client.did, { counterpartyMandate: toAgency.citation }), agency), { counterpartyMandate: toAgency.env })).toEqual(["COUNTERPARTY_SIGNATURE"]);
    // Declared so, it is refused as such, whoever's signature is on it.
    expect(await codes(await once(booking(agency.did, client.did, { counterpartyMandate: toAgency.citation }), notary), { counterpartyMandate: toAgency.env })).toEqual(["ISSUER_SIGNATURE", "MANDATE_INVALID", "COUNTERPARTY_SIGNATURE"]);

    // The issuer's delegate is the counterparty.
    const agencySeat = await mandateOf(agency, seat, "seat");
    expect(await codes(await once(booking(agency.did, seat.did, { mandate: agencySeat.citation }), seat), { mandate: agencySeat.env })).toEqual(["COUNTERPARTY_SIGNATURE"]);

    // Both principals mandate one delegate.
    const forAgency = await mandateOf(agency, notary, "issuer-side");
    const forClient = await mandateOf(client, notary, "client-side");
    expect(await codes(await once(booking(agency.did, client.did, { mandate: forAgency.citation, counterpartyMandate: forClient.citation }), notary), { mandate: forAgency.env, counterpartyMandate: forClient.env })).toEqual(["COUNTERPARTY_SIGNATURE"]);

    // A did:web issuer whose key, as the caller resolves it, is the counterparty's did:kash: one key, written twice.
    const web = "did:web:agency.example";
    const e = await once(booking(web, client.did), { ...client, keyid: `${web}#key-1` });
    const sig = await signBytes(client, pae(e.payloadType, base64ToBytes(e.payload)), "der");
    const twice = { ...e, signatures: [...e.signatures, { keyid: client.did, sig: bytesToBase64(sig) }] };
    const webIsClient = (kid: string) => (kid.split("#")[0] === web ? { type: "Ed25519" as const, publicKey: client.publicKey } : resolveVerificationKey(kid));
    expect(await codes(twice, { resolveKey: webIsClient })).toEqual(["COUNTERPARTY_SIGNATURE"]);
  });
});

/* ── the second review: a party's own key on the other side, and a resolver read once ── */

/** A record signed by each signer in turn, over one canonical payload. */
async function signedBy(body: AttestationBody, signers: readonly DsseSigner[]): Promise<DsseEnvelope> {
  let e = await once(body, signers[0]!);
  for (const s of signers.slice(1)) {
    const sig = await signBytes(s, pae(e.payloadType, base64ToBytes(e.payload)), "der");
    e = { ...e, signatures: [...e.signatures, { keyid: s.keyid, sig: bytesToBase64(sig) }] };
  }
  return e;
}
/** The caller's resolver for did:web parties, each to the key of the party named; self-certifying keys as they are. */
const webAs = (map: Readonly<Record<string, Party>>) => (kid: string) => {
  const p = map[kid.split("#")[0]!];
  return p === undefined ? resolveVerificationKey(kid) : { type: "Ed25519" as const, publicKey: p.publicKey };
};

describe("an attestation record: a party's own key never answers for the other side", () => {
  it("not while the other side signs through a delegate, nor crossed, nor as a did:web principal whose key is the other side's", async () => {
    const [agency, client, seat, employee, notary] = await Promise.all([party(), party(), party(), party(), party()]);
    const toAgency = await mandateOf(client, agency, "accept-for-us");
    const agencySeat = await mandateOf(agency, seat, "seat");
    const toClient = await mandateOf(agency, client, "issue-for-us");
    const clientEmployee = await mandateOf(client, employee, "employee");
    // A did:web principal is the key its mandate is signed with, as the caller resolves it.
    const agencyWeb = "did:web:agency.example";
    const clientWeb = "did:web:client.example";
    const webSeat = await mandateOf({ ...client, did: agencyWeb, keyid: `${agencyWeb}#key-1` }, seat, "seat");
    const webEmployee = await mandateOf({ ...agency, did: clientWeb, keyid: `${clientWeb}#key-1` }, employee, "employee");

    const cases: Record<string, () => Promise<string[]>> = {
      // The client mandates the agency's own key, and the agency's side is signed by its seat: the agency answers for both.
      "the counterparty's delegate is the issuer, which signs through its seat": async () => codes(await signedBy(booking(agency.did, client.did, { mandate: agencySeat.citation, counterpartyMandate: toAgency.citation }), [seat, agency]), { mandate: agencySeat.env, counterpartyMandate: toAgency.env }),
      // The mirror: the agency mandates the client's key, and the client's side is signed by its employee.
      "the issuer's delegate is the counterparty, which signs through its employee": async () => codes(await signedBy(booking(agency.did, client.did, { mandate: toClient.citation, counterpartyMandate: clientEmployee.citation }), [client, employee]), { mandate: toClient.env, counterpartyMandate: clientEmployee.env }),
      // Crossed: each party's key answers for the other.
      "crossed: each party's key answers for the other": async () => codes(await signedBy(booking(agency.did, client.did, { mandate: toClient.citation, counterpartyMandate: toAgency.citation }), [client, agency]), { mandate: toClient.env, counterpartyMandate: toAgency.env }),
      // The issuer's did:web key is the counterparty's, and the issuer acts through its seat.
      "a did:web issuer whose key is the counterparty's, through its seat": async () => codes(await signedBy(booking(agencyWeb, client.did, { mandate: webSeat.citation }), [seat, client]), { mandate: webSeat.env, resolveKey: webAs({ [agencyWeb]: client }) }),
      // The counterparty's did:web key is the issuer's, and the counterparty acts through its employee.
      "a did:web counterparty whose key is the issuer's, through its employee": async () => codes(await signedBy(booking(agency.did, clientWeb, { counterpartyMandate: webEmployee.citation, grade: 3 }), [agency, employee]), { counterpartyMandate: webEmployee.env, resolveKey: webAs({ [clientWeb]: agency }) }),
      // Two did:web parties, one key: the issuer through its seat, the counterparty itself.
      "two did:web parties, one key": async () => codes(await signedBy(booking(agencyWeb, clientWeb, { mandate: webSeat.citation, grade: 3 }), [seat, { ...client, keyid: `${clientWeb}#key-1` }]), { mandate: webSeat.env, resolveKey: webAs({ [agencyWeb]: client, [clientWeb]: client }) }),
      // Declared so, either way round, it is refused as such, whatever else is wrong with it: here a delegate's mandate
      // that its principal did not sign.
      "declared so: the issuer's seat's mandate signed by another": async () => {
        const notSigned = await mandateOf({ ...notary, did: agency.did }, seat, "seat");
        return codes(await signedBy(booking(agency.did, client.did, { mandate: notSigned.citation, counterpartyMandate: toAgency.citation }), [seat, agency]), { mandate: notSigned.env, counterpartyMandate: toAgency.env });
      },
      "declared so: the counterparty's employee's mandate signed by another": async () => {
        const notSigned = await mandateOf({ ...notary, did: client.did }, employee, "employee");
        return codes(await signedBy(booking(agency.did, client.did, { mandate: toClient.citation, counterpartyMandate: notSigned.citation }), [client, employee]), { mandate: toClient.env, counterpartyMandate: notSigned.env });
      },
    };
    const got: Record<string, string[]> = {};
    for (const [name, run] of Object.entries(cases)) got[name] = await run();
    expect(got).toEqual(Object.fromEntries(Object.keys(cases).map((n) => [n, n.startsWith("declared so") ? ["MANDATE_INVALID", "COUNTERPARTY_SIGNATURE"] : ["COUNTERPARTY_SIGNATURE"]])));
  });

  it("however the caller's resolver answers: a key type spelled otherwise, one answer per key, a lookup that throws the second time, bytes that read otherwise the second time", async () => {
    const [client, other] = await Promise.all([party(), party()]);
    const p = await generateP256KeyPair();
    const pDid = deriveDidP256(p.publicKey);
    const pClient: DsseSigner = { keyid: pDid, alg: "ES256", ...kjs(p) };
    const web = "did:web:agency.example";
    const isWeb = (kid: string): boolean => kid.split("#")[0] === web;
    // A did:web issuer whose key, as the caller resolves it, is the counterparty's: one key, written twice.
    const twice = await signedBy(booking(web, client.did), [{ ...client, keyid: `${web}#key-1` }, client]);
    const twiceP = await signedBy(booking(web, pDid), [{ ...pClient, keyid: `${web}#key-1` }, pClient]);
    const K = { type: "Ed25519" as const, publicKey: client.publicKey };
    type Resolver = NonNullable<RecordCheckOptions["resolveKey"]>;
    const shifting = (() => {
      let reads = 0;
      const key = { type: "Ed25519" as const, get publicKey() { return reads++ === 0 ? client.publicKey : other.publicKey; } };
      return ((kid: string) => (isWeb(kid) ? key : resolveVerificationKey(kid))) as Resolver;
    })();
    const resolvers: [string, DsseEnvelope, Resolver][] = [
      ["a P-256 key typed by its JOSE alg", twiceP, ((kid: string) => (isWeb(kid) ? { type: "ES256", publicKey: p.publicKey } : resolveVerificationKey(kid))) as Resolver],
      ["a P-256 key typed in lower case", twiceP, ((kid: string) => (isWeb(kid) ? { type: "p256", publicKey: p.publicKey } : resolveVerificationKey(kid))) as Resolver],
      ["one answer per key, then none", twice, (() => { const seen = new Set<string>(); return (kid: string) => { if (!isWeb(kid)) return resolveVerificationKey(kid); if (seen.has(kid)) return null; seen.add(kid); return K; }; })()],
      ["a lookup that throws the second time", twice, (() => { let n = 0; return (kid: string) => { if (!isWeb(kid)) return resolveVerificationKey(kid); if (++n > 1) throw new Error("rate limited"); return K; }; })()],
      ["bytes that read otherwise the second time", twice, shifting],
    ];
    const got: Record<string, string[]> = {};
    for (const [name, e, resolveKey] of resolvers) got[name] = await codes(e, { resolveKey });
    expect(got).toEqual(Object.fromEntries(resolvers.map(([n]) => [n, ["COUNTERPARTY_SIGNATURE"]])));
  });
});

/* ── the holder's note on a bare envelope: one key is one signer ── */

describe("the holder's note on a bare envelope: one key is one signer", () => {
  const PRACTICE = "application/vnd.indorania.practice+json";
  const heldDsse = (value: DsseEnvelope, issuer: string): HeldRecord =>
    ({
      manifest: {
        recordId: "0".repeat(64), issuer, relationship: issuer,
        type: { tag: PRACTICE, family: "dsse-type", attestation: "issuer-signed" },
        receivedAtUnix: NOW, expiresAtUnix: null, retentionSource: "none-declared", status: null, listing: "unlisted", keptUnlistedAtUnix: NOW,
      },
      artifact: { kind: "dsse", value },
    }) as HeldRecord;
  const context = (resolveKey: KeyResolver) => ({ resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: NOW, exportedAtUnix: null });
  const twice = async (record: unknown, a: DsseSigner, b: DsseSigner): Promise<DsseEnvelope> => {
    const e = await signEnvelope(record, PRACTICE, a);
    const sig = await signBytes(b, pae(e.payloadType, base64ToBytes(e.payload)), "der");
    return { ...e, signatures: [...e.signatures, { keyid: b.keyid, sig: bytesToBase64(sig) }] };
  };
  const a = "did:web:a.example#k";
  const b = "did:web:b.example#k";

  it("not under two keyids, when the resolver answers otherwise the third time it is asked", async () => {
    const [k, other] = await Promise.all([generateKeyPair(), generateKeyPair()]);
    const env = await twice({ practice: true, note: "Practice record — not a real-world fact." }, { keyid: a, ...kjs(k) }, { keyid: b, ...kjs(k) });
    const base = makeKeyResolver(new Map(), new Map([[a, k.publicKey], [b, k.publicKey]]));
    let asks = 0;
    const shifting: KeyResolver = (kid) => (kid === b && ++asks > 2 ? { keyid: b, publicKey: other.publicKey, type: "Ed25519", source: "held-key" } : base(kid));
    const r = await verifyHeldRecord(heldDsse(env, a), context(shifting));
    expect(r.signatureOk).toBe(true);
    expect(r.notes.join(" | ")).not.toContain("would count as countersigned");
    expect(r.notes.join(" | ")).not.toContain("more than one key");
  });

  it("not a P-256 key held under two keyids, once compressed and once not, over bytes that name it", async () => {
    const p = await generateP256KeyPair();
    const env = await twice({ practice: true, note: "Practice record — not a real-world fact.", by: deriveDidP256(p.publicKey) }, { keyid: a, alg: "ES256", ...kjs(p) }, { keyid: b, alg: "ES256", ...kjs(p) });
    const resolveKey = makeKeyResolver(new Map(), new Map([[a, { type: "P-256" as const, publicKey: p.publicKey }], [b, { type: "P-256" as const, publicKey: decompressP256PublicKey(p.publicKey) }]]));
    const r = await verifyHeldRecord(heldDsse(env, a), context(resolveKey));
    expect(r.signatureOk).toBe(true);
    expect(r.notes.join(" | ")).not.toContain("would count as countersigned");
    expect(r.notes.join(" | ")).not.toContain("more than one key");
  });
});
