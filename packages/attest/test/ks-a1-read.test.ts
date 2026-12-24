/**
 * KS-A1, the fresh read: holes found by a session that built none of KS-A1, each test committed alone before its
 * fix. `NEXT:` tests are holes written down and not built (each names the fix the read recommends).
 */

import { describe, expect, test } from "bun:test";
import { deriveDid, generateKeyPair, toDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64, bytesToBase64Url } from "../src/ed25519";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../src/dsse";
import { signBytes, type VerifyKey } from "../src/signing";
import { TRUST_LIST_FORMAT, makeKeyResolver, recordIdOf, signTrustList, verifyHeldRecord, verifyTrustList, type HeldRecord, type TrustListPayload } from "../src/holder";
import { issueSdJwt, jwkOf, presentSdJwt, verifySdJwt } from "../src/sd-jwt";
import {
  ATTESTATION_DST,
  DECLARED_DECISION_PROFILE,
  DECLARED_DECISION_STATEMENT,
  payloadSha256,
  verifyDeclaredDecision,
  type AttestationBody,
} from "../src/attestation";

const WEB = "did:web:declarer.example";
const NOW = 1_795_100_000;
const DAY = 86_400;

async function party() {
  const k = await generateKeyPair();
  const did = deriveDid(k.publicKey);
  return { ...k, did, keyid: did };
}
const webSigner = (k: KashKeyPair, keyid = WEB): DsseSigner => ({ keyid, privateKey: k.privateKey, publicKey: k.publicKey });
/** The caller's key for a did:web, under any fragment — which it fetched itself: this reader never fetches. */
const webKey = (k: KashKeyPair, did = WEB) => (keyid: string): VerifyKey | null => (keyid.split("#")[0] === did ? k.publicKey : null);
async function withSignature(e: DsseEnvelope, signer: DsseSigner): Promise<DsseEnvelope> {
  const sig = await signBytes(signer, pae(e.payloadType, base64ToBytes(e.payload)), "der");
  return { ...e, signatures: [...e.signatures, { keyid: signer.keyid, sig: bytesToBase64(sig) }] };
}
async function receiptOf(issuer: DsseSigner, issuerDid: string, client: Awaited<ReturnType<typeof party>>, practice = true): Promise<DsseEnvelope> {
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
    ...(practice ? { practice: true } : {}),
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

/** A pinned, current trust list that lists one organisation for the attestation tag: everywhere, or against named references alone. */
async function listing(issuerId: string, references?: TrustListPayload["issuers"][number]["references"]) {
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
    issuers: [{ issuerId, label: "A fund (sample)", keys: [], dsts: [ATTESTATION_DST], validFromUnix: NOW - DAY, validUntilUnix: NOW + DAY, ...(references ? { references } : {}) }],
  };
  const env = await signTrustList(payload, { keyid: publisher.did, privateKey: publisher.privateKey, publicKey: publisher.publicKey });
  return verifyTrustList(env, { pinnedPublishers: [publisher.did], nowSec: NOW });
}

async function world() {
  const [agency, client, fund] = await Promise.all([party(), party(), generateKeyPair()]);
  const receipt = await receiptOf(agency, agency.did, client);
  return { agency, client, fund, receipt, sha: await payloadSha256(receipt) };
}

describe("a declared decision's signatures", () => {
  test("a signature under the declarer's own name that does not check is refused: it is no signature of the declarer's, and its bytes and fragment are free words", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const opts = { resolveKey: webKey(w.fund), receipt: { record: w.receipt } };
    expect((await verifyDeclaredDecision(record, opts)).ok).toBe(true);
    // Words where a signature goes: the fragment names a person, and the "signature" is their name and address.
    const words = bytesToBase64(new TextEncoder().encode("Alice Smith, alice@example.com"));
    const carried = { ...record, signatures: [...record.signatures, { keyid: `${WEB}#alice-smith`, sig: words }] };
    expect(codes(await verifyDeclaredDecision(carried, opts))).toEqual(["DECLARED_SIGNERS"]);
    // Another key's real signature, written under the declarer's name.
    const stranger = await generateKeyPair();
    const misnamed = await withSignature(record, webSigner(stranger, `${WEB}#key-2`));
    expect(codes(await verifyDeclaredDecision(misnamed, opts))).toEqual(["DECLARED_SIGNERS"]);
    // A did:kash declarer: a junk entry under its own key's name.
    const kash = await party();
    const own = await declared(declaration(kash.did, w.sha), kash);
    const junk = { ...own, signatures: [...own.signatures, { keyid: `${kash.did}#x`, sig: words }] };
    expect(codes(await verifyDeclaredDecision(junk))).toEqual(["DECLARED_SIGNERS", "DECLARER_NOT_AN_ORGANISATION"]);
    expect(codes(await verifyDeclaredDecision(own))).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
    // The declarer's own second key, which checks, stays its own.
    expect((await verifyDeclaredDecision(await withSignature(record, webSigner(w.fund, `${WEB}#key-2`)), opts)).ok).toBe(true);
  });
});

describe("a did:kash declarer shown by a listing", () => {
  test("an entry scoped to references lists it only against those: a declaration on a receipt is outside it, so the declarer is not shown", async () => {
    const w = await world();
    const fund = await party();
    const record = await declared(declaration(fund.did, w.sha), fund);
    const unscoped = await verifyDeclaredDecision(record, { trustLists: [await listing(fund.did)], nowSec: NOW });
    expect({ ok: unscoped.ok, shownBy: unscoped.declarerShownBy }).toEqual({ ok: true, shownBy: "trust-list" });
    const scoped = await verifyDeclaredDecision(record, { trustLists: [await listing(fund.did, [{ id: `${fund.did}/rule/grants-only` }])], nowSec: NOW });
    expect(codes(scoped)).toEqual(["DECLARER_NOT_AN_ORGANISATION"]);
    expect(scoped.declarerShownBy).toBeNull();
  });
});

describe("a declared decision's own end", () => {
  test("a declaration past its expiresAt still checks, and what it did not check says its end was not read against the clock", async () => {
    const w = await world();
    const ended = await declared(declaration(WEB, w.sha, { claimedAt: "2020-01-01T00:00:00Z", expiresAt: "2020-02-01T00:00:00Z" }), webSigner(w.fund));
    const r = await verifyDeclaredDecision(ended, { resolveKey: webKey(w.fund), receipt: { record: w.receipt }, nowSec: NOW });
    expect(r.ok).toBe(true);
    expect(r.notChecked.some((n) => n.includes("expiresAt") && n.includes("2020-02-01T00:00:00Z"))).toBe(true);
  });
});

/* ── the SD-JWT reader's times ─────────────────────────────────────── */

const T = 1_790_294_400;
const VCT = "https://practice.invalid/vct/times/1";
const kjs = (k: KashKeyPair) => ({ privateKey: k.privateKey, publicKey: k.publicKey });

describe("a credential's own times, at issuance", () => {
  test("attest's own issuer refuses an exp or nbf as a disclosure: withheld, the reader could never judge it", async () => {
    const [issuer, holder] = [await generateKeyPair(), await generateKeyPair()];
    const iss = deriveDid(issuer.publicKey);
    const claims = { iss, iat: T - (T % DAY), vct: VCT, cnf: { jwk: jwkOf(holder.publicKey) } };
    for (const sdProperties of [{ exp: T - 10 }, { nbf: T + 10 }]) {
      await expect(issueSdJwt({ header: { kid: iss }, claims, sdProperties, signer: kjs(issuer) })).rejects.toThrow(/exp|nbf/);
    }
    // Why: issued that way and presented with it withheld, an expired credential is accepted, as no exp is visible.
    const resolveKey = makeKeyResolver(new Map(), new Map());
    const visible = await issueSdJwt({ header: { kid: iss }, claims: { ...claims, exp: T - 10 }, sdProperties: { note: "n" }, signer: kjs(issuer) });
    const p = await presentSdJwt(visible, () => false, kjs(holder), { aud: "did:web:door.example", nonce: "n-1", iatUnix: T });
    expect((await verifySdJwt(p, { resolveKey, requireKeyBinding: true, audience: "did:web:door.example", nonce: "n-1", nowSec: T })).reason).toBe("CREDENTIAL_EXPIRED");
  });
});

/* ── written down, not built: each NEXT test passes once its fix lands ── */

const enc = new TextEncoder();
const b64uSha256 = async (text: string): Promise<string> => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text))));
/** A JWS whose header and payload are written by hand, so they can carry what JSON.stringify cannot write: a name twice. */
async function jwsFromText(k: KashKeyPair, header: string, payload: string): Promise<string> {
  const signed = `${bytesToBase64Url(enc.encode(header))}.${bytesToBase64Url(enc.encode(payload))}`;
  return `${signed}.${bytesToBase64Url(await signBytes(kjs(k), enc.encode(signed), "raw"))}`;
}
/** An issuer's token with members written by hand beside its own, in its payload and its header, and disclosures as given. */
async function fromText(issuer: KashKeyPair, holder: KashKeyPair, payloadText: string, headerText = "", disclosures: readonly string[] = []): Promise<string> {
  const iss = deriveDid(issuer.publicKey);
  const header = `{"kid":${JSON.stringify(iss)},"typ":"dc+sd-jwt","alg":"EdDSA"${headerText}}`;
  const payload = `{"iss":${JSON.stringify(iss)},"vct":${JSON.stringify(VCT)},"cnf":${JSON.stringify({ jwk: jwkOf(holder.publicKey) })},${payloadText}}`;
  return `${await jwsFromText(issuer, header, payload)}~${disclosures.map((d) => `${d}~`).join("")}`;
}

/** A declaration not marked practice. */
const real = (issuer: string, receipt: string): AttestationBody => {
  const { practice: _practice, ...body } = declaration(issuer, receipt);
  return body;
};

describe("KS-A1b: what the fresh read wrote down, built (ADR-0050's note of 2026-12-24)", () => {
  test("a real declaration on a practice receipt presented beside it is refused as DECLARED_ON_PRACTICE; a practice one reads as practice on any receipt", async () => {
    const w = await world();
    const resolveKey = webKey(w.fund);
    const onPractice = await verifyDeclaredDecision(await declared(real(WEB, w.sha), webSigner(w.fund)), { resolveKey, receipt: { record: w.receipt } });
    expect(codes(onPractice)).toEqual(["DECLARED_ON_PRACTICE"]);
    // The receipt itself is right, so its issuer is still given; the declaration is not one, so its declarer is not.
    expect({ declarer: onPractice.declarer, receiptIssuer: onPractice.receiptIssuer }).toEqual({ declarer: null, receiptIssuer: w.agency.did });

    const realReceipt = await receiptOf(w.agency, w.agency.did, w.client, false);
    const realSha = await payloadSha256(realReceipt);
    const pairs: readonly [string, AttestationBody, DsseEnvelope][] = [
      ["real on real", real(WEB, realSha), realReceipt],
      ["practice on practice", declaration(WEB, w.sha), w.receipt],
      ["practice on real", declaration(WEB, realSha), realReceipt],
    ];
    for (const [name, body, receipt] of pairs) {
      const r = await verifyDeclaredDecision(await declared(body, webSigner(w.fund)), { resolveKey, receipt: { record: receipt } });
      expect({ name, codes: codes(r), practice: r.body?.practice === true }).toEqual({ name, codes: [], practice: body.practice === true });
    }

    // With no receipt beside it, a real declaration says that this was not read; a practice one has nothing to say.
    const alone = async (body: AttestationBody) => verifyDeclaredDecision(await declared(body, webSigner(w.fund)), { resolveKey });
    const unread = await alone(real(WEB, w.sha));
    expect(unread.ok).toBe(true);
    expect(unread.notChecked.some((n) => n.includes("practice"))).toBe(true);
    expect((await alone(declaration(WEB, w.sha))).notChecked.some((n) => n.includes("practice"))).toBe(false);
  });

  // RFC 7519 §4 lets a parser refuse a JWT that names a member twice, or keep the last. A reader that keeps the first
  // would read another credential from the same signed bytes, so this one refuses.
  test("an issuer's token that names a member twice is MALFORMED_SD_JWT, whichever value is last: in its payload, its header, or an object inside either", async () => {
    const [issuer, holder] = [await generateKeyPair(), await generateKeyPair()];
    const resolveKey = makeKeyResolver(new Map(), new Map());
    const reason = async (payload: string, header = "") => (await verifySdJwt(await fromText(issuer, holder, payload, header), { resolveKey, requireKeyBinding: false, nowSec: T })).reason;
    const [past, ahead] = [T - DAY, T + DAY];
    const twice: readonly [string, string, string?][] = [
      ["exp, the later last", `"exp":${past},"exp":${ahead}`],
      ["exp, the earlier last", `"exp":${ahead},"exp":${past}`],
      ["exp, the same value both times", `"exp":${ahead},"exp":${ahead}`],
      ["exp, once written with an escape", `"exp":${past},"\\u0065xp":${ahead}`],
      ["a claim nobody reads", `"note":1,"note":2`],
      ["iss, beside its own", `"iss":"did:web:other.example"`],
      ["inside an object", `"place":{"town":"Karimabad","town":"Skardu"}`],
      ["inside an array's object", `"rows":[{"a":1},{"b":1,"b":2}]`],
      ["the header's kid", `"exp":${ahead}`, `,"kid":"did:web:other.example"`],
      ["inside the header", `"exp":${ahead}`, `,"x":{"y":1,"y":2}`],
    ];
    for (const [name, payload, header] of twice) expect({ name, reason: await reason(payload, header) }).toEqual({ name, reason: "MALFORMED_SD_JWT" });
    // One name in two objects, a name that is also a value, and text inside a string are none of them a repeat.
    const once: readonly [string, string][] = [
      ["one name in two objects", `"exp":${ahead},"a":{"exp":1},"b":{"exp":2}`],
      ["a name that is also a value", `"note":"note","list":["note","note"]`],
      ["text inside a string", `"note":"{\\"exp\\":1,\\"exp\\":2}","other":"\\\\"`],
    ];
    for (const [name, payload] of once) expect({ name, reason: await reason(payload) }).toEqual({ name, reason: null });

    // In the holder's export it is no artifact that can be read, and the note says why.
    const value = await fromText(issuer, holder, `"exp":${past},"exp":${ahead}`);
    const artifact = { kind: "sd-jwt" as const, value };
    const record = {
      manifest: {
        recordId: await recordIdOf(artifact), issuer: deriveDid(issuer.publicKey), relationship: null,
        type: { tag: VCT, family: "sd-jwt-vct", attestation: "issuer-signed" },
        receivedAtUnix: T, expiresAtUnix: ahead, retentionSource: "record", status: null, listing: "unlisted", keptUnlistedAtUnix: T,
      },
      artifact,
    } as unknown as HeldRecord;
    const kept = await verifyHeldRecord(record, { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: T, exportedAtUnix: null });
    expect(kept.reasons).toContain("MALFORMED_ARTIFACT");
    expect(kept.notes.some((n) => n.includes("names a member twice"))).toBe(true);
  });

  test("a disclosure whose object names a member twice is INVALID_DISCLOSURE, and a key binding that names one twice is KEY_BINDING_INVALID", async () => {
    const [issuer, holder] = [await generateKeyPair(), await generateKeyPair()];
    const resolveKey = makeKeyResolver(new Map(), new Map());
    const held = async (value: string): Promise<string> => {
      const d = bytesToBase64Url(enc.encode(`["salt-1","place",${value}]`));
      return fromText(issuer, holder, `"_sd_alg":"sha-256","_sd":[${JSON.stringify(await b64uSha256(d))}]`, "", [d]);
    };
    const asHeld = async (token: string) => (await verifySdJwt(token, { resolveKey, requireKeyBinding: false, nowSec: T })).reason;
    expect(await asHeld(await held(`{"town":"Karimabad","valley":{"name":"Hunza"}}`))).toBeNull();
    expect(await asHeld(await held(`{"town":"Karimabad","town":"Skardu"}`))).toBe("INVALID_DISCLOSURE");
    expect(await asHeld(await held(`{"valley":{"name":"Hunza","name":"Shigar"}}`))).toBe("INVALID_DISCLOSURE");

    const door = "did:web:door.example";
    const presented = async (headerText: string, payloadText: string) => {
      const token = await fromText(issuer, holder, `"note":"n"`);
      const binding = await jwsFromText(holder, `{"typ":"kb+jwt","alg":"EdDSA"${headerText}}`, `{"iat":${T},"nonce":"n-1","sd_hash":${JSON.stringify(await b64uSha256(token))},"aud":${JSON.stringify(door)}${payloadText}}`);
      return (await verifySdJwt(token + binding, { resolveKey, requireKeyBinding: true, audience: door, nonce: "n-1", nowSec: T })).reason;
    };
    expect(await presented("", "")).toBeNull();
    // The last value is the one this door asked for, so a reader of the last would accept it.
    expect(await presented("", `,"aud":${JSON.stringify(door)}`)).toBe("KEY_BINDING_INVALID");
    expect(await presented("", `,"nonce":"n-1"`)).toBe("KEY_BINDING_INVALID");
    expect(await presented(`,"typ":"kb+jwt"`, "")).toBe("KEY_BINDING_INVALID");
  });
});

describe("KS-A1b: a declaration is signed under its declarer's bare name", () => {
  test("a did:kash declarer's signature under a fragment, or under its key's did:key, is DECLARED_SIGNERS; under its own name it is its own", async () => {
    const w = await world();
    const kash = await party();
    // Listed, so that only the name the signature is under is in question.
    const trustLists = [await listing(kash.did)];
    const under = async (keyid: string, more: Parameters<typeof verifyDeclaredDecision>[1] = {}) =>
      codes(await verifyDeclaredDecision(await declared(declaration(kash.did, w.sha), { ...kash, keyid }), { trustLists, nowSec: NOW, ...more }));
    expect(await under(kash.did)).toEqual([]);
    for (const keyid of [`${kash.did}#alice-smith-born-1990`, `${kash.did}#`, toDidKey(kash.did)]) {
      expect({ keyid, codes: await under(keyid) }).toEqual({ keyid, codes: ["DECLARED_SIGNERS"] });
      // A key that names itself has no document to list a fragment in: the caller's own answer makes it no better.
      expect({ keyid, codes: await under(keyid, { resolveKey: () => kash.publicKey }) }).toEqual({ keyid, codes: ["DECLARED_SIGNERS"] });
    }
    // Beside its own signature, too: the words would ride along.
    const record = await declared(declaration(kash.did, w.sha), kash);
    const both = await withSignature(record, { ...kash, keyid: `${kash.did}#alice-smith-born-1990` });
    expect(codes(await verifyDeclaredDecision(both, { trustLists, nowSec: NOW }))).toEqual(["DECLARED_SIGNERS"]);
  });

  test("a did:web declarer's fragment counts only where the caller's resolver answered for that exact keyid, asked once", async () => {
    const w = await world();
    const signedAs = (keyid: string) => declared(declaration(WEB, w.sha), webSigner(w.fund, keyid));
    /** What a caller does with a DID document: it answers for the ids the document lists, and for no other. */
    const documentOf = (...ids: string[]) => (keyid: string): VerifyKey | null => (ids.includes(keyid) ? w.fund.publicKey : null);
    const lists = documentOf(WEB, `${WEB}#key-2`);
    expect(codes(await verifyDeclaredDecision(await signedAs(WEB), { resolveKey: lists }))).toEqual([]);
    expect(codes(await verifyDeclaredDecision(await signedAs(`${WEB}#key-2`), { resolveKey: lists }))).toEqual([]);
    expect(codes(await verifyDeclaredDecision(await signedAs(`${WEB}#alice-smith`), { resolveKey: lists }))).toEqual(["DECLARED_SIGNERS", "ISSUER_SIGNATURE"]);
    expect(codes(await verifyDeclaredDecision(await signedAs(`${WEB}#key-2`)))).toEqual(["DECLARED_SIGNERS", "ISSUER_SIGNATURE"]);
    // Its own name with no answer is a signature nobody could check, as before.
    expect(codes(await verifyDeclaredDecision(await signedAs(WEB)))).toEqual(["ISSUER_SIGNATURE"]);

    // One answer for each keyid, so what names a signer is what its signature was checked with.
    const asked: string[] = [];
    const once = await verifyDeclaredDecision(await withSignature(await signedAs(WEB), webSigner(w.fund, `${WEB}#key-2`)), {
      resolveKey: (keyid) => {
        asked.push(keyid);
        return lists(keyid);
      },
      receipt: { record: w.receipt },
    });
    expect(codes(once)).toEqual([]);
    expect([...asked].sort()).toEqual([...new Set(asked)].sort());

    // A resolver that throws has given no answer: the reader still reports, and never throws.
    const thrown = await verifyDeclaredDecision(await signedAs(`${WEB}#key-2`), {
      resolveKey: () => {
        throw new Error("the document could not be read");
      },
    });
    expect({ ok: thrown.ok, codes: codes(thrown) }).toEqual({ ok: false, codes: ["DECLARED_SIGNERS", "ISSUER_SIGNATURE", "MALFORMED"] });
  });
});

// Ruled on 2026-12-24: DSSE's own sentence wins, "Consumers MUST ignore unrecognized fields". The read had recommended a
// refusal. What else reads, keeps or writes an envelope is in envelope-extras.test.ts.
describe("KS-A1b: a declaration's envelope", () => {
  test("members outside DSSE's on a declaration, or on the receipt beside it, change nothing the reader gives back, and none of it holds them", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const carry = (e: DsseEnvelope): DsseEnvelope =>
      ({ ...e, note: "Alice Smith", signatures: e.signatures.map((s) => ({ ...s, who: "alice@example.com" })) }) as unknown as DsseEnvelope;
    const resolveKey = webKey(w.fund);
    const plain = await verifyDeclaredDecision(record, { resolveKey, receipt: { record: w.receipt } });
    expect(plain.ok).toBe(true);
    const carried: readonly [string, DsseEnvelope | string][] = [
      ["as an object", carry(record)],
      ["as a file's text", JSON.stringify(carry(record), null, 2)],
    ];
    for (const [name, given] of carried) {
      const r = await verifyDeclaredDecision(given, { resolveKey, receipt: { record: carry(w.receipt) } });
      expect({ name, report: r }).toEqual({ name, report: plain });
      expect(JSON.stringify(r)).not.toMatch(/alice/i);
    }
  });

  test("a member DSSE defines, named twice in the text, is MALFORMED: two readers could take two records from it", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const other = await declared(declaration(WEB, "0".repeat(64)), webSigner(w.fund));
    const q = JSON.stringify;
    const { keyid, sig } = record.signatures[0]!;
    const envelope = (entry: string, more = ""): string => `{${more}"payloadType":${q(record.payloadType)},"payload":${q(record.payload)},"signatures":[${entry}]}`;
    const entry = `{"keyid":${q(keyid)},"sig":${q(sig)}}`;
    const read = (text: string) => verifyDeclaredDecision(text, { resolveKey: webKey(w.fund) });
    expect((await read(envelope(entry))).ok).toBe(true);
    const twice: readonly [string, string][] = [
      ["payload", envelope(entry, `"payload":${q(other.payload)},`)],
      ["payload, once written with an escape", envelope(entry, `"p\\u0061yload":${q(other.payload)},`)],
      ["payloadType", envelope(entry, `"payloadType":"text/plain",`)],
      ["signatures", envelope(entry, `"signatures":[],`)],
      ["a signature's keyid", envelope(`{"keyid":"Alice Smith","keyid":${q(keyid)},"sig":${q(sig)}}`)],
      ["a second signature's sig", envelope(`${entry},{"keyid":${q(keyid)},"sig":"AAAA","sig":${q(sig)}}`)],
    ];
    for (const [name, text] of twice) {
      const r = await read(text);
      expect({ name, codes: codes(r), body: r.body, contentId: r.contentId }).toEqual({ name, codes: ["MALFORMED"], body: null, contentId: null });
      expect(JSON.stringify(r)).not.toMatch(/alice/i);
    }
    // One DSSE does not define is ignored whole, however often it is named, and whatever is named inside it.
    expect((await read(envelope(entry, `"note":1,"note":2,"more":{"payload":1,"payload":2,"signatures":[{"sig":1,"sig":2}]},`))).ok).toBe(true);
    for (const text of ["", "{", "null", "[]", `{"payloadType":${q(record.payloadType)}}`]) expect({ text, codes: codes(await read(text)) }).toEqual({ text, codes: ["MALFORMED"] });
  });

  test("a member of the wrong type is refused, as it was", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const read = async (over: object) => codes(await verifyDeclaredDecision({ ...record, ...over } as unknown as DsseEnvelope, { resolveKey: webKey(w.fund) }));
    const beside = (entry: unknown) => read({ signatures: [...record.signatures, entry] });
    expect(await read({})).toEqual([]);
    expect(await read({ payload: 7 })).toEqual(["MALFORMED"]);
    expect(await read({ signatures: { 0: record.signatures[0] } })).toEqual(["MALFORMED"]);
    expect(await read({ payloadType: null })).toEqual(["WRONG_TYPE"]);
    for (const entry of ["Alice Smith", null, { sig: record.signatures[0]!.sig }, { ...record.signatures[0], keyid: 7 }, { ...record.signatures[0], sig: ["Alice Smith"] }]) {
      expect({ entry, codes: await beside(entry) }).toEqual({ entry, codes: ["DECLARED_SIGNERS"] });
    }
  });
});

describe("KS-A1b: the receipt beside a declaration", () => {
  const AGENCY = "did:web:agency.example";
  /** An agency that signs its receipts as its own did:web, under a key its DID document lists. */
  async function webWorld() {
    const [agency, client, fund] = await Promise.all([generateKeyPair(), party(), generateKeyPair()]);
    const receipt = await receiptOf(webSigner(agency, `${AGENCY}#key-1`), AGENCY, client);
    return { agency, client, fund, receipt, sha: await payloadSha256(receipt) };
  }

  test("a did:web receipt's key comes from the receipt's own resolver, which is asked for the receipt alone", async () => {
    const w = await webWorld();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const alone = await verifyDeclaredDecision(record, { resolveKey: webKey(w.fund), receipt: { record: w.receipt } });
    expect({ codes: codes(alone), receiptIssuer: alone.receiptIssuer }).toEqual({ codes: ["RECEIPT_DOES_NOT_CHECK"], receiptIssuer: null });

    const asked: { readonly declaration: string[]; readonly receipt: string[] } = { declaration: [], receipt: [] };
    const both = await verifyDeclaredDecision(record, {
      resolveKey: (keyid) => (asked.declaration.push(keyid), webKey(w.fund)(keyid)),
      receipt: { record: w.receipt, resolveKey: (keyid) => (asked.receipt.push(keyid), webKey(w.agency, AGENCY)(keyid)) },
    });
    expect(both.problems).toEqual([]);
    expect([both.declarer, both.receiptIssuer]).toEqual([WEB, AGENCY]);
    // Each resolver hears its own record's names. The client's did:kash has no answer here, and is its own key.
    expect([...new Set(asked.declaration)]).toEqual([WEB]);
    expect([...new Set(asked.receipt)].sort()).toEqual([w.client.did, `${AGENCY}#key-1`].sort());

    // A key handed in for the receipt says nothing for a declaration, even one by the receipt's own issuer.
    const own = await declared(declaration(AGENCY, w.sha), webSigner(w.agency, AGENCY));
    const onlyTheReceipts = await verifyDeclaredDecision(own, { receipt: { record: w.receipt, resolveKey: webKey(w.agency, AGENCY) } });
    expect({ codes: codes(onlyTheReceipts), receiptIssuer: onlyTheReceipts.receiptIssuer }).toEqual({ codes: ["ISSUER_SIGNATURE"], receiptIssuer: AGENCY });
    // One resolver still answers for both, as it did, where the receipt is given none of its own.
    const shared = await verifyDeclaredDecision(own, { resolveKey: webKey(w.agency, AGENCY), receipt: { record: w.receipt } });
    expect([shared.declarer, shared.receiptIssuer]).toEqual([AGENCY, AGENCY]);

    // One that throws has given no answer: the receipt does not check, and the reader still reports.
    const thrown = await verifyDeclaredDecision(record, {
      resolveKey: webKey(w.fund),
      receipt: {
        record: w.receipt,
        resolveKey: () => {
          throw new Error("the document could not be read");
        },
      },
    });
    expect({ codes: codes(thrown), receiptIssuer: thrown.receiptIssuer }).toEqual({ codes: ["RECEIPT_DOES_NOT_CHECK"], receiptIssuer: null });
  });

  test("that a did:web party's key is the one its domain publishes is said of the receipt too, naming nobody", async () => {
    const w = await webWorld();
    const said = (r: { readonly notChecked: readonly string[] }) => r.notChecked.filter((n) => n.includes("the receipt's did:web"));
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const r = await verifyDeclaredDecision(record, { resolveKey: webKey(w.fund), receipt: { record: w.receipt, resolveKey: webKey(w.agency, AGENCY) } });
    expect(r.ok).toBe(true);
    expect(said(r)).toHaveLength(1);
    expect(said(r)[0]).not.toContain("did:web:");
    // A client that signs as its own did:web: its key was the caller's too.
    const CLIENT = "did:web:client.example";
    const agency = await party();
    const body = JSON.parse(new TextDecoder().decode(base64ToBytes(w.receipt.payload))) as AttestationBody;
    const byClient = await withSignature(
      await signEnvelope({ ...body, issuer: agency.did, counterparty: CLIENT, grade: 3 }, ATTESTATION_DST, webSigner(w.fund, CLIENT), { canonical: true }),
      agency,
    );
    const onClient = await declared(declaration(WEB, await payloadSha256(byClient)), webSigner(w.fund));
    const c = await verifyDeclaredDecision(onClient, { resolveKey: webKey(w.fund), receipt: { record: byClient, resolveKey: webKey(w.fund, CLIENT) } });
    expect({ ok: c.ok, receiptIssuer: c.receiptIssuer, said: said(c).length }).toEqual({ ok: true, receiptIssuer: agency.did, said: 1 });
    expect(JSON.stringify(c)).not.toContain(CLIENT);
    // Two keys that name themselves need no document, and nothing is said of one.
    const kash = await world();
    const k = await verifyDeclaredDecision(await declared(declaration(WEB, kash.sha), webSigner(kash.fund)), { resolveKey: webKey(kash.fund), receipt: { record: kash.receipt } });
    expect({ ok: k.ok, said: said(k) }).toEqual({ ok: true, said: [] });
  });

  test("the receipt is given as its text too: one that names a DSSE member twice is no receipt, and a member DSSE does not define is ignored", async () => {
    const w = await world();
    const record = await declared(declaration(WEB, w.sha), webSigner(w.fund));
    const beside = (receipt: DsseEnvelope | string) => verifyDeclaredDecision(record, { resolveKey: webKey(w.fund), receipt: { record: receipt } });
    const plain = await beside(w.receipt);
    expect(plain.ok).toBe(true);
    expect(await beside(JSON.stringify(w.receipt, null, 2))).toEqual(plain);
    const carried = { ...w.receipt, note: "Alice Smith", signatures: w.receipt.signatures.map((s) => ({ ...s, who: "alice@example.com" })) };
    expect(await beside(JSON.stringify(carried))).toEqual(plain);

    const other = await receiptOf(w.agency, w.agency.did, w.client);
    const twice = JSON.stringify(w.receipt).replace("{", `{"payload":${JSON.stringify(other.payload)},"note":"Alice Smith",`);
    for (const [name, text] of [
      ["a member named twice", twice],
      ["a countersigned record", JSON.stringify({ format: "kashscript-countersign/1", subject: w.receipt })],
      ["not JSON", "Alice Smith"],
      ["nothing", ""],
    ] as const) {
      const r = await beside(text);
      expect({ name, codes: codes(r), receiptIssuer: r.receiptIssuer }).toEqual({ name, codes: ["RECEIPT_NOT_A_RECEIPT"], receiptIssuer: null });
      expect(JSON.stringify(r)).not.toMatch(/alice/i);
    }
  });
});

describe("KS-A1b: a held credential's end", () => {
  test("its exp is the ceiling on its retention whatever the form of the number: a fraction reads as the whole second at or before it", async () => {
    const [issuer, holder] = [await generateKeyPair(), await generateKeyPair()];
    const iss = deriveDid(issuer.publicKey);
    const resolveKey = makeKeyResolver(new Map(), new Map());
    const END = T + 30 * DAY;
    /** What the check says of a credential whose signed `exp` is `exp`, held until `until` (null: no end). */
    const reasons = async (exp: number | null, until: number | null, retentionSource: "record" | "none-declared") => {
      const claims = { iss, iat: T - (T % DAY), vct: VCT, cnf: { jwk: jwkOf(holder.publicKey) }, ...(exp !== null ? { exp } : {}) };
      const artifact = { kind: "sd-jwt" as const, value: await issueSdJwt({ header: { kid: iss }, claims, signer: kjs(issuer) }) };
      const record: HeldRecord = {
        manifest: {
          recordId: await recordIdOf(artifact), issuer: iss, relationship: null,
          type: { tag: VCT, family: "sd-jwt-vct", attestation: "issuer-signed" },
          receivedAtUnix: T, expiresAtUnix: until, retentionSource, status: null, listing: "unlisted", keptUnlistedAtUnix: T,
        },
        artifact,
      };
      return (await verifyHeldRecord(record, { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: T, exportedAtUnix: null })).reasons;
    };
    for (const exp of [END, END + 0.5, END + 0.000001, END + 0.999]) {
      expect({ exp, held: await reasons(exp, END, "record") }).toEqual({ exp, held: [] });
      expect({ exp, sooner: await reasons(exp, END - DAY, "record") }).toEqual({ exp, sooner: [] });
      expect({ exp, past: await reasons(exp, END + 1, "record") }).toEqual({ exp, past: ["RETENTION_EXTENDED"] });
      expect({ exp, noEnd: await reasons(exp, null, "none-declared") }).toEqual({ exp, noEnd: ["RETENTION_EXTENDED"] });
    }
    // A credential with no exp sets no ceiling, as before.
    expect(await reasons(null, null, "none-declared")).toEqual([]);
    expect(await reasons(null, END, "record")).toEqual(["RETENTION_SOURCE_UNSUPPORTED"]);
  });
});

describe("NEXT (KS-A1's fresh read): not built", () => {
  // Recommended (the founder's, with ADR-0050 §2): a did:web declarer with path segments is not shown to be an
  // organisation by its form alone; a path can name a person on a shared host. Today any did:web is shown.
  test.skip("NEXT: a did:web declarer whose path names someone is not shown to be an organisation by its form", async () => {
    const w = await world();
    const person = "did:web:pages.example:people:alice-smith";
    const r = await verifyDeclaredDecision(await declared(declaration(person, w.sha), webSigner(w.fund, person)), { resolveKey: webKey(w.fund, person) });
    expect(r.declarerShownBy).not.toBe("did:web");
  });
});
