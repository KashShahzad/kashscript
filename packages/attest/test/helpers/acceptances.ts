/**
 * KS-B2's test parties, and the parts of a countersign bundle one by one, so that a test can put a good part beside a
 * bad one. A party is of either key type, and signs under either spelling of its key's name. Every key is made in the
 * test and written nowhere.
 */

import { deriveDidForKey, generateKeyPair, generateP256KeyPair, signEventWith, toDidKey, type EventSigner } from "@kashscript/identity-core";
import { sha256Hex } from "../../src/chain";
import {
  COUNTERSIGN_BUNDLE_FORMAT,
  countersignRequestDigest,
  DST_COUNTERSIGN_ACCEPTANCE,
  DST_COUNTERSIGN_REQUEST,
  DST_COUNTERSIGN_WITHDRAWAL,
  type CountersignBundle,
  type SignedCountersignAcceptance,
  type SignedCountersignRequest,
  type SignedCountersignWithdrawal,
} from "../../src/countersign";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../../src/dsse";
import { base64ToBytes, bytesToBase64 } from "../../src/ed25519";
import { makeKeyResolver, recordIdOf, statusEntryOf, verifyHeldRecord, type HeldRecordReport, type HoldingManifest, type StatusListReport } from "../../src/holder";
import { signBytes } from "../../src/signing";

export const T0 = 1_700_000_000;
export const HOUR = 3_600;
/** A record type a holder reads as a record. */
export const WORK = "application/vnd.oreoasis.work-record+json";

export interface Party {
  /** Its key's one canonical name. */
  readonly did: string;
  /** The name it signs under: the same, or the `did:key` spelling of it. */
  readonly name: string;
  readonly dsse: DsseSigner;
  readonly event: EventSigner;
}

export async function party(alg: "Ed25519" | "ES256" = "Ed25519", spelled: "did:kash" | "did:key" = "did:kash"): Promise<Party> {
  const kp = alg === "ES256" ? await generateP256KeyPair() : await generateKeyPair();
  const did = deriveDidForKey({ type: alg === "ES256" ? "P-256" : "Ed25519", publicKey: kp.publicKey });
  const name = spelled === "did:key" ? toDidKey(did) : did;
  return {
    did,
    name,
    dsse: (alg === "ES256" ? { alg: "ES256", ...kp, keyid: name } : { ...kp, keyid: name }) as DsseSigner,
    event: (alg === "ES256" ? { alg: "es256", ...kp } : { alg: "ed25519", privateKey: kp.privateKey }) as EventSigner,
  };
}

/** A record as a host signs one, before anybody accepted it. */
export const recordBy = (by: Party, payload: Readonly<Record<string, unknown>> = {}): Promise<DsseEnvelope> =>
  signEnvelope({ spec: "oreoasis.work-record/1", receiptId: "SAMPLE-1", org: "sample-guesthouse", shape: "accepted", status: "completed", ...payload }, WORK, by.dsse, { canonical: true });

/** The same bytes, signed by one more key. */
export async function alsoSignedBy(record: DsseEnvelope, by: Party): Promise<DsseEnvelope> {
  const sig = await signBytes(by.dsse, pae(record.payloadType, base64ToBytes(record.payload)), "der");
  return { ...record, signatures: [...record.signatures, { keyid: by.name, sig: bytesToBase64(sig) }] };
}

export async function requestBy(by: Party, record: DsseEnvelope, over: Partial<SignedCountersignRequest["body"]> = {}): Promise<SignedCountersignRequest> {
  const header = { typ: "countersign-request", v: 1 };
  const body = {
    requestId: "csr_00000000000000000000000000000001",
    requesterDid: by.name,
    subjectPayloadType: record.payloadType,
    subjectDigestSha256: await sha256Hex(base64ToBytes(record.payload)),
    statement: "The output described in this record was received and accepted.",
    disclosures: [],
    nonceB64: bytesToBase64(new Uint8Array(32).fill(9)),
    issuedAtUnix: T0,
    expiresAtUnix: T0 + HOUR,
    relationshipContext: "sample",
    withdrawalFeed: null,
    ...over,
  };
  return { header, body, signature: await signEventWith(header, body, by.event, { dst: DST_COUNTERSIGN_REQUEST }) };
}

export async function acceptanceBy(by: Party, request: SignedCountersignRequest, over: Partial<SignedCountersignAcceptance["body"]> = {}): Promise<SignedCountersignAcceptance> {
  const header = { typ: "countersign", v: 1 };
  const body = {
    act: "countersign" as const,
    requestId: request.body.requestId,
    requestDigestSha256: await countersignRequestDigest(request),
    subjectPayloadType: request.body.subjectPayloadType,
    subjectDigestSha256: request.body.subjectDigestSha256,
    countersignerDid: by.name,
    keyCustody: "subject-generated" as const,
    signedAtUnix: T0 + 60,
    ...over,
  };
  return { header, body, signature: await signEventWith(header, body, by.event, { dst: DST_COUNTERSIGN_ACCEPTANCE }) };
}

/** An acceptance in somebody's name that they never signed: all of it reads, and the signature is another key's. */
export async function forgedAcceptance(inTheNameOf: Party, by: Party, request: SignedCountersignRequest): Promise<SignedCountersignAcceptance> {
  return acceptanceBy(by, request, { countersignerDid: inTheNameOf.name });
}

export async function withdrawalBy(by: Party, request: SignedCountersignRequest, withdrawnAtUnix: number): Promise<SignedCountersignWithdrawal> {
  const header = { typ: "countersign-withdrawal", v: 1 };
  const body = { act: "withdraw" as const, requestId: request.body.requestId, requestDigestSha256: await countersignRequestDigest(request), withdrawnAtUnix };
  return { header, body, signature: await signEventWith(header, body, by.event, { dst: DST_COUNTERSIGN_WITHDRAWAL }) };
}

export const bundleOf = (subject: DsseEnvelope, request: SignedCountersignRequest, acceptances: readonly unknown[], extra: Partial<CountersignBundle> = {}): CountersignBundle =>
  ({ formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject, request, acceptances, withdrawal: null, ...extra }) as CountersignBundle;

/** A host's record that a guest accepted, whole and good, and its parts. */
export async function accepted(alg: "Ed25519" | "ES256" = "Ed25519", spelled: "did:kash" | "did:key" = "did:kash") {
  const [host, guest] = await Promise.all([party(alg, spelled), party(alg, spelled)]);
  const alone = await recordBy(host);
  const record = await alsoSignedBy(alone, guest);
  const request = await requestBy(host, alone);
  const acceptance = await acceptanceBy(guest, request);
  return { host, guest, alone, record, request, acceptance, bundle: bundleOf(record, request, [acceptance]) };
}

/** The manifest a wallet writes beside a bundle it took as countersigned, claiming nothing else. */
export async function manifestFor(bundle: CountersignBundle): Promise<HoldingManifest> {
  return {
    recordId: await recordIdOf({ kind: "countersign-bundle", value: bundle }),
    issuer: bundle.request.body.requesterDid,
    relationship: null,
    type: { tag: bundle.subject.payloadType, family: "dsse-type", attestation: "countersigned" },
    receivedAtUnix: T0 + 90,
    expiresAtUnix: null,
    retentionSource: "none-declared",
    status: statusEntryOf(JSON.parse(new TextDecoder().decode(base64ToBytes(bundle.subject.payload)))),
    listing: "unlisted",
    keptUnlistedAtUnix: T0 + 90,
  };
}

/** What attest's holder says of one bundle kept as countersigned. */
export async function heldAs(bundle: CountersignBundle, statusLists: readonly StatusListReport[] = [], nowSec: number = T0 + 120): Promise<HeldRecordReport> {
  const record = { manifest: await manifestFor(bundle), artifact: { kind: "countersign-bundle" as const, value: bundle } };
  return verifyHeldRecord(record, { resolveKey: makeKeyResolver(new Map(), new Map()), trustLists: [], statusLists, revocations: [], nowSec, exportedAtUnix: null });
}
