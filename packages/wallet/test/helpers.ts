import { join } from "node:path";
import { readFileSync } from "node:fs";
import { createHeadlessWallet, PracticeIssuer, PracticeNetwork, PracticePublisher, PracticeVerifier, PracticeEstablishment, PRACTICE_T0 } from "../src/headless";
import { PREDICATE_VCT, THANK_YOU_VCT } from "@kashscript/attest/exchange";
import { PRACTICE_RECORD_DST } from "../src/headless/practice/issuer";
import { sha256Hex } from "@kashscript/attest/chain";
import { COUNTERSIGN_BUNDLE_FORMAT, countersignRequestDigest, DST_COUNTERSIGN_ACCEPTANCE, DST_COUNTERSIGN_REQUEST, type CountersignBundle } from "@kashscript/attest/countersign";
import { pae, signEnvelope } from "@kashscript/attest/dsse";
import { base64ToBytes, bytesToBase64 } from "@kashscript/attest/ed25519";
import type { HeldArtifact, HeldRecord } from "@kashscript/attest/holder";
import { signBytes } from "@kashscript/attest/signing";
import { deriveDid, generateKeyPair, signEvent, signEventWith } from "@kashscript/identity-core";
import { WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";

export const VECTORS = join(import.meta.dir, "..", "..", "attest", "test", "vectors");
export const readVector = (path: string): string => readFileSync(join(VECTORS, path), "utf8");

export const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));

/** A practice world: a pinned publisher, a listed issuer, a café, two verifiers, and a person's headless wallet. */
export async function practiceWorld(seed = "test") {
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const issuer = await PracticeIssuer.create({ origin: "https://records.practice.invalid", name: "A practice records desk", now });
  const cafe = await PracticeEstablishment.create({ origin: "https://cafe.practice.invalid", name: "A practice café", now });
  const verifier = await PracticeVerifier.create({ origin: "https://verifier.practice.invalid", name: "A practice insurer", now });
  const other = await PracticeVerifier.create({ origin: "https://other.practice.invalid", name: "A practice buyer", now });
  for (const x of [issuer, cafe.issuer]) net.mount(x.origin, x.handler);
  for (const v of [verifier, other]) net.mount(v.origin, v.handler);
  const person = await createHeadlessWallet({ practice: true, seed, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(
    await publisher.list([
      { did: issuer.did, label: issuer.name, dsts: [PRACTICE_RECORD_DST, PREDICATE_VCT] },
      { did: cafe.issuer.did, label: cafe.name, dsts: [THANK_YOU_VCT] },
    ]),
  );
  return { clock, now, net, publisher, issuer, cafe, verifier, other, person, wallet: person.wallet };
}

export type World = Awaited<ReturnType<typeof practiceWorld>>;

/** Receive the practice visit record and a batch of copies of a yes. */
export async function receiveYes(w: World): Promise<void> {
  await w.wallet.proof.set(w.issuer.origin, "on", w.issuer.name);
  const r = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-visit", "practice-yes"])));
  if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
}

/* ── a host's book and a guest's acceptance (KS-Q11; shared by the door tests since TM-29i) ── */

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

/** A host's book, signing as itself: `booking.delivered/1` (OA-V1's shape, written here) and the acceptance request. */
export async function hostBooking(t: number) {
  const kp = await generateKeyPair();
  const did = deriveDid(kp.publicKey);
  const host = { ...kp, did, keyid: did };
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: "01JCPRACT1CE0B00K1NGWA11ET",
    org: "practice-host",
    actor: { class: "organisation", id: host.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(t - 4 * DAY),
    meta: { profile: "booking.delivered/1", reference: `kash-trade:0x${"cd".repeat(32)}`, door: "sabaat", listing: `${host.did}/listing/practice-room`, window: { start: iso(t - 5 * DAY), end: iso(t - 2 * DAY) } },
  };
  const subject = await signEnvelope(payload, WORK_RECORD_TYPE, host, { canonical: true });
  const body = {
    requestId: "csr_ks_q11_practice_0000000000001",
    requesterDid: host.did,
    subjectPayloadType: subject.payloadType,
    subjectDigestSha256: await sha256Hex(base64ToBytes(subject.payload)),
    statement: "Accept this receipt.",
    disclosures: [],
    nonceB64: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))),
    issuedAtUnix: t - 4 * DAY,
    expiresAtUnix: t + 3 * DAY,
    relationshipContext: "practice",
    withdrawalFeed: null,
  };
  const header = { typ: "countersign-request", v: 1 };
  const request = { header, body, signature: await signEvent(header, body, host.privateKey, { dst: DST_COUNTERSIGN_REQUEST }) };
  return { host, subject, request };
}

/** The members of the wallet's core the ceremony touches — as Indusland's `internalsOf` reads them. */
interface CoreLike {
  readonly relationships: { ensure(c: string): Promise<unknown>; ensureKey(r: unknown): Promise<{ keyId: string }> };
  readonly keys: {
    withSigner<T>(k: string, use: (s: never) => Promise<T>): Promise<T>;
    withEventSigner<T>(k: string, use: (s: never) => Promise<T>): Promise<T>;
  };
  readonly records: {
    build(a: HeldArtifact, o: { relationship: string | null; declaredRetention: number | null; keepUnlisted: boolean }): Promise<{ status: string; record?: HeldRecord; reasons?: string[] }>;
    hold(r: HeldRecord, l: { counterparty: string | null; boundKey: string | null; copyGroup: string | null; assignedVerifier: string | null }): Promise<string>;
  };
}
const coreOf = (w: unknown): CoreLike => (w as { core: CoreLike }).core;

export async function hold(wallet: unknown, bundle: CountersignBundle, hostDid: string, keyId: string | null): Promise<void> {
  const core = coreOf(wallet);
  const built = await core.records.build({ kind: "countersign-bundle", value: bundle }, { relationship: keyId, declaredRetention: null, keepUnlisted: true });
  if (built.status === "refused" || built.record === undefined) throw new Error(`hold: ${built.reasons?.join(", ")}`);
  await core.records.hold(built.record, { counterparty: hostDid, boundKey: keyId, copyGroup: null, assignedVerifier: null });
}

/** The guest accepts with the wallet's own key for this host (as Indusland's IL-V4 does), and keeps the bundle. */
export async function acceptAndHold(wallet: unknown, b: Awaited<ReturnType<typeof hostBooking>>, signedAt: number): Promise<{ bundle: CountersignBundle; keyId: string }> {
  const core = coreOf(wallet);
  const { keyId } = await core.relationships.ensureKey(await core.relationships.ensure(b.host.did));
  const accBody = {
    act: "countersign" as const,
    requestId: b.request.body.requestId,
    requestDigestSha256: await countersignRequestDigest(b.request),
    subjectPayloadType: b.subject.payloadType,
    subjectDigestSha256: b.request.body.subjectDigestSha256,
    countersignerDid: keyId,
    keyCustody: "subject-generated" as const,
    signedAtUnix: signedAt,
  };
  const header = { typ: "countersign", v: 1 };
  const signature = await core.keys.withEventSigner(keyId, (s: never) => signEventWith(header, accBody, s, { dst: DST_COUNTERSIGN_ACCEPTANCE }));
  const sig = await core.keys.withSigner(keyId, (s: never) => signBytes(s, pae(b.subject.payloadType, base64ToBytes(b.subject.payload)), "der"));
  const bundle = {
    formatVersion: COUNTERSIGN_BUNDLE_FORMAT,
    subject: { ...b.subject, signatures: [...b.subject.signatures, { keyid: keyId, sig: bytesToBase64(sig as Uint8Array) }] },
    request: b.request,
    acceptances: [{ header, body: accBody, signature }],
  } as unknown as CountersignBundle;
  await hold(wallet, bundle, b.host.did, keyId);
  return { bundle, keyId };
}
