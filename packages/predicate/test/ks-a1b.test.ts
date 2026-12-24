/**
 * KS-A1b, step 4, at a door (ADR-0050's note of 2026-12-24): DSSE's consumers MUST ignore a member it does not define,
 * so none reaches a door and none is handed on by one. A packet carries a record, its mandate and its witness's
 * checkpoint in the bare form, bound to the record id that form has; a rule and an adoption are read, and put in a
 * request, in the same form.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { MANDATE_DST, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { contentIdOf, recordIdOf } from "@kashscript/attest/holder";
import { InMemoryLogStore, newLogSalt, openTrustLog, saltedRecordHash } from "@kashscript/attest/log";
import { decodeJws } from "@kashscript/attest/sd-jwt";
import { readAdoption, signAdoption } from "../src/adoption";
import { BOOKING_DELIVERED_PROFILE, WORK_RECORD_TYPE, bookingReviewAboutRule, hiringAdoption, registerPracticeTypes } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketEntry, type RecordWitness } from "../src/packet";
import { readReceipt } from "../src/receipts";
import { openRuleRequest, readRule, ruleRequest, signRule, type ReadRule } from "../src/rule";
import { AS_OF, DAY, T0, countersigned, hiringWorld, iso, party, statusListAt, trustList, type Party } from "./world";

const MANDATES = "https://host.practice.invalid/status/mandates";
/** The same envelope with members DSSE does not define, on it and on each signature: words nobody signed. */
const carry = <T,>(e: T): T => {
  const env = e as DsseEnvelope;
  return { ...env, note: "Alice Smith", signatures: env.signatures.map((s) => ({ ...s, who: "alice@example.com" })) } as unknown as T;
};

let desk: Party;
let host: Party;
let seat: Party;
let guest: Party;
let rule: ReadRule;
let record: Record<string, unknown>;
let mandate: DsseEnvelope;

beforeAll(async () => {
  registerPracticeTypes();
  [desk, host, seat, guest] = await Promise.all([party(), party(), party(), party()]);
  rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
  const at = T0 - 3 * DAY;
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: "01JCPRACT1CE0KSA1BK00010",
    org: "practice-host",
    actor: { class: "organisation", id: seat.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(at),
    meta: { profile: BOOKING_DELIVERED_PROFILE, reference: `kash-trade:0x${"01".repeat(32)}`, door: "sabaat", window: { start: iso(at - 2 * DAY), end: iso(at) }, listing: `${host.did}/listing/room-a` },
  };
  record = (await countersigned(seat, guest, payload, at)) as unknown as Record<string, unknown>;
  const body: MandateBody = {
    id: `${host.did}/mandate/front-desk`,
    principal: host.did,
    delegate: { key: seat.did, kind: "seat", role: "Front desk" },
    scope: { kinds: ["receipt"] },
    dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: MANDATES },
    practice: true,
  };
  mandate = await signEnvelope(body, MANDATE_DST, host, { canonical: true });
});

/** The record's entry in a trust log, and the signed head that holds it: what the host hands the guest beside it. */
async function witnessed(): Promise<RecordWitness> {
  const key = await party();
  const log = await openTrustLog({ logId: `${key.did}/log/practice`, store: new InMemoryLogStore(), signer: key });
  const salt = newLogSalt();
  const contentId = await contentIdOf({ kind: "countersign-bundle", value: record });
  await log.append({ v: 1, kind: "attestation", issuer: host.did, salted: await saltedRecordHash(salt, contentId), claimedAtUnix: T0 - 2 * DAY });
  await log.checkpoint(T0 - DAY);
  return { inclusion: await log.inclusionProof(0), salt };
}

describe("a packet carries no member DSSE does not define", () => {
  test("a record, its mandate and its witness's checkpoint that hold some reach the door without them, bound to the record's own id, and count", async () => {
    const carriedRecord = { ...record, subject: carry(record.subject) };
    const plainId = await recordIdOf({ kind: "countersign-bundle", value: record });
    const request = ruleRequest(rule, { nonce: "ks-a1b-nonce-00000000", responseUri: "https://desk.practice.invalid/in" });
    const witness = await witnessed();
    const carriedWitness: RecordWitness = { ...witness, inclusion: { ...witness.inclusion, checkpoint: carry(witness.inclusion.checkpoint) } };
    const entry: PacketEntry = { kind: "artifact", queryId: "delivered", artifact: carriedRecord, signer: guest, mandate: carry(mandate), witness: carriedWitness };
    const packet = await buildPacket({ rule, request, entries: [entry], iatUnix: T0 });
    const [shown] = packet.vp_token.delivered as unknown as readonly { artifact: unknown; mandate: unknown; witness: unknown; kb: string }[];
    expect(shown!.artifact).toEqual(record);
    expect(shown!.mandate).toEqual(mandate);
    expect(shown!.witness).toEqual(witness);
    expect(JSON.stringify(packet)).not.toMatch(/alice/i);
    expect(decodeJws(shown!.kb)!.payload.artifact_sha256).toBe(plainId);

    const hosts = await trustList(desk, "about-hosts", [{ did: host.did, label: "A host (practice)", dsts: [WORK_RECORD_TYPE] }]);
    const check = await checkPacket({ rule, request, vp_token: packet.vp_token, ctx: { statusLists: [await statusListAt(host, MANDATES)], trustLists: [hosts] }, asOf: AS_OF });
    expect(check.problems).toEqual([]);
    expect(check.about).toEqual({ state: "resolved", about: { id: `${host.did}/listing/room-a` } });
    // A decision relies on it by the id it has without them.
    expect((await readReceipt({ ref: "r", value: carriedRecord }, { nowSec: T0 }))!.id).toBe(plainId);
  });
});

describe("a rule and an adoption are read and asked with in the bare form", () => {
  test("a rule and its adoption that hold some read as they would without them, and a request made from them holds none", async () => {
    const w = await hiringWorld();
    const anchor = await party();
    const signedRule = w.rule.envelope;
    const read = await readRule(carry(signedRule));
    expect(read).toEqual(w.rule);
    const signedAdoption = await signAdoption(hiringAdoption(anchor.did, w.rule), w.rule, anchor);
    const adoption = await readAdoption(carry(signedAdoption), read);
    expect(adoption).toEqual(await readAdoption(signedAdoption, w.rule));
    const request = ruleRequest(read, { nonce: "ks-a1b-nonce-00000001", responseUri: "https://anchor.practice.invalid/in", adoption });
    expect(request.kash_rule).toEqual(signedRule);
    expect(request.kash_adoption).toEqual(signedAdoption);
    expect(JSON.stringify(request)).not.toMatch(/alice/i);

    // A door that sends them all the same: the person's side opens what it would without them, and keeps none.
    const sent = { ...request, kash_rule: carry(request.kash_rule), kash_adoption: carry(request.kash_adoption) };
    const opened = await openRuleRequest(sent, T0);
    expect(opened).toEqual(await openRuleRequest(request, T0));
    expect(JSON.stringify(opened)).not.toMatch(/alice/i);
  });
});
