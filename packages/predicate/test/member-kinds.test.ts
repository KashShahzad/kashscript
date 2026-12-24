/**
 * KS-A1d (ADR-0050's note *KS-A1d* of 2026-12-24): what a stranger hands to a desk, and is not the kind its reader
 * expects, never ends a check. attest's own readers are held by `packages/attest/test/member-kinds.test.ts`; here are the
 * places where predicate reads a stranger's value itself, each by the answer it already had.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { MANDATE_DST, payloadSha256, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { bytesToBase64 } from "@kashscript/attest/ed25519";
import type { StatusListReport, TrustListReport } from "@kashscript/attest/holder";
import { decidePerson, validateDecision } from "../src/decision";
import { BOOKING_DELIVERED_PROFILE, bookingReviewAboutRule, incomeRule, registerPracticeTypes, WORK_RECORD_TYPE } from "../src/fixtures";
import { evaluateFeel, parseDateTime, type FeelValue } from "../src/feel";
import { buildPacket, checkPacket, type PacketCheck } from "../src/packet";
import { readRule, ruleRequest, signRule, type ReadRule } from "../src/rule";
import { AS_OF, DAY, T0, countersigned, iso, party, statusListAt, trustList, type Party } from "./world";

/** JSON values that are no list, no object and no text of ours; the first cannot be written as text at all. */
const ODD: readonly unknown[] = [JSON.parse('{"toString":1}'), {}, 1, true, null, "x", undefined];
const STATUS_LIST = "https://host.practice.invalid/status/mandates";

let host: Party;
let desk: Party;
let seat: Party;
let guest: Party;
let rule: ReadRule;
let known: TrustListReport;
let current: StatusListReport;

beforeAll(async () => {
  registerPracticeTypes();
  [host, desk, seat, guest] = await Promise.all([party(), party(), party(), party()]);
  rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
  known = await trustList(desk, "about-hosts", [{ did: host.did, label: "A host (practice)", dsts: [WORK_RECORD_TYPE] }]);
  current = await statusListAt(host, STATUS_LIST);
});

const request = () => ruleRequest(rule, { nonce: "ks-a1d-nonce-0000001", responseUri: "https://desk.practice.invalid/in" });
const mandateOf = (id: string, kinds: NonNullable<MandateBody["scope"]["kinds"]>): MandateBody => ({
  id: `${host.did}/mandate/${id}`,
  principal: host.did,
  delegate: { key: seat.did, kind: "seat", role: "Front desk" },
  scope: { kinds },
  dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
  credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: STATUS_LIST },
  practice: true,
});
/** One receipt of the host's, signed by its seat, with the seat's mandate beside it; `change` is what a presenter does to the item. */
async function presentedWith(change: (item: Record<string, unknown>) => void, on: (check: () => Promise<PacketCheck>) => Promise<PacketCheck> = (check) => check()): Promise<PacketCheck> {
  const at = T0 - 3 * DAY;
  const artifact = (await countersigned(
    seat,
    guest,
    {
      spec: "oreoasis.work-record/1", receiptId: "01JCPRACT1CE0KSA1D0K0010", org: "practice-host", actor: { class: "organisation", id: seat.did }, shape: "accepted",
      action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." }, inputs: [], outputs: [], status: "completed", timestamp: iso(at),
      meta: { profile: BOOKING_DELIVERED_PROFILE, reference: `kash-trade:0x${"0001".repeat(16)}`, door: "sabaat", window: { start: iso(at - 2 * DAY), end: iso(at) }, listing: `${host.did}/listing/room-a` },
    },
    at,
  )) as unknown as Record<string, unknown>;
  const mandate = await signEnvelope(mandateOf("front-desk", ["receipt"]), MANDATE_DST, host, { canonical: true });
  const req = request();
  const packet = await buildPacket({ rule, request: req, entries: [{ kind: "artifact", queryId: "delivered", artifact, signer: guest, mandate }], iatUnix: T0 });
  const token = structuredClone(packet.vp_token) as unknown as Record<string, Record<string, unknown>[]>;
  change(token.delivered![0]!);
  return on(() => checkPacket({ rule, request: req, vp_token: token, ctx: { statusLists: [current], trustLists: [known] }, asOf: AS_OF }));
}

describe("a packet", () => {
  test("whose vp_token is a text that is no JSON is one that is not an object, as a text that holds a number is", async () => {
    for (const vp_token of ["1", "null", "[]", "", " ", "{", "not json", '{"delivered":', "\ud800"]) {
      const c = await checkPacket({ rule, request: request(), vp_token, ctx: {}, asOf: AS_OF });
      expect({ vp_token, problems: c.problems, about: c.about.state }).toEqual({ vp_token, problems: [{ queryId: "", why: "the vp_token is not an object" }], about: "missing" });
    }
    const text = await checkPacket({ rule, request: request(), vp_token: '{"unknown":[]}', ctx: {}, asOf: AS_OF });
    expect(text.problems).toEqual([{ queryId: "unknown", why: "the rule asks nothing under this id" }]);
  });

  test("a mandate beside a record that does not read speaks for nobody, and the record beside it is still judged", async () => {
    const good = await presentedWith(() => {});
    expect(good.about).toEqual({ state: "resolved", about: { id: `${host.did}/listing/room-a` } });
    for (const signatures of [...ODD, [null], ["x"], [1]]) {
      const c = await presentedWith((item) => void (item.mandate = { ...(item.mandate as DsseEnvelope), signatures }));
      // A list that holds no signature is a list: the envelope reads, and nobody signed it.
      const why = Array.isArray(signatures) ? "the mandate's principal did not sign it" : "the mandate beside it does not read";
      expect({ signatures, about: c.about.state, receipts: c.byCriterion.delivered?.receipts.length, why: c.problems.map((p) => p.why.replace(/^.*, (?=the mandate)/, "")) }).toEqual({ signatures, about: "conflict", receipts: 1, why: [why] });
    }
    await expect(presentedWith(() => {}, (check) => withoutKey(host.publicKey, check))).rejects.toThrow("nothing was judged");
    for (const member of ["payload", "payloadType"]) {
      for (const odd of ODD) {
        const c = await presentedWith((item) => void (item.mandate = { ...(item.mandate as DsseEnvelope), [member]: odd }));
        expect({ member, odd, about: c.about.state, receipts: c.byCriterion.delivered?.receipts.length }).toEqual({ member, odd, about: "conflict", receipts: 1 });
      }
    }
  });
});

/** `ask`, on an engine that cannot run one key's algorithm, as one without Ed25519 cannot. */
async function withoutKey<T>(key: Uint8Array, ask: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as { importKey: (format: string, bytes: unknown, ...rest: unknown[]) => Promise<unknown> };
  const original = subtle.importKey;
  subtle.importKey = (format, bytes, ...rest) =>
    format === "raw" && bytes instanceof Uint8Array && bytesToBase64(bytes) === bytesToBase64(key) ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : original.call(subtle, format, bytes, ...rest);
  try {
    return await ask();
  } finally {
    subtle.importKey = original;
  }
}

describe("a decision", () => {
  test("whose cited mandate is handed in as something else, or as an envelope that does not read, is MANDATE_MISMATCH", async () => {
    const income = await readRule(await signRule(incomeRule({ lender: host.did, predicateIssuer: guest.did }), host));
    const mandate = await signEnvelope(mandateOf("credit-officer", ["decision"]), MANDATE_DST, host, { canonical: true });
    const decided = await decidePerson({
      rule: income, outcome: "yes", reasons: ["income-shown"], fired: income.body.criteria.map((c) => c.id), missing: [], reliedOn: [],
      seat: { role: "Credit officer", did: seat.did, signer: seat, mandate: { id: `${host.did}/mandate/credit-officer`, hash: await payloadSha256(mandate) } }, decidedAt: AS_OF,
    });
    const judged = async (given: unknown) => (await validateDecision(decided, income, undefined, { mandate: given as DsseEnvelope })).refusals.map((r) => r.code);
    expect(await judged(mandate)).toEqual([]);
    // Not to be read as "does not check": where the engine cannot run the key's algorithm, nothing was judged (d11). A guard: it held before.
    await expect(withoutKey(host.publicKey, () => judged(mandate))).rejects.toThrow("nothing was judged");
    const odd = ODD.filter((v) => v !== undefined);
    for (const given of [...odd, [], ...["payload", "payloadType", "signatures"].flatMap((member) => ODD.map((v) => ({ ...mandate, [member]: v }))), ...[[null], ["x"], [1]].map((signatures) => ({ ...mandate, signatures }))]) {
      expect({ given, codes: [...new Set(await judged(given))] }).toEqual({ given, codes: ["MANDATE_MISMATCH"] });
    }
  });
});

describe("a rule's condition", () => {
  test("over a duration too long for any date is null, as one that ends in a year past the last already is: it never stops the evaluation", () => {
    const at = parseDateTime(AS_OF)!;
    const ev = (days: string, op: "+" | "-"): FeelValue => evaluateFeel(`at ${op} duration(length)`, { at, length: `P${days}D` }).value;
    expect([ev("1", "+"), ev("1", "-")].map((v) => (v as { kind?: string } | null)?.kind)).toEqual(["date and time", "date and time"]);
    for (const digits of [12, 20, 100, 308, 309, 310, 400, 2_000]) {
      for (const op of ["+", "-"] as const) expect({ digits, op, value: ev("9".repeat(digits), op) }).toEqual({ digits, op, value: null });
    }
  });
});
