/**
 * KS-B2 — a runtime that has no room for a moment has said nothing of the rule, the packet or the decision it was
 * reading. Each reader a door and a person's device use is asked with one of its asks for memory refused, each in turn:
 * it answers exactly as it does with room, or the runtime's own error comes through as itself. A door is never told that
 * a good packet does not read, nor a person that a good rule is none.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { MANDATE_DST, payloadSha256, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope } from "@kashscript/attest/dsse";
import { decodeEnvelopePayload } from "@kashscript/attest/holder";
import { readAdoption, signAdoption } from "../src/adoption";
import { decidePerson, decisionFromRoute, issueDecision, readDecision, validateDecision } from "../src/decision";
import { bookingReviewAboutRule, hiringAdoption, incomeRule, WORK_RECORD_TYPE } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketEntry } from "../src/packet";
import { readReceipt, signedPayloadOf } from "../src/receipts";
import { route } from "../src/route";
import { openRuleRequest, readRule, ruleRequest, signRule, signRuleRequest, type ReadRule } from "../src/rule";
import { untoldUnder } from "../../attest/test/helpers/catches";
import { refusedInTurn } from "../../attest/test/helpers/no-room";
import { AS_OF, bookingDelivered, countersigned, DAY, englishCert, hiringWorld, iso, party, statusListAt, T0, trustList, type HiringWorld } from "./world";

const RESPONSE = "https://door.practice.invalid/answer";
const NONCE = "n-no-room-0123456789";
const STATUS = "https://practice.invalid/status/mandates";

let w: HiringWorld;
beforeAll(async () => {
  w = await hiringWorld();
});

/** Each call, with one ask refused in turn: what it answered that is not so. Nothing, for each. */
async function untrue(calls: Readonly<Record<string, () => unknown>>): Promise<Record<string, readonly string[]>> {
  const out: Record<string, readonly string[]> = {};
  for (const [name, call] of Object.entries(calls)) {
    const walk = await refusedInTurn(call, (said) => said.slice(0, 200));
    if (walk.asks === 0 || walk.through === 0) out[name] = [`of ${walk.asks} asks refused, none came through`];
    else if (walk.untrue.length > 0) out[name] = walk.untrue;
  }
  return out;
}

const mandateOf = (principal: string, key: string, over: Partial<MandateBody> = {}): MandateBody => ({
  id: `${principal}/mandate/seat`,
  principal,
  delegate: { key, kind: "seat", role: "Front desk" },
  scope: { kinds: ["receipt"] },
  dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
  credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: STATUS },
  practice: true,
  ...over,
});

/** A packet as a door meets it (a text, posted by anyone), and the door's own check of it. */
async function packetOf(rule: ReadRule, entries: readonly PacketEntry[], ctx: Parameters<typeof checkPacket>[0]["ctx"]) {
  const request = ruleRequest(rule, { nonce: NONCE, responseUri: RESPONSE });
  const { vp_token } = await buildPacket({ rule, request, entries, iatUnix: T0 });
  const input = { rule, request, vp_token: JSON.stringify(vp_token) as never, ctx, asOf: AS_OF };
  return { check: () => checkPacket(input) };
}

describe("a moment without memory", () => {
  test("a rule, an adoption and a door's request: read, or the refusal", async () => {
    const [anchor, signed] = [await party(), await signRule(w.body, w.door)];
    const adoption = await signAdoption(hiringAdoption(anchor.did, w.rule), w.rule, anchor);
    const { request } = await signRuleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, iatUnix: T0 }, w.door);
    expect((await openRuleRequest(JSON.stringify(request), T0)).rule.hash).toBe(w.rule.hash);
    expect(
      await untrue({
        readRule: () => readRule(signed),
        readAdoption: () => readAdoption(adoption, w.rule),
        openRuleRequest: () => openRuleRequest(JSON.stringify(request), T0),
      }),
    ).toEqual({});
  }, 120_000);

  test("a receipt held: the same view, or the refusal", async () => {
    const ctx = { trustLists: [w.list], nowSec: T0 };
    const cert = await englishCert(w.assessor, await party());
    expect(
      await untrue({
        "a work record": () => readReceipt({ ref: "r1", value: w.projects[0] }, ctx),
        "a certificate": () => readReceipt({ ref: "r2", value: cert }, ctx),
        signedPayloadOf: () => signedPayloadOf("countersign-bundle", w.projects[0]),
      }),
    ).toEqual({});
  }, 120_000);

  test("a packet a door checks: the same check, or the refusal", async () => {
    const [certKey, wordKey, desk, host, guest, frontDesk] = await Promise.all([party(), party(), party(), party(), party(), party()]);
    const hiring = await packetOf(
      w.rule,
      [
        { kind: "artifact", queryId: "projects", artifact: w.projects[0] as unknown as Record<string, unknown>, signer: w.doer },
        { kind: "sd-jwt", queryId: "english", held: await englishCert(w.assessor, certKey), signer: certKey },
        { kind: "own-word", queryId: "availability_word", fields: { availableFrom: "2026-11-15" }, signer: wordKey },
      ],
      { trustLists: [w.list] },
    );
    // A receipt a seat's key signed, with the host's mandate to that key beside it.
    const rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
    const { subject } = await bookingDelivered(host, guest, { start: T0 - 5 * DAY, end: T0 - 3 * DAY });
    const record = await countersigned(frontDesk, guest, decodeEnvelopePayload(subject) as Record<string, unknown>, T0 - 3 * DAY);
    const beside = await packetOf(
      rule,
      [{ kind: "artifact", queryId: "delivered", artifact: record as unknown as Record<string, unknown>, signer: guest, mandate: await signEnvelope(mandateOf(host.did, frontDesk.did), MANDATE_DST, host, { canonical: true }) }],
      { trustLists: [await trustList(desk, "hosts", [{ did: host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }])], statusLists: [await statusListAt(host, STATUS)] },
    );
    expect((await hiring.check()).problems).toEqual([]);
    expect((await beside.check()).about).toEqual({ state: "resolved", about: { id: `${host.did}/listing/practice-room` } });
    expect(await untrue({ "of three kinds of proof": hiring.check, "with a mandate beside a record": beside.check })).toEqual({});
  }, 240_000);

  test("a decision, a person's with its mandate and a copy of one: the same reading, or the refusal", async () => {
    const [lender, seat, other, holder] = await Promise.all([party(), party(), party(), party()]);
    const income = await readRule(await signRule(incomeRule({ lender: lender.did, predicateIssuer: other.did }), lender));
    const mandate = await signEnvelope(mandateOf(lender.did, seat.did, { scope: { kinds: ["decision"], outcomes: ["accepted", "not-yet", "refused"] } }), MANDATE_DST, lender, { canonical: true });
    const body = await decidePerson({
      rule: income,
      outcome: "yes",
      reasons: ["income-shown"],
      fired: income.body.criteria.map((c) => c.id),
      missing: [],
      reliedOn: [],
      seat: { role: "Credit officer", did: seat.did, signer: seat, mandate: { id: `${lender.did}/mandate/seat`, hash: await payloadSha256(mandate) } },
      decidedAt: AS_OF,
    });
    const said = { route: "automatic-yes", reasons: [w.body.reasons.find((r) => r.outcome === "yes")!.code], fired: w.body.criteria.map((c) => c.id), missing: [], reliedOn: [], adoption: null } as unknown as Awaited<ReturnType<typeof route>>;
    const copy = await issueDecision({ body: decisionFromRoute(said, w.rule, { decidedAt: AS_OF }), rule: w.rule, issuer: w.door, holderPublicKey: holder.publicKey, iatUnix: T0, expUnix: T0 + 90 * DAY });
    expect((await validateDecision(body, income, undefined, { mandate })).refusals).toEqual([]);
    expect((await readDecision(copy, { nowSec: T0, rule: w.rule }))?.ok).toBe(true);
    expect(
      await untrue({
        "a person's, with its mandate": () => validateDecision(body, income, undefined, { mandate }),
        "a copy of one": () => readDecision(copy, { nowSec: T0, rule: w.rule }),
      }),
    ).toEqual({});
  }, 120_000);
});

describe("the source", () => {
  /** Each `catch` that does not ask `rethrowIfOutOfRoom` first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "feel/check.ts: if (e instanceof FeelSyntaxError) {": "takes one kind of error and throws every other",
    "feel/evaluate.ts: if (e instanceof BudgetExceeded) return { value: null, exhausted: true };": "takes one kind of error and throws every other",
    "feel/index.ts: if (e instanceof FeelSyntaxError) return false;": "takes one kind of error and throws every other",
  };

  test("no `catch` takes any error for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(join(import.meta.dir, "..", "src"))).toEqual(Object.keys(LEFT).sort());
  });
});
