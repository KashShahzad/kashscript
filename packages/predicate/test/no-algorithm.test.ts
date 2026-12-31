/**
 * KS-B3 — a runtime whose WebCrypto does not have the algorithm a signature needs has judged nothing. Each reader a door
 * and a person's device use says so of the runtime, by identity-core's `ALG_UNAVAILABLE`: a door is never told that a good
 * packet does not check, and a person never that the decision they were given is none.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { MANDATE_DST, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope } from "@kashscript/attest/dsse";
import { decodeEnvelopePayload } from "@kashscript/attest/holder";
import { InMemoryLogStore, newLogSalt, openTrustLog, saltedRecordHash } from "@kashscript/attest/log";
import { presentSdJwt } from "@kashscript/attest/sd-jwt";
import { deriveDidForKey, generateP256KeyPair } from "@kashscript/identity-core";
import { untoldOfAnAlgorithmUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { readAdoption, signAdoption } from "../src/adoption";
import { decisionFromRoute, issueDecision, readDecision } from "../src/decision";
import { bookingReviewAboutRule, hiringAdoption, WORK_RECORD_TYPE } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketEntry, type RecordWitness } from "../src/packet";
import { readReceipt } from "../src/receipts";
import type { route } from "../src/route";
import { openRuleRequest, readRule, ruleRequest, signRule, signRuleRequest, type ReadRule } from "../src/rule";
import { AS_OF, bookingDelivered, countersigned, DAY, englishCert, hiringWorld, iso, party, statusListAt, T0, trustList, type HiringWorld } from "./world";

const RESPONSE = "https://door.practice.invalid/answer";
const NONCE = "n-no-algorithm-0123456789";
const STATUS = "https://practice.invalid/status/mandates";
const DOOR = { audience: "did:web:door.practice.invalid", nonce: "n-another-door-0123456789" };

let w: HiringWorld;
beforeAll(async () => {
  w = await hiringWorld();
});

/** What each call says where the runtime has no such algorithm. */
async function said(alg: "Ed25519" | "P-256", calls: Readonly<Record<string, () => unknown>>): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  for (const [name, call] of Object.entries(calls)) out[name] = await saidLacking(alg, call);
  return out;
}
const each = (calls: object, value: unknown): Record<string, unknown> => Object.fromEntries(Object.keys(calls).map((name) => [name, value]));

/** A packet as a door meets it (a text, posted by anyone), and the door's own check of it. */
async function packetOf(rule: ReadRule, entries: readonly PacketEntry[], ctx: Parameters<typeof checkPacket>[0]["ctx"]) {
  const request = ruleRequest(rule, { nonce: NONCE, responseUri: RESPONSE });
  const { vp_token } = await buildPacket({ rule, request, entries, iatUnix: T0 });
  return () => checkPacket({ rule, request, vp_token: JSON.stringify(vp_token) as never, ctx, asOf: AS_OF });
}

describe("an algorithm the runtime does not have", () => {
  test("says nothing of a rule, an adoption, a request, a receipt or a packet: none is told it does not check", async () => {
    const [anchor, copyKey, signed] = [await party(), await party(), await signRule(w.body, w.door)];
    const adoption = await signAdoption(hiringAdoption(anchor.did, w.rule), w.rule, anchor);
    const { request } = await signRuleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, iatUnix: T0 }, w.door);
    const cert = await englishCert(w.assessor, copyKey);
    const shown = await presentSdJwt(cert, () => true, copyKey, { aud: DOOR.audience, nonce: DOOR.nonce, iatUnix: T0 });
    const ctx = { trustLists: [w.list], nowSec: T0 };
    const calls = {
      readRule: () => readRule(signed),
      readAdoption: () => readAdoption(adoption, w.rule),
      openRuleRequest: () => openRuleRequest(JSON.stringify(request), T0),
      "readReceipt, a work record": () => readReceipt({ ref: "r1", value: w.projects[0] }, ctx),
      "readReceipt, a certificate held": () => readReceipt({ ref: "r2", value: cert }, ctx),
      "readReceipt, a certificate shown": () => readReceipt({ ref: "r3", value: shown }, ctx, { presentedTo: DOOR }),
      "checkPacket, with a work record": await packetOf(w.rule, [{ kind: "artifact", queryId: "projects", artifact: w.projects[0] as unknown as Record<string, unknown>, signer: w.doer }], { trustLists: [w.list] }),
      "checkPacket, with a certificate": await packetOf(w.rule, [{ kind: "sd-jwt", queryId: "english", held: cert, signer: copyKey }], { trustLists: [w.list] }),
    };
    for (const name of ["readReceipt, a certificate held", "readReceipt, a certificate shown"] as const) expect([name, (await calls[name]())?.counts]).toEqual([name, true]);
    expect((await calls["checkPacket, with a certificate"]()).problems).toEqual([]);
    expect(await said("Ed25519", calls)).toEqual(each(calls, "ALG_UNAVAILABLE"));
  }, 60_000);

  test("says nothing of a decision's copy, held or shown at the next door: it is never told to be none", async () => {
    const holder = await party();
    const routed = { route: "automatic-yes", reasons: [w.body.reasons.find((r) => r.outcome === "yes")!.code], fired: w.body.criteria.map((c) => c.id), missing: [], reliedOn: [], adoption: null } as unknown as Awaited<ReturnType<typeof route>>;
    const held = await issueDecision({ body: decisionFromRoute(routed, w.rule, { decidedAt: AS_OF }), rule: w.rule, issuer: w.door, holderPublicKey: holder.publicKey, iatUnix: T0, expUnix: T0 + 90 * DAY });
    const shown = await presentSdJwt(held, () => false, holder, { aud: DOOR.audience, nonce: DOOR.nonce, iatUnix: T0 });
    const calls = {
      held: () => readDecision(held, { nowSec: T0, rule: w.rule }),
      shown: () => readDecision(shown, { nowSec: T0, rule: w.rule, presentedTo: DOOR }),
      "read for what it shows alone": () => readDecision(held, { nowSec: T0 }),
    };
    expect([(await calls.held())?.ok, (await calls.shown())?.ok, (await calls["read for what it shows alone"]())?.decision.outcome]).toEqual([true, true, "yes"]);
    expect(await said("Ed25519", calls)).toEqual(each(calls, "ALG_UNAVAILABLE"));
    // What is no decision at all is still none, whatever the runtime has.
    expect(await said("Ed25519", { "a text": () => readDecision("no decision", { nowSec: T0 }), "nothing": () => readDecision("", { nowSec: T0 }) })).toEqual({ "a text": null, nothing: null });
  }, 60_000);

  test("says nothing of a witness beside a record: where only the log's own key cannot be run, the packet is not judged", async () => {
    const [desk, host, guest, frontDesk, logKey] = [await party(), await party(), await party(), await party(), await generateP256KeyPair()];
    const rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
    const { subject } = await bookingDelivered(host, guest, { start: T0 - 5 * DAY, end: T0 - 3 * DAY });
    const record = await countersigned(frontDesk, guest, decodeEnvelopePayload(subject) as Record<string, unknown>, T0 - 3 * DAY);
    const lists = { trustLists: [await trustList(desk, "hosts", [{ did: host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }])], statusLists: [await statusListAt(host, STATUS)] };
    const mandate: MandateBody = {
      id: `${host.did}/mandate/seat`,
      principal: host.did,
      delegate: { key: frontDesk.did, kind: "seat", role: "Front desk" },
      scope: { kinds: ["receipt"] },
      dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
      credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: STATUS },
      practice: true,
    };
    const view = await readReceipt({ ref: "r", value: record }, { ...lists, nowSec: T0 });
    const keyid = deriveDidForKey({ type: "P-256", publicKey: logKey.publicKey });
    const log = await openTrustLog({ logId: `${keyid}/log/practice`, store: new InMemoryLogStore(), signer: { alg: "ES256", keyid, ...logKey } });
    const salt = newLogSalt();
    await log.append({ v: 1, kind: "attestation", issuer: host.did, salted: await saltedRecordHash(salt, view!.contentId), claimedAtUnix: T0 - 2 * DAY });
    await log.checkpoint(T0 - 2 * DAY + 60);
    const witness: RecordWitness = { inclusion: await log.inclusionProof(0, 1, []), salt };
    const check = await packetOf(rule, [{ kind: "artifact", queryId: "delivered", artifact: record as unknown as Record<string, unknown>, signer: guest, mandate: await signEnvelope(mandate, MANDATE_DST, host, { canonical: true }), witness }], lists);
    expect((await check()).about).toEqual({ state: "resolved", about: { id: `${host.did}/listing/practice-room` } });
    expect(await said("P-256", { check })).toEqual({ check: "ALG_UNAVAILABLE" });
  }, 60_000);
});

describe("the source", () => {
  test("no `catch` takes a missing algorithm for a fault of what it reads", () => {
    expect(untoldOfAnAlgorithmUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
