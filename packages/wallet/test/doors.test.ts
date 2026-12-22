import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { verifyTrustList } from "@kashscript/attest/holder";
import { DECISION_VCT } from "@kashscript/predicate";
import { cpdRule, PRACTICE_VCT, registerPracticeTypes } from "@kashscript/predicate/fixtures";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { isWalletError } from "../src/errors";
import { bookingReviewRule } from "@kashscript/predicate/fixtures";
import { acceptAndHold, hold, hostBooking } from "./helpers";

// Each door's world builds keys, a trust list and a rule before its test begins. On a machine busy with another suite,
// four tests here ran past Bun's 5-second default and failed the whole run (2026-12-23: 5000 to 5204 ms; one more at
// 2640 ms). So every test in this file has 30 seconds: a test that hangs still fails (TM-29x, ADR-0048 §5).
setDefaultTimeout(30_000);

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const dateOf = (t: number): string => iso(t).slice(0, 10);

interface Activity {
  readonly recordId: string;
  readonly hours: number;
  readonly structured: boolean;
  readonly completedOn: string;
}

/** A practice world: a CPD provider and two professional bodies' doors, all listed by one pinned publisher, and a person's wallet. */
async function doorWorld() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const provider = await PracticeIssuer.create({
    origin: "https://cpd.practice.invalid",
    name: "A practice CPD provider",
    now,
    extra: {
      "cpd-record": {
        vct: PRACTICE_VCT.cpdRecord,
        // The same record in every copy; a fresh holder key in each.
        issue: async ({ holder, now: t, context, signer }) =>
          issueSdJwt({
            header: { kid: signer.did },
            claims: { iss: signer.did, iat: t - (t % DAY), exp: t + 365 * DAY, vct: PRACTICE_VCT.cpdRecord, cnf: { jwk: jwkOf(holder) }, practice: true },
            sdProperties: { ...(context as Activity) },
            decoys: 2,
            signer,
          }),
      },
    },
  });
  const deskA = await PracticeDesk.create({ origin: "https://body.practice.invalid", name: "A practice professional body", now });
  const deskB = await PracticeDesk.create({ origin: "https://other-body.practice.invalid", name: "Another practice body", now });
  for (const h of [provider, deskA, deskB]) net.mount(h.origin, h.handler);
  const list = await publisher.list([
    { did: provider.did, label: provider.name, dsts: [PRACTICE_VCT.cpdRecord] },
    { did: deskA.did, label: deskA.name, dsts: [DECISION_VCT] },
    { did: deskB.did, label: deskB.name, dsts: [DECISION_VCT] },
  ]);
  const report = await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: now() });
  const dates = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };
  for (const desk of [deskA, deskB]) {
    desk.trustLists = [report];
    await desk.publish(cpdRule({ body: desk.did, providerList: `${publisher.did}#${report.listId}` }, { dates }));
  }
  const person = await createHeadlessWallet({ practice: true, seed: "doors", now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(provider.origin, "on", provider.name);
  let n = 0;
  const receive = async (hours: number, structured: boolean, daysAgo: number) => {
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(provider.offer(["cpd-record"], { recordId: `cpd-${++n}`, hours, structured, completedOn: dateOf(PRACTICE_T0 - daysAgo * DAY) })));
    if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  };
  return { clock, net, publisher, provider, deskA, deskB, person, wallet: person.wallet, receive };
}

describe("the wallet's door — a rule checked on the person's side first", () => {
  test("the CPD door end to end: checklist, packet on yes, an automatic yes, the decision held as a receipt", async () => {
    const w = await doorWorld();
    await w.receive(50, true, 100);
    await w.receive(40, true, 300);
    await w.receive(45, false, 500);

    const view = await w.wallet.doors.open(await w.deskA.request());
    const state = Object.fromEntries(view.checklist.rows.map((r) => [r.criterion, r.state]));
    expect(state).toEqual({ "cycle-hours": "answered", "structured-hours": "answered", declaration: "own-word" });
    expect(view.decider).toBe("CPD officer");
    expect(view.declineCosts).toContain("Saying no costs only this");

    const sent = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } });
    const answer = sent.answer as { route: string };
    expect(answer.route).toBe("automatic-yes");
    expect(w.deskA.received[0]!.check.problems).toEqual([]);

    // The decision comes back as a receipt the person keeps: the asking door's one copy, kept on the yes at the door
    // (TM-29i; ADR-0044, Q3 and Q4) — the per-place switch not asked.
    expect(sent.decision.status).toBe("stored");
    const decisions = (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    expect(decisions.length).toBe(1);
    expect(decisions.every((d) => d.manifest.issuer === w.deskA.did && d.local.assignedVerifier === w.deskA.clientId)).toBe(true);
    expect(await w.wallet.proof.get(w.deskA.origin)).toBe("unset");
  });

  test("an anchor's door: another body adopts the rule at 150 hours — the checklist reads its value, and the decision is the anchor's (d85(b) rule 8, (d))", async () => {
    const w = await doorWorld();
    await w.receive(50, true, 100);
    await w.receive(40, true, 300);
    await w.receive(45, false, 500);
    const rule = (await w.wallet.doors.open(await w.deskA.request())).rule;
    const adoption = await w.deskB.adopt(rule, "cpd-cycle", { minHours: 150 });

    // 135 hours: enough under the rule's own 120, not under the anchor's 150.
    const short = await w.wallet.doors.open(await w.deskB.request());
    expect(short.door).toBe(w.deskB.clientId);
    expect(short.adoption?.hash).toBe(adoption.hash);
    expect(short.adoption?.body.parameters).toEqual({ minHours: 150 });
    expect(short.checklist.rows.find((r) => r.criterion === "cycle-hours")!.state).toBe("missing");

    await w.receive(20, true, 50);
    const view = await w.wallet.doors.open(await w.deskB.request());
    expect(view.checklist.rows.find((r) => r.criterion === "cycle-hours")!.state).toBe("answered");
    const sent = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } });
    const answer = sent.answer as { route: string };
    expect(answer.route).toBe("automatic-yes");
    expect(w.deskB.received[0]!.route.adoption).toEqual({ id: adoption.body.id, anchor: w.deskB.did, hash: adoption.hash });
    expect(w.deskB.received[0]!.holderKeys.length).toBeGreaterThan(0);

    // The anchor's one copy, read under the rule and its adoption (TM-29i).
    expect(sent.decision.status).toBe("stored");
    const decisions = (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    expect(decisions.length).toBe(1);
    expect(decisions.every((d) => d.manifest.issuer === w.deskB.did && d.local.assignedVerifier === w.deskB.clientId)).toBe(true);
  });

  test("an adoption carried by anyone but its anchor is refused unopened", async () => {
    const w = await doorWorld();
    const rule = (await w.wallet.doors.open(await w.deskA.request())).rule;
    await w.deskB.adopt(rule, "cpd-cycle", { minHours: 150 });
    // Unsigned, as the engine's desk and Indusland's doors send until their own blocks (TM-29r): a signed request's door is the key that signed it.
    const req = { ...w.deskB.unsignedRequest(), client_id: w.deskA.did };
    const err = await w.wallet.doors.open(req).catch((e) => e);
    expect(isWalletError(err, "DOOR_REFUSED")).toBe(true);
  });

  test("two doors never receive the same holder key, and a copy shown to one is never shown to the other (d62(d)3)", async () => {
    const w = await doorWorld();
    await w.receive(80, true, 100);
    await w.receive(60, true, 200);
    for (const desk of [w.deskA, w.deskB]) {
      const view = await w.wallet.doors.open(await desk.request());
      await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } });
    }
    const a = new Set(w.deskA.received[0]!.holderKeys);
    const b = w.deskB.received[0]!.holderKeys;
    expect(a.size).toBeGreaterThan(0);
    expect(b.some((k) => a.has(k))).toBe(false);
    const assigned = (await w.wallet.records.list()).filter((e) => e.local.assignedVerifier !== null).map((e) => e.local.assignedVerifier);
    expect(new Set(assigned)).toEqual(new Set([w.deskA.clientId, w.deskB.clientId]));
    // The same door, asked again, is shown the copies it already saw — never fresh ones that would look like more records.
    const again = await w.wallet.doors.open(await w.deskA.request());
    await w.wallet.doors.send(again, { ownWord: { declaration: { declared: true } } });
    const firstA = w.deskA.received[0]!.check.byCriterion["cycle-hours"]!.receipts.map((m) => m.view.id).sort();
    const secondA = w.deskA.received[1]!.check.byCriterion["cycle-hours"]!.receipts.map((m) => m.view.id).sort();
    expect(secondA).toEqual(firstA);
  });

  test("after an export and an import, a copy one door saw is still never offered to another", async () => {
    const w = await doorWorld();
    await w.receive(80, true, 100);
    await w.receive(60, true, 200);
    await w.wallet.doors.send(await w.wallet.doors.open(await w.deskA.request()), { ownWord: { declaration: { declared: true } } });
    const { text } = await w.wallet.exportAll({ passphrase: "a practice passphrase" });
    // The app ships its pinned publisher; the export carries the lists, the records, the keys and the log.
    const moved = await createHeadlessWallet({ practice: true, seed: "doors-moved", now: () => w.clock.t, transport: w.net.transport, pinnedPublishers: [w.publisher.did] });
    await moved.wallet.importAll(text, { passphrase: "a practice passphrase" });
    await moved.wallet.doors.send(await moved.wallet.doors.open(await w.deskB.request()), { ownWord: { declaration: { declared: true } } });
    const a = new Set(w.deskA.received[0]!.holderKeys);
    expect(w.deskB.received[0]!.holderKeys.some((k) => a.has(k))).toBe(false);
    expect((await moved.wallet.log.list()).filter((e) => e.kind === "presentation").length).toBeGreaterThan(0);
  });

  test("no does nothing: no byte stored, no request sent (d49)", async () => {
    const w = await doorWorld();
    await w.receive(80, true, 100);
    const before = w.person.inspect.snapshot();
    const sentBefore = w.person.inspect.traffic().length;
    const view = await w.wallet.doors.open(await w.deskA.request());
    w.wallet.doors.no(view);
    expect(w.person.inspect.snapshot()).toBe(before);
    expect(w.person.inspect.traffic().length).toBe(sentBefore);
    expect(w.deskA.received.length).toBe(0);
  });

  test("short of the cycle's hours, the checklist says so, and nothing can be sent", async () => {
    const w = await doorWorld();
    await w.receive(20, true, 100);
    const view = await w.wallet.doors.open(await w.deskA.request());
    expect(view.checklist.rows.find((r) => r.criterion === "cycle-hours")!.state).toBe("missing");
    expect(view.checklist.ready).toBe(false);
    const err = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } }).catch((e) => e);
    expect(isWalletError(err, "NOT_ANSWERABLE")).toBe(true);
    expect(w.deskA.received.length).toBe(0);
  });

  test("a request whose query asks for more than its rule is refused unopened", async () => {
    const w = await doorWorld();
    // Unsigned: a signed request's query is read only from inside its signature (TM-29r; predicate's signed-request tests hold that case).
    const req = w.deskA.unsignedRequest();
    const err = await w.wallet.doors.open({ ...req, dcql_query: { credentials: [], credential_sets: [] } }).catch((e) => e);
    expect(isWalletError(err, "DOOR_REFUSED")).toBe(true);
  });
});

/* ── KS-Q11: the guest presents the booking receipt they countersigned (its helpers are in ./helpers since TM-29i) ── */

async function reviewWorld() {
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const desk = await PracticeDesk.create({ origin: "https://reviews.practice.invalid", name: "A practice reviews desk", now });
  net.mount(desk.origin, desk.handler);
  const dates = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };
  await desk.publish(bookingReviewRule({ author: desk.did }, { dates }));
  const booking = await hostBooking(PRACTICE_T0);
  const guest = await createHeadlessWallet({ practice: true, seed: "guest", now, transport: net.transport });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  return { desk, booking, guest, now, net };
}

describe("KS-Q11 — a guest presents the booking receipt they countersigned", () => {
  test("a headless wallet holding an accepted booking.delivered/1 answers a door whose query names the countersigner", async () => {
    const w = await reviewWorld();
    const { keyId } = await acceptAndHold(w.guest.wallet, w.booking, PRACTICE_T0 - 4 * DAY + 600);
    const view = await w.guest.wallet.doors.open(await w.desk.request());
    expect(view.checklist.rows.find((r) => r.criterion === "delivered")!.state).toBe("answered");
    expect(view.links).toContain("delivered");
    const sent = await w.guest.wallet.doors.send(view);
    expect(sent.status).toBe("sent");
    const got = w.desk.received[0]!;
    expect(got.check.problems).toEqual([]);
    expect(got.route.route).toBe("automatic-yes");
    // The desk checked the binding against the guest's key for this host — never the host's.
    expect(got.holderKeys).toEqual([keyId]);
    expect(got.holderKeys).not.toContain(w.booking.host.did);
    expect((sent.answer as { decision_offer?: unknown }).decision_offer).toBeDefined();
  });

  test("a wallet that holds the bundle but not the countersigning key cannot show it as its own", async () => {
    const w = await reviewWorld();
    const { bundle } = await acceptAndHold(w.guest.wallet, w.booking, PRACTICE_T0 - 4 * DAY + 600);
    const other = await createHeadlessWallet({ practice: true, seed: "someone-else", now: w.now, transport: w.net.transport });
    await hold(other.wallet, bundle, w.booking.host.did, null);
    const view = await other.wallet.doors.open(await w.desk.request());
    const err = await other.wallet.doors.send(view).catch((e) => e);
    expect(isWalletError(err, "NOT_ANSWERABLE")).toBe(true);
    expect(w.desk.received.length).toBe(0);
  });
});
