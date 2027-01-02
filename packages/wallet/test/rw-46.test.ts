/**
 * RW-46: a person says which of their own records answers, at a door and at an ask.
 *
 * A guest who accepted two receipts says which visit a review is about. With no choice the wallet picks as it did, a
 * choice that does not answer is refused, and what the asker is sent holds nothing that says there was a choice: the body
 * for a record is the same, byte for byte, whether the wallet picked it or the person chose it.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { askRequest, issuePredicateCredential, PREDICATE_VCT, type Ask } from "@kashscript/attest/exchange";
import { bookingReviewRule, PRACTICE_VCT, registerPracticeTypes } from "@kashscript/predicate/fixtures";
import { PracticeDesk, PracticeIssuer, PracticeNetwork, PracticeVerifier } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { WalletCore } from "../src/core";
import { fittingRecord } from "../src/fitting";
import { DEFAULT_COPY, type AskView, type DoorView, type Wallet } from "../src/index";
import type { HttpRequest } from "../src/platform";
import { accepted, aPhone, askFor, DAY, party, recordOf, refusal, stay, T0, type Party, type Phone } from "./ks-w2-host";
import { makeTestVerifier } from "./x509-builder";

setDefaultTimeout(30_000);

const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(T0 - 10 * DAY), renewBy: iso(T0 + 300 * DAY), endsAt: iso(T0 + 700 * DAY) };
const CODES = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** A stay a host delivered: what it was, and how many days ago it began and ended. */
interface Stay {
  readonly what: string;
  readonly from: number;
  readonly to: number;
}
const GARDEN: Stay = { what: "Two nights in the room over the garden.", from: 20, to: 18 };
const RIVER: Stay = { what: "One night in the room by the river.", from: 6, to: 5 };
/** Its writing window has passed: no review can be written from it. */
const LONG_AGO: Stay = { what: "Three nights in the old room.", from: 93, to: 90 };

/** The person accepts the host's receipt for a stay, by the wallet's own call, and keeps it. Its slot. */
async function stayed(p: Phone, host: Party, n: number, { what, from, to }: Stay): Promise<string> {
  const record = await recordOf(
    host,
    stay({
      receiptId: `01JDPRACT1CERW4600000STAY${CODES[n]}`,
      action: { type: "booking.delivered", summary: what },
      meta: { profile: "booking.delivered/1", reference: `practice-booking-${n}`, door: "sabaat", listing: `${host.did}/listing/room`, window: { start: iso(T0 - from * DAY), end: iso(T0 - to * DAY) } },
    }),
  );
  const before = new Set((await p.wallet.records.list()).map((e) => e.slot));
  await accepted(p, await p.wallet.countersign.open(await askFor(host, record), record));
  return (await p.wallet.records.list()).find((e) => !before.has(e.slot))!.slot;
}

/** A guest of one house who accepted the receipts of these stays, and a door where a review is written. */
async function guest(stays: readonly Stay[], over: Parameters<typeof bookingReviewRule>[1] = {}, chip = false) {
  const p = await aPhone({ seed: `rw-46 ${stays.length}`, chip });
  const host = await party();
  await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
  const slots: string[] = [];
  for (const [n, s] of stays.entries()) slots.push(await stayed(p, host, n, s));
  const net = new PracticeNetwork();
  p.net.answer = net.transport;
  const desk = await PracticeDesk.create({ origin: "https://reviews.practice.invalid", name: "A practice reviews desk", now: () => p.clock.t });
  net.mount(desk.origin, desk.handler);
  await desk.publish(bookingReviewRule({ author: desk.did }, { dates: DATES, ...over }));
  return { p, host, slots, desk, net };
}

/** The records a yes at a door would send. */
const sends = (view: DoorView): readonly string[] => [...new Set(view.checklist.rows.flatMap((r) => r.receipts))];
/** The stays a door was shown, by the line their host signed. */
const shownTo = (desk: PracticeDesk, n = 0): readonly unknown[] => [...new Set(Object.values(desk.received[n]!.check.byCriterion).flatMap((c) => c.receipts.map((m) => (m.view.claims as { action: { summary: string } }).action.summary)))];
/** Everything posted to one address, as it was sent. */
const postedTo = (sent: readonly HttpRequest[], url: string): readonly (string | null)[] => sent.filter((r) => r.url === url).map((r) => r.body);

/** Put the store back as it was, and open the app again over it. */
async function putBack(p: Phone, was: ReadonlyMap<string, Uint8Array>): Promise<Wallet> {
  for (const name of p.store.snapshot().keys()) await p.store.delete(name);
  for (const [name, bytes] of was) await p.store.put(name, bytes);
  return p.reopen();
}

describe("at a door: two accepted visits at one house", () => {
  for (const signed of [true, false]) {
    test(`the review door is answered with the one the person chose, and with no other (${signed ? "a signed" : "an unsigned"} request)`, async () => {
      for (const which of [0, 1]) {
        const g = await guest([GARDEN, RIVER]);
        const { doors } = g.p.wallet;
        const view = await doors.open(signed ? await g.desk.request() : g.desk.unsignedRequest());
        expect(view.fitting.delivered!.map((r) => r.slot).sort()).toEqual([...g.slots].sort());
        const chosen = await doors.choose(view, { delivered: g.slots[which]! });
        expect(sends(chosen)).toEqual([g.slots[which]!]);
        expect(chosen.checklist.ready).toBe(true);
        await doors.send(chosen);
        expect(shownTo(g.desk)).toEqual([[GARDEN, RIVER][which]!.what]);
        expect(g.desk.received[0]!.check.problems).toEqual([]);
        expect(g.desk.received[0]!.route.route).toBe("automatic-yes");
      }
    });
  }

  test("each is named in words the person knows: whose it is, what it was for, and its days; and the one a yes sends now is marked", async () => {
    const g = await guest([GARDEN, RIVER]);
    const view = await g.p.wallet.doors.open(await g.desk.request());
    const by = Object.fromEntries(view.fitting.delivered!.map((r) => [r.slot, r]));
    expect<unknown>(by[g.slots[0]!]).toEqual({ slot: g.slots[0], who: "The garden guesthouse", what: GARDEN.what, fromUnix: T0 - 20 * DAY, untilUnix: T0 - 18 * DAY, picked: sends(view)[0] === g.slots[0] });
    expect<unknown>(by[g.slots[1]!]).toEqual({ slot: g.slots[1], who: "The garden guesthouse", what: RIVER.what, fromUnix: T0 - 6 * DAY, untilUnix: T0 - 5 * DAY, picked: sends(view)[0] === g.slots[1] });
    const other = g.slots.find((s) => s !== sends(view)[0])!;
    const chosen = await g.p.wallet.doors.choose(view, { delivered: other });
    expect(chosen.fitting.delivered!.filter((r) => r.picked).map((r) => r.slot)).toEqual([other]);
    expect(chosen.chosen).toEqual({ delivered: other });
    expect(view.chosen).toEqual({});
  });

  test("what is posted for a visit is the same, byte for byte, whether the wallet picked it or the person chose it, and whether the other visit is held or not", async () => {
    for (const chip of [false, true]) {
      const g = await guest([GARDEN, RIVER], {}, chip);
      const at = `${g.desk.origin}/door`;
      g.net.mount(g.desk.origin, async () => json(200, {}));
      const request = await g.desk.request();
      const was = g.p.store.snapshot();
      const view = await g.p.wallet.doors.open(request);
      const picked = sends(view)[0]!;
      const other = g.slots.find((s) => s !== picked)!;
      await g.p.wallet.doors.send(view);
      // The one the wallet picks, chosen.
      let again = await putBack(g.p, was);
      await again.doors.send(await again.doors.choose(await again.doors.open(request), { delivered: picked }));
      // The other, chosen; then picked, because it is the only one held.
      again = await putBack(g.p, was);
      await again.doors.send(await again.doors.choose(await again.doors.open(request), { delivered: other }));
      again = await putBack(g.p, was);
      await again.records.remove(picked);
      const alone = await again.doors.open(request);
      expect(alone.fitting).toEqual({});
      await again.doors.send(alone);
      const bodies = postedTo(g.p.sent, at).map((b) => decodeURIComponent(b!));
      // A chip signs the same bytes otherwise each time. So its one new signature, the end of `kb`, is compared by its length.
      const same = (b: string): string => (chip ? b.replace(/("kb":"[^".]+\.[^".]+\.)([^"]+)"/, (_, kept: string, sig: string) => `${kept}${sig.length}"`) : b);
      expect(bodies.length).toBe(4);
      if (chip) expect(same(bodies[0]!)).not.toBe(bodies[0]!);
      expect(same(bodies[1]!)).toBe(same(bodies[0]!));
      expect(same(bodies[3]!)).toBe(same(bodies[2]!));
      expect(same(bodies[2]!)).not.toBe(same(bodies[0]!));
    }
  });

  test("with no choice the wallet picks as it did, and with one that fits nothing is listed", async () => {
    const two = await guest([GARDEN, RIVER]);
    const view = await two.p.wallet.doors.open(await two.desk.request());
    expect(sends(view).length).toBe(1);
    await two.p.wallet.doors.send(view);
    expect(shownTo(two.desk)).toEqual([[GARDEN, RIVER][two.slots.indexOf(sends(view)[0]!)]!.what]);
    const one = await guest([GARDEN]);
    expect((await one.p.wallet.doors.open(await one.desk.request())).fitting).toEqual({});
    // A second visit that does not answer is not one of two that do.
    const past = await guest([LONG_AGO, RIVER]);
    const only = await past.p.wallet.doors.open(await past.desk.request());
    expect(only.fitting).toEqual({});
    expect(sends(only)).toEqual([past.slots[1]!]);
  });

  test("a choice that does not answer is refused, and nothing is sent, written or kept of it", async () => {
    const g = await guest([LONG_AGO, GARDEN, RIVER]);
    const { doors } = g.p.wallet;
    const view = await doors.open(await g.desk.request());
    const [stored, sent] = [g.p.stored(), g.p.sent.length];
    expect(await refusal(() => doors.choose(view, { delivered: g.slots[0]! }))).toBe("NOT_ANSWERABLE");
    expect(await refusal(() => doors.choose(view, { delivered: "no-such-slot" }))).toBe("NOT_ANSWERABLE");
    expect(await refusal(() => doors.choose(view, { elsewhere: g.slots[1]! }))).toBe("NOT_ANSWERABLE");
    expect(await refusal(() => doors.choose(view, JSON.parse(`{"__proto__":"${g.slots[1]}"}`)))).toBe("NOT_ANSWERABLE");
    await doors.choose(view, { delivered: g.slots[1]! });
    expect([g.p.stored(), g.p.sent.length]).toEqual([stored, sent]);
    expect(await g.p.wallet.log.list()).toHaveLength(g.slots.length);
  });

  test("a choice that no longer answers when it is sent is refused, and the other is not sent in its place", async () => {
    const g = await guest([GARDEN, RIVER]);
    const { doors } = g.p.wallet;
    const chosen = await doors.choose(await doors.open(await g.desk.request()), { delivered: g.slots[0]! });
    await g.p.wallet.records.remove(g.slots[0]!);
    expect(await refusal(() => doors.send(chosen))).toBe("NOT_ANSWERABLE");
    expect(g.desk.received.length).toBe(0);
  });

  test("a view that is not the request it was opened from takes no choice", async () => {
    const g = await guest([GARDEN, RIVER]);
    const { doors } = g.p.wallet;
    const view = await doors.open(g.desk.unsignedRequest());
    expect(await refusal(() => doors.choose({ ...view, door: "did:kash:another" }, { delivered: g.slots[0]! }))).toBe("DOOR_REFUSED");
  });

  test("a visit this wallet cannot show as the person's own is not offered, and is refused when it is named", async () => {
    const g = await guest([GARDEN, RIVER]);
    const stranger = await aPhone({ seed: "rw-46 somebody else" });
    await stranger.wallet.proof.set(g.host.did, "on", "The garden guesthouse");
    await stayed(stranger, g.host, 7, { ...RIVER, what: "Somebody else's night." });
    const [theirs] = await stranger.wallet.records.list();
    const { core } = g.p.wallet as unknown as { readonly core: { readonly records: { build: (a: unknown, o: unknown) => Promise<{ record: unknown }>; hold: (r: unknown, l: unknown) => Promise<string> } } };
    const built = await core.records.build(theirs!.artifact, { relationship: null, declaredRetention: null, keepUnlisted: true });
    const slot = await core.records.hold(built.record, { counterparty: g.host.did, boundKey: null, copyGroup: null, assignedVerifier: null });
    const view = await g.p.wallet.doors.open(await g.desk.request());
    expect((view.fitting.delivered ?? []).map((r) => r.slot)).not.toContain(slot);
    expect(await refusal(() => g.p.wallet.doors.choose(view, { delivered: slot }))).toBe("NOT_ANSWERABLE");
  });

  test("where a second criterion can rest on the visit chosen it does, so a choice of one visit never sends two", async () => {
    const base = bookingReviewRule({ author: "did:kash:practice" }).criteria[0]!;
    if (base.answer.by !== "receipts") throw new Error("the rule answers by receipts");
    const stayedToo = { ...base, id: "stayed", label: "A stay you accepted", answer: { ...base.answer, query: base.answer.query.map((q) => ({ ...q, id: "stayed" })) } };
    const g = await guest([GARDEN, RIVER], { criteria: [base, stayedToo] });
    const { doors } = g.p.wallet;
    for (const slot of g.slots) {
      const view = await doors.choose(await doors.open(await g.desk.request()), { delivered: slot });
      expect(sends(view)).toEqual([slot]);
      // Each criterion can still be given its own.
      const other = g.slots.find((s) => s !== slot)!;
      const both = await doors.choose(view, { stayed: other });
      expect([...sends(both)].sort()).toEqual([...g.slots].sort());
    }
  });

  test("a rule that needs two visits together takes the wallet's own pick, and no one visit is offered for it", async () => {
    const base = bookingReviewRule({ author: "did:kash:practice" }).criteria[0]!;
    const g = await guest([GARDEN, RIVER, { ...RIVER, from: 9, to: 8 }], { criteria: [{ ...base, condition: { ...base.condition!, feel: "count(receipts[windowEnd >= asOf - writeWindow]) >= 2" } }] });
    const { doors } = g.p.wallet;
    const view = await doors.open(await g.desk.request());
    expect(sends(view).length).toBe(2);
    expect(view.fitting).toEqual({});
    expect(await refusal(() => doors.choose(view, { delivered: g.slots[0]! }))).toBe("NOT_ANSWERABLE");
  });
});

/* ── an ask ──────────────────────────────────────────────────────────────── */

const RULE = "practice-rule-followed";
const ASKER = "https://asker.practice.invalid";

/** A person who holds copies of an issuer's yes for each of these rules, and a verifier that asks for one. */
async function holder(rules: readonly { readonly id: string; readonly endedDaysAgo: number; readonly kind?: string }[]) {
  registerPracticeTypes();
  const p = await aPhone({ seed: `rw-46 yes ${rules.length}` });
  const now = (): number => p.clock.t;
  const net = new PracticeNetwork();
  p.net.answer = net.transport;
  const issuer = await PracticeIssuer.create({
    origin: "https://yes.practice.invalid",
    name: "A practice records desk",
    now,
    extra: {
      yes: {
        vct: PREDICATE_VCT,
        issue: async ({ holder: key, now: t, context, signer }) => {
          const { id, endedDaysAgo, kind = RULE } = context as (typeof rules)[number];
          return issuePredicateCredential({
            issuer: signer,
            holderPublicKey: key,
            predicate: { kind, answer: true, rule: { id, version: "1", hash: "ab".repeat(32) }, window: { from: iso(T0 - (endedDaysAgo + 30) * DAY), to: iso(T0 - endedDaysAgo * DAY) } },
            restsOn: ["cd".repeat(32)],
            credentialStatus: null,
            iatUnix: t,
            expUnix: t + 365 * DAY,
          });
        },
      },
    },
  });
  const verifier = await PracticeVerifier.create({ origin: "https://verifier.practice.invalid", name: "A practice insurer", now });
  for (const h of [issuer, verifier]) net.mount(h.origin, h.handler);
  await p.wallet.trust.add(await p.publisher.list([{ did: issuer.did, label: issuer.name, dsts: [PREDICATE_VCT] }]));
  await p.wallet.proof.set(issuer.origin, "on", "The records office");
  for (const r of rules) {
    const got = await p.wallet.receive.accept(await p.wallet.receive.open(issuer.offer(["yes"], r)));
    if (got.status !== "stored") throw new Error(`receive: ${got.status}`);
  }
  return { p, net, verifier, issuer };
}
const SPRING = { id: "the-spring-rule", endedDaysAgo: 40 };
const AUTUMN = { id: "the-autumn-rule", endedDaysAgo: 3 };

const ruleOf = async (wallet: Wallet, slot: string): Promise<string> => {
  const jwt = ((await wallet.records.get(slot))!.artifact.value as string).split("~")[0]!;
  return (JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString()) as { predicate: { rule: { id: string } } }).predicate.rule.id;
};
const pick = (view: AskView, what: string): string => view.fitting.n1!.find((r) => r.what === what)!.slot;

describe("at an ask: two yeses that would each answer it", () => {
  test("the one the person chose is sent, its copies counted as one record, and it is named by who gave it, its rule and its days", async () => {
    for (const rule of [SPRING, AUTUMN]) {
      const h = await holder([SPRING, AUTUMN]);
      const { present } = h.p.wallet;
      const view = await present.open(await h.verifier.request(h.verifier.ask("ask:one")));
      expect(view.fitting.n1!.map((r) => r.what).sort()).toEqual([AUTUMN.id, SPRING.id]);
      expect<unknown>(view.fitting.n1!.find((r) => r.what === rule.id)).toMatchObject({ who: "The records office", fromUnix: T0 - (rule.endedDaysAgo + 30) * DAY, untilUnix: T0 - rule.endedDaysAgo * DAY });
      const chosen = await present.choose(view, { n1: pick(view, rule.id) });
      expect(await ruleOf(h.p.wallet, chosen.chosen.n1!)).toBe(rule.id);
      expect(chosen.fitting.n1!.filter((r) => r.picked).map((r) => r.what)).toEqual([rule.id]);
      await present.yes(chosen);
      expect(h.verifier.received.map((r) => [r.report.ok, r.report.predicate?.rule.id])).toEqual([[true, rule.id]]);
    }
  });

  test("what is posted for a copy is the same, byte for byte, whether the wallet picked it or the person chose it", async () => {
    const h = await holder([SPRING, AUTUMN]);
    h.net.mount(h.verifier.origin, async () => json(200, {}));
    const at = `${h.verifier.origin}/response`;
    const request = await h.verifier.request(h.verifier.ask("ask:one"));
    const was = h.p.store.snapshot();
    const view = await h.p.wallet.present.open(request);
    const mine = await ruleOf(h.p.wallet, view.chosen.n1!);
    const other = mine === SPRING.id ? AUTUMN.id : SPRING.id;
    await h.p.wallet.present.yes(view);
    let again = await putBack(h.p, was);
    let open = await again.present.open(request);
    await again.present.yes(await again.present.choose(open, { n1: pick(open, mine) }));
    again = await putBack(h.p, was);
    open = await again.present.open(request);
    await again.present.yes(await again.present.choose(open, { n1: pick(open, other) }));
    again = await putBack(h.p, was);
    for (const e of await again.records.list()) if ((await ruleOf(again, e.slot)) === mine) await again.records.remove(e.slot);
    open = await again.present.open(request);
    expect(open.fitting).toEqual({});
    await again.present.yes(open);
    const bodies = postedTo(h.p.sent, at);
    expect(bodies.length).toBe(4);
    expect(bodies[1]).toBe(bodies[0]!);
    expect(bodies[3]).toBe(bodies[2]!);
    expect(bodies[2]).not.toBe(bodies[0]!);
  });

  test("copies of one yes are one record, so nothing is listed, and the pick is the one it was", async () => {
    const h = await holder([SPRING]);
    const view = await h.p.wallet.present.open(await h.verifier.request(h.verifier.ask("ask:one")));
    expect((await h.p.wallet.records.list()).length).toBeGreaterThan(1);
    expect(view.fitting).toEqual({});
    expect(view.chosen.n1).toBe((await h.p.wallet.records.list())[0]!.slot);
  });

  test("an ask with two needs: a choice for the second keeps the choice made for the first", async () => {
    const SHIFT = "practice-shift-worked";
    const h = await holder([SPRING, AUTUMN, { id: "the-early-shift", endedDaysAgo: 9, kind: SHIFT }, { id: "the-late-shift", endedDaysAgo: 4, kind: SHIFT }]);
    const { present } = h.p.wallet;
    const one = h.verifier.ask("ask:two");
    const open = await present.open(await h.verifier.request({ ...one, needs: [one.needs[0]!, { ...one.needs[0]!, id: "n2", predicate: SHIFT }] }));
    const of = (need: "n1" | "n2", what: string): string => open.fitting[need]!.find((r) => r.what === what)!.slot;
    for (const rule of [SPRING.id, AUTUMN.id]) {
      for (const shift of ["the-early-shift", "the-late-shift"]) {
        const once = await present.choose(open, { n1: of("n1", rule) });
        const { chosen } = await present.choose(once, { n2: of("n2", shift) });
        expect([await ruleOf(h.p.wallet, chosen.n1!), await ruleOf(h.p.wallet, chosen.n2!)]).toEqual([rule, shift]);
      }
    }
  });

  test("a choice that does not answer is refused, and nothing is sent or written", async () => {
    const h = await holder([SPRING, AUTUMN, { id: "too-old", endedDaysAgo: 200 }]);
    const { present, records } = h.p.wallet;
    const view = await present.open(await h.verifier.request(h.verifier.ask("ask:one")));
    const held = await Promise.all((await records.list()).map(async (e) => [e.slot, await ruleOf(h.p.wallet, e.slot)] as const));
    const [stored, sent] = [h.p.stored(), h.p.sent.length];
    expect(view.fitting.n1!.map((r) => r.what)).not.toContain("too-old");
    expect(await refusal(() => present.choose(view, { n1: held.find(([, r]) => r === "too-old")![0] }))).toBe("NOT_ANSWERABLE");
    expect(await refusal(() => present.choose(view, { n1: "no-such-slot" }))).toBe("NOT_ANSWERABLE");
    expect(await refusal(() => present.choose(view, { n2: pick(view, SPRING.id) }))).toBe("NOT_ANSWERABLE");
    await present.choose(view, { n1: pick(view, SPRING.id) });
    expect([h.p.stored(), h.p.sent.length]).toEqual([stored, sent]);
  });

  test("only a view the wallet made, unchanged since, takes a choice", async () => {
    const h = await holder([SPRING, AUTUMN]);
    const { present } = h.p.wallet;
    const view = await present.open(await h.verifier.request(h.verifier.ask("ask:one")));
    const elsewhere = { ...view, reply: { ...view.reply, responseUri: "https://elsewhere.practice.invalid/response" } };
    expect(await refusal(() => present.choose(elsewhere, { n1: pick(view, SPRING.id) }))).toBe("REQUEST_INVALID");
    (view.chosen as Record<string, string>).n1 = pick(view, view.fitting.n1!.find((r) => !r.picked)!.what!);
    expect(await refusal(() => present.choose(view, { n1: pick(view, SPRING.id) }))).toBe("REQUEST_INVALID");
  });

  test("a copy another verifier was shown is never a choice, and a checked verifier that has one of a yes's copies is sent that one again", async () => {
    const h = await holder([SPRING, AUTUMN]);
    const { present, records } = h.p.wallet;
    const signer = await makeTestVerifier(["asker.practice.invalid"]);
    const clientId = `x509_hash:${signer.hash}`;
    const got: HttpRequest[] = [];
    h.net.mount(ASKER, async (req) => {
      got.push(req);
      return json(200, {});
    });
    let n = 0;
    const ask: Ask = { ...h.verifier.ask("ask:checked"), who: { name: "A practice asker", id: clientId } };
    const request = async () => ({ client_id: clientId, request: await signer.sign({}, { ...(await askRequest(ask, { nonce: `rw-46-checked-nonce-${++n}-0123456789`, responseUri: `${ASKER}/response` })) }) });
    // The insurer is shown the spring one: that copy is the insurer's.
    const first = await present.open(await h.verifier.request(h.verifier.ask("ask:one")));
    const theirs = (await present.choose(first, { n1: pick(first, SPRING.id) })).chosen.n1!;
    await present.yes(await present.choose(first, { n1: theirs }));
    const view = await present.open(await request());
    expect(view.fitting.n1!.map((r) => r.slot)).not.toContain(theirs);
    expect(await refusal(() => present.choose(view, { n1: theirs }))).toBe("NOT_ANSWERABLE");
    // The asker is shown the autumn one, twice: the same copy.
    await present.yes(await present.choose(view, { n1: pick(view, AUTUMN.id) }));
    const again = await present.open(await request());
    const autumn = await present.choose(again, { n1: pick(again, AUTUMN.id) });
    expect((await records.get(autumn.chosen.n1!))!.local.assignedVerifier).toBe(clientId);
    await present.yes(autumn);
    const keys = got.map((r) => JSON.parse(new URLSearchParams(r.body ?? "").get("vp_token")!).n1[0].split("~")[0]);
    expect(keys[1]).toBe(keys[0]);
    // With the insurer's the only copy left of the spring one, that record is no choice here.
    for (const e of await records.list()) if (e.slot !== theirs && e.artifact.kind === "sd-jwt" && (await ruleOf(h.p.wallet, e.slot)) === SPRING.id) await records.remove(e.slot);
    const last = await present.open(await request());
    expect(last.fitting).toEqual({});
    expect(await refusal(() => present.choose(last, { n1: theirs }))).toBe("NOT_ANSWERABLE");
  });
});

describe("at a door that reads an issuer's yes", () => {
  /** A door whose one criterion an issuer's yes answers, and a person given two of them, a month apart. */
  async function yesDoor(endedDaysAgo: readonly number[]) {
    registerPracticeTypes();
    const p = await aPhone({ seed: "rw-46 a yes at a door" });
    const now = (): number => p.clock.t;
    const net = new PracticeNetwork();
    p.net.answer = net.transport;
    const desk = await PracticeDesk.create({ origin: "https://door.practice.invalid", name: "A practice door", now });
    const held: { rule?: Awaited<ReturnType<PracticeDesk["publish"]>> } = {};
    const issuer = await PracticeIssuer.create({
      origin: "https://yes.practice.invalid",
      name: "A practice records desk",
      now,
      extra: {
        yes: {
          vct: PREDICATE_VCT,
          issue: async ({ holder: key, now: t, context, signer }) =>
            issuePredicateCredential({
              issuer: signer,
              holderPublicKey: key,
              predicate: { kind: "followed", answer: true, rule: { id: held.rule!.body.id, version: String(held.rule!.body.version), hash: held.rule!.hash }, window: { from: iso(T0 - ((context as number) + 10) * DAY), to: iso(T0 - (context as number) * DAY) } },
              restsOn: ["ab".repeat(32)],
              credentialStatus: null,
              iatUnix: t,
              expUnix: t + 365 * DAY,
            }),
        },
      },
    });
    for (const h of [desk, issuer]) net.mount(h.origin, h.handler);
    held.rule = await desk.publish(
      bookingReviewRule(
        { author: desk.did },
        {
          dates: DATES,
          id: `${desk.did}/rule/a-yes`,
          criteria: [
            {
              id: "followed",
              subject: "person",
              label: "The issuer's yes under this rule",
              purpose: "The issuer read the records and said yes under this rule's version; the door reads only that yes.",
              answer: { by: "receipts", query: [{ id: "followed", format: "dc+sd-jwt", meta: { vct_values: [PRACTICE_VCT.cpdRecord] }, claims: [{ id: "hours", path: ["hours"] }] }] },
              predicate: { issuers: [{ id: issuer.did, name: "A practice records desk" }], freshDays: 62 },
              condition: { feel: "count(receipts) >= 1", types: {} },
            },
          ],
        },
      ),
    );
    await p.wallet.trust.add(await p.publisher.list([{ did: issuer.did, label: issuer.name, dsts: [PREDICATE_VCT] }]));
    await p.wallet.proof.set(issuer.origin, "on");
    for (const days of endedDaysAgo) {
      const got = await p.wallet.receive.accept(await p.wallet.receive.open(issuer.offer(["yes"], days)));
      if (got.status !== "stored") throw new Error(`receive: ${got.status}`);
    }
    return { p, desk };
  }

  test("each fresh yes is a choice by its days, one past its time is none, and the one chosen is the one the desk reads", async () => {
    for (const days of [40, 3]) {
      const d = await yesDoor([40, 3, 90]);
      const { doors } = d.p.wallet;
      const view = await doors.open(await d.desk.request());
      // A place the person gave no name is known by the label of the list they pinned.
      expect(view.fitting.followed!.map((r) => [r.who, r.untilUnix]).sort()).toEqual([["A practice records desk", T0 - 40 * DAY], ["A practice records desk", T0 - 3 * DAY]].sort());
      const chosen = await doors.choose(view, { followed: view.fitting.followed!.find((r) => r.untilUnix === T0 - days * DAY)!.slot });
      await doors.send(chosen);
      const shown = d.desk.received[0]!.check.byCriterion.followed!.predicates;
      expect(shown.map((m) => m.values.windowTo)).toEqual([iso(T0 - days * DAY)]);
      expect(d.desk.received[0]!.route.route).toBe("automatic-yes");
    }
  });
});

test("a line a screen would show wrongly, or not at all, is no name for a record", async () => {
  const { p, slots } = await guest([GARDEN]);
  const entry = (await p.wallet.records.get(slots[0]!))!;
  const { core } = p.wallet as unknown as { core: WalletCore };
  const named = async (summary: unknown): Promise<string | null> =>
    (await fittingRecord(core, { ...entry, artifact: { kind: "kash-event", value: { body: { action: { summary } } } } }, false)).what;
  expect(await named("Two nights.")).toBe("Two nights.");
  for (const line of ["Two \u202Ethgin", "Two\u0007nights", " \u3164 ", "", 7, null]) expect([line, await named(line)]).toEqual([line, null]);
});

test("the line beside the list is in the word file", () => {
  expect(DEFAULT_COPY.chooseRecord).toBe("More than one of your records fits. Which one do you mean?");
});
