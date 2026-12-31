/**
 * KS-W4: a booking the person accepted is kept already when the host's copy of it is collected, so it is held once, the
 * person is asked nothing about it, and what either copy says of a withdrawal is said once. Against the stand-in of the
 * engine's hand-over (`ks-w4-host.ts`), whose copy has an empty `withdrawal` where the wallet's own has none.
 */

import { beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import type { CountersignBundle } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { verifyHeldRecord, type HeldRecord } from "@kashscript/attest/holder";
import type { OfferView, ReceiveResult } from "../src/index";
import type { HeldEntry } from "../src/records";
import { PREFIX } from "../src/vault";
import { accepted, aPhone, askFor, coreOf, DAY, HOUR, party, recordOf, stay, T0, type Accepted, type Party, type Phone } from "./ks-w2-host";
import { acceptedHere, Address, bookedAs, collect, showsItself, web, withdrawnAt, type Issuer } from "./ks-w4-host";

setDefaultTimeout(120_000);

const ORIGIN = "https://api.book.example";
let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A phone that accepted the host's booking, the host's own issuer, and what the phone kept then. */
async function aScene(seed: string): Promise<{ readonly p: Phone; readonly guesthouse: Issuer; readonly done: Accepted; readonly own: HeldEntry }> {
  const address = new Address(ORIGIN);
  const guesthouse = showsItself(address.issuer("garden-guesthouse", host));
  const p = await aPhone({ seed });
  p.net.answer = web(address);
  await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
  const done = await acceptedHere(p, host, record);
  return { p, guesthouse, done, own: (await p.wallet.records.get(done.slot))! };
}

/** What the phone says became of the one record it holds, and whether attest agrees with all it keeps of it. */
async function reads(p: Phone): Promise<readonly unknown[]> {
  const [only, ...more] = await p.wallet.records.list();
  const { state, status } = await p.wallet.check(only!.artifact.value);
  const { ok, reasons } = await verifyHeldRecord(only!, await coreOf(p.wallet).trust.context());
  return [more.length, state, status.state, ok, reasons];
}
const HELD = [0, "signed-by-both", "no-status-entry", true, []];
const WITHDRAWN = [0, "signed-by-both", "withdrawn", true, []];

describe("the host's copy of a booking kept from the person's own acceptance", () => {
  test("is that record: it is held once, as it was, in its slot; the person is asked about the address, once, and nothing else", async () => {
    const { p, guesthouse, done, own } = await aScene("held once");
    const first = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect(first).toEqual({ status: "stored", asked: [`the address ${ORIGIN}`], slots: [done.slot] });
    expect(await p.wallet.records.list()).toEqual([own]);
    const before = p.stored();
    expect(await collect(p, guesthouse.offerOf(bookedAs(done.body)))).toEqual({ status: "stored", asked: [], slots: [done.slot] });
    expect([p.stored() === before, await reads(p)]).toEqual([true, HELD]);
  });

  test("a withdrawal it carries is taken on by the record kept, once, with all the wallet noted of it; a copy without it, or with a later one, changes nothing after", async () => {
    const { p, guesthouse, done, own } = await aScene("withdrawn");
    await coreOf(p.wallet).records.updateLocal(done.slot, { ...own.local, sent: "confirmed" });
    const theirs = bookedAs(done.body);
    const at = (unix: number): Promise<CountersignBundle> => withdrawnAt(theirs, unix, host);
    p.clock.t = T0 + HOUR;
    expect(await collect(p, guesthouse.offerOf(await at(T0 - 60)))).toMatchObject({ status: "stored", slots: [done.slot] });
    expect(await reads(p)).toEqual(WITHDRAWN);
    const now = (await p.wallet.records.get(done.slot))!;
    expect([now.manifest, now.local]).toEqual([{ ...own.manifest, recordId: now.manifest.recordId }, { ...own.local, sent: "confirmed" }]);
    expect(now.manifest.recordId === own.manifest.recordId).toBe(false);

    for (const copy of [theirs, await at(T0 - 30), await at(T0 + 60)]) {
      expect(await collect(p, guesthouse.offerOf(copy))).toEqual({ status: "stored", asked: [], slots: [done.slot] });
      expect(await p.wallet.records.list()).toEqual([now]);
    }
    // Of two, the one dated first; and the wallet still knows it accepted this, and hands over the very same bytes.
    const earlier = await at(T0 - 90);
    expect((await collect(p, guesthouse.offerOf(earlier))).slots).toEqual([done.slot]);
    expect<unknown>((await p.wallet.records.list()).map((e) => e.artifact.value)).toEqual([earlier]);
    expect((await p.wallet.countersign.signed(done.body.request))?.body).toEqual(done.body);
  });

  test("one dated after the person signed is taken on too, and withdraws nothing, as attest reads it; one with no time that reads says nothing, and is not", async () => {
    const { p, guesthouse, done, own } = await aScene("withdrawn after");
    const theirs = bookedAs(done.body);
    expect((await collect(p, guesthouse.offerOf(await withdrawnAt(theirs, "soon", host)))).status).toBe("stored");
    expect(await p.wallet.records.list()).toEqual([own]);
    const after = await withdrawnAt(theirs, T0 + 60, host);
    expect((await collect(p, guesthouse.offerOf(after))).slots).toEqual([done.slot]);
    expect<unknown>([(await p.wallet.records.list()).map((e) => e.artifact.value), await reads(p)]).toEqual([[after], HELD]);
  });

  test("one somebody else signed is refused with the copy it came in, and what is kept stays as it is", async () => {
    const { p, guesthouse, done, own } = await aScene("withdrawn by another");
    expect((await collect(p, guesthouse.offerOf(await withdrawnAt(bookedAs(done.body), T0 - 60, await party())))).status).toBe("RECORD_REFUSED");
    expect(await p.wallet.records.list()).toEqual([own]);
  });

  test("of a withdrawal only what its host signed is taken on: words beside it, which nobody signed, are not", async () => {
    const { p, guesthouse, done } = await aScene("words beside a withdrawal");
    const good = await withdrawnAt(bookedAs(done.body), T0 - 60, host);
    const { signature, ...rest } = good.withdrawal!;
    const noted = { ...good, withdrawal: { ...rest, note: "Nobody signed this.", signature: { ...signature, note: "Nor this." } } };
    expect(await collect(p, guesthouse.offerOf(noted))).toMatchObject({ status: "stored", slots: [done.slot] });
    expect<unknown>([(await p.wallet.records.list()).map((e) => e.artifact.value), await reads(p)]).toEqual([[good], WITHDRAWN]);
  });

  test("a copy that differs in anything else is another record: it is asked about, and kept beside it", async () => {
    const { p, guesthouse, done } = await aScene("another record");
    // The same stay, accepted by someone else who was there, for a request of their own.
    const elsewhere = await aPhone({ seed: "another guest" });
    const view = await elsewhere.wallet.countersign.open(await askFor(host, record), record);
    await elsewhere.wallet.proof.set(view.counterparty, "on");
    const theirs = bookedAs((await accepted(elsewhere, view)).body);
    const got = await collect(p, guesthouse.offer({ to: null, credentials: [bookedAs(done.body), theirs] }));
    expect([got.status, got.asked.at(-1), got.slots[0], (await p.wallet.records.list()).length]).toEqual(["stored", "to keep a record of a sender no list names", done.slot, 2]);
  });
});

describe("one offer with the record kept and a new one", () => {
  const more = (): Promise<DsseEnvelope> => recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW4000000MORE" }));

  test("the person is asked about the new one alone: kept, both are held once; not kept, what was held is left as it was", async () => {
    for (const keeps of [true, false]) {
      const { p, guesthouse, done, own } = await aScene(`with a new one ${keeps}`);
      await p.wallet.proof.set(ORIGIN, "on");
      const theirs = await withdrawnAt(bookedAs(done.body), T0 - 60, host);
      const got = await p.wallet.receive.accept(await p.wallet.receive.open(guesthouse.offer({ to: null, credentials: [theirs, await more()] })));
      if (got.status !== "needs-keep-choice") throw new Error(got.status);
      expect([got.pending.items.map((i) => i.needsKeep), await p.wallet.records.list()]).toEqual([[false, true], [own]]);
      if (keeps) {
        const kept = await p.wallet.receive.keep(got.pending);
        expect(kept.status === "stored" ? [kept.slots.length, kept.slots[0]] : kept.status).toEqual([2, done.slot]);
        expect((await p.wallet.records.list()).length).toBe(2);
      } else {
        await p.wallet.receive.discard(got.pending);
        expect(await p.wallet.records.list()).toEqual([own]);
      }
    }
  });
});

describe("one offer of many records, from a sender no list names", () => {
  test("what the phone holds is read once to know which of them it has, however many come", async () => {
    const { p, guesthouse, done } = await aScene("many at once");
    await p.wallet.proof.set(ORIGIN, "on");
    const many = await Promise.all([1, 2, 3, 4, 5, 6].map((n) => recordOf(host, stay({ receiptId: `01JDPRACT1CEKSW400000MANY${n}` }))));
    const view = await p.wallet.receive.open(guesthouse.offer({ to: null, credentials: [...many, bookedAs(done.body)] }));
    const get = p.store.get.bind(p.store);
    let opened = 0;
    p.store.get = async (name) => {
      if (name.startsWith(PREFIX.record)) opened++;
      return get(name);
    };
    const got = await p.wallet.receive.accept(view);
    expect(got.status === "needs-keep-choice" ? got.pending.items.map((i) => i.needsKeep) : got.status).toEqual([true, true, true, true, true, true, false]);
    expect(opened).toBe(1);
  });
});

describe("a record of another kind, kept by the person's choice", () => {
  test("asks nothing when its sender offers it again, and stays as it is", async () => {
    const { p, guesthouse } = await aScene("kept by choice");
    const one = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW4000000KEPT" }));
    const first = await collect(p, guesthouse.offer({ to: null, credentials: [one] }));
    expect(first.asked).toEqual([`the address ${ORIGIN}`, "to keep a record of a sender no list names"]);
    const held = await p.wallet.records.list();
    expect(await collect(p, guesthouse.offer({ to: null, credentials: [one] }))).toEqual({ status: "stored", asked: [], slots: first.slots });
    expect([held.length, await p.wallet.records.list()]).toEqual([2, held]);
  });
});

describe("a saved file", () => {
  test("brings no second copy where the phone holds the host's, nor where the file holds both, as an earlier version kept them", async () => {
    const { p, done } = await aScene("a file");
    const theirs = bookedAs(done.body);
    const alone = (await p.wallet.exportAll()).text;

    // A second phone, which collected the host's copy before the file came.
    const second = await aPhone({ seed: "a second phone" });
    const address = new Address(ORIGIN);
    second.net.answer = web(address);
    const got = await collect(second, address.issuer("garden-guesthouse", host).offer({ to: null, credentials: [theirs] }));
    expect((await second.wallet.importAll(alone)).records).toBe(1);
    expect((await second.wallet.records.list()).map((e) => e.slot)).toEqual([...got.slots]);

    // A phone on which an earlier version kept both.
    const { records, vault } = coreOf(p.wallet);
    const built = await records.build({ kind: "countersign-bundle", value: theirs }, { relationship: done.countersignerDid, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    await vault.putRecord(await vault.newSlot(), { ...built.record, local: { counterparty: ORIGIN, boundKey: done.countersignerDid, copyGroup: null, assignedVerifier: null } });
    expect((await p.wallet.records.list()).length).toBe(2);
    const third = await aPhone({ seed: "a third phone" });
    expect((await third.wallet.importAll((await p.wallet.exportAll()).text)).records).toBe(1);
    expect((await third.wallet.records.list()).length).toBe(1);
  });
});

/** What an earlier version did with the host's copy of a booking the person had accepted: it kept it beside their own. */
async function keptBeside(p: Phone, done: Accepted, declaredRetention: number | null = null): Promise<void> {
  const { records, vault } = coreOf(p.wallet);
  const built = await records.build({ kind: "countersign-bundle", value: bookedAs(done.body) }, { relationship: done.countersignerDid, declaredRetention, keepUnlisted: true });
  if (built.status !== "ready") throw new Error(built.status);
  await vault.putRecord(await vault.newSlot(), { ...built.record, local: { counterparty: ORIGIN, boundKey: done.countersignerDid, copyGroup: null, assignedVerifier: null } });
}

describe("a phone on which an earlier version kept both copies", () => {
  test("hears of a withdrawal for both, so that neither goes on as standing, and its file holds one of them", async () => {
    const { p, guesthouse, done } = await aScene("kept both");
    await keptBeside(p, done);
    const notes = (await p.wallet.records.list()).map((e) => [e.slot, e.local]);
    expect((await collect(p, guesthouse.offerOf(await withdrawnAt(bookedAs(done.body), T0 - 60, host)))).status).toBe("stored");
    const held = await p.wallet.records.list();
    const states = await Promise.all(held.map(async (e) => (await p.wallet.check(e.artifact.value)).status.state));
    expect<unknown>([states, held.map((e) => [e.slot, e.local])]).toEqual([["withdrawn", "withdrawn"], notes]);
    const file = await p.wallet.exportAll();
    expect([file.report.ok, file.records, file.leftOut]).toEqual([true, 1, []]);
  });
});

describe("two offers of one new record at once", () => {
  /** A phone that has accepted nothing yet, and a view of each of these offers of the host's. */
  async function offeredAtOnce(seed: string, ...offers: readonly (readonly unknown[])[]): Promise<{ readonly p: Phone; readonly views: readonly OfferView[] }> {
    const address = new Address(ORIGIN);
    const issuer = address.issuer("garden-guesthouse", host);
    const p = await aPhone({ seed });
    p.net.answer = web(address);
    await p.wallet.proof.set(ORIGIN, "on");
    const views = [];
    for (const credentials of offers) views.push(await p.wallet.receive.open(issuer.offer({ to: null, credentials })));
    return { p, views };
  }
  const slotsOf = (r: ReceiveResult): readonly string[] => (r.status === "stored" ? r.slots : [r.status]);

  test("are held once, and both name its slot", async () => {
    const theirs = bookedAs((await aScene("accepted elsewhere")).done.body);
    const { p, views } = await offeredAtOnce("two at once", [theirs], [theirs]);
    const got = await Promise.all(views.map((view) => p.wallet.receive.accept(view, { keepUnlisted: true })));
    const slots = (await p.wallet.records.list()).map((e) => e.slot);
    expect([slots.length, got.map(slotsOf)]).toEqual([1, [slots, slots]]);
  });

  test("where the store refuses another record of the first one, what that one takes back is nothing the second was told is held", async () => {
    const one = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW4000000BOTH" }));
    const more = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW4000000MORE" }));
    const { p, views } = await offeredAtOnce("taken back", [one, more], [one]);
    const [reached, second] = [Promise.withResolvers<void>(), Promise.withResolvers<unknown>()];
    const asFarAsItCan = (): Promise<unknown> => Promise.race([second.promise, new Promise((over) => setTimeout(over, 500))]);
    const [put, take] = [p.store.put.bind(p.store), p.store.delete.bind(p.store)];
    let written = 0;
    p.store.put = async (name, bytes) => {
      if (!name.startsWith(PREFIX.record) || ++written !== 2) return put(name, bytes);
      // The first call holds the one record and is at its other. The second call goes on as far as it can, and then the store refuses.
      reached.resolve();
      await asFarAsItCan();
      throw new Error("the store refused the write");
    };
    p.store.delete = async (name) => {
      // And once more, before the first call's record is taken back.
      if (name.startsWith(PREFIX.recordKey)) await asFarAsItCan();
      return take(name);
    };
    const first = p.wallet.receive.accept(views[0]!, { keepUnlisted: true }).then(slotsOf, (e: Error) => e.message);
    await reached.promise;
    const got = await p.wallet.receive.accept(views[1]!, { keepUnlisted: true }).finally(() => second.resolve(null));
    expect<unknown>([await first, slotsOf(got)]).toEqual(["the store refused the write", (await p.wallet.records.list()).map((e) => e.slot)]);
    expect((await p.wallet.records.list()).length).toBe(1);
  });
});

describe("how long one record is kept", () => {
  const LATER = T0 + 30 * DAY;
  const ends = async (p: Phone): Promise<unknown> => (await p.wallet.records.list()).map((e) => [e.manifest.expiresAtUnix, e.manifest.retentionSource]);

  test("is the longer of what its copies give, whichever comes first: an end the host declares for its own copy never takes the person's acceptance with it", async () => {
    const { p, guesthouse, done } = await aScene("their own first");
    guesthouse.keptUntil = LATER;
    await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect([await ends(p), await reads(p)]).toEqual([[[null, "none-declared"]], HELD]);

    // Another phone collected the host's copy first, and is then given the first one's saved file.
    const second = await aPhone({ seed: "the host's first" });
    const address = new Address(ORIGIN);
    const issuer = address.issuer("garden-guesthouse", host);
    second.net.answer = web(address);
    for (const [says, then] of [[LATER, LATER], [LATER - DAY, LATER], [LATER + DAY, LATER + DAY]] as const) {
      issuer.keptUntil = says;
      expect((await collect(second, issuer.offer({ to: null, credentials: [bookedAs(done.body)] }))).status).toBe("stored");
      expect([says, await ends(second)]).toEqual([says, [[then, "issuer-declared"]]]);
    }
    expect((await second.wallet.importAll((await p.wallet.exportAll()).text)).records).toBe(1);
    expect([await ends(second), await reads(second)]).toEqual([[[null, "none-declared"]], HELD]);
    second.clock.t = LATER + 2 * DAY;
    expect([await second.wallet.records.sweep(), (await second.wallet.records.list()).length]).toEqual([0, 1]);
  });

  test("so it is where the clean-up runs at that very moment, whichever is first", async () => {
    const { p, done, own } = await aScene("a clean-up meanwhile");
    await p.wallet.records.remove(done.slot);
    await keptBeside(p, done, LATER);
    const { records } = coreOf(p.wallet);
    p.clock.t = LATER;
    for (const first of ["the clean-up", "the person's own"]) {
      const [sweep, hold] = [(): Promise<unknown> => records.sweep(), (): Promise<unknown> => records.hold(own, own.local)];
      await Promise.all(first === "the clean-up" ? [sweep(), hold()] : [hold(), sweep()]);
      expect([first, await ends(p)]).toEqual([first, [[null, "none-declared"]]]);
      await p.wallet.records.remove((await p.wallet.records.list())[0]!.slot);
      p.clock.t = T0;
      await keptBeside(p, done, LATER);
      p.clock.t = LATER;
    }
  });

  test("so it is where one file holds both copies, in either order", async () => {
    const { p, done } = await aScene("both in a file");
    await keptBeside(p, done, LATER);
    const file = JSON.parse((await p.wallet.exportAll()).text) as { readonly records: readonly unknown[] };
    for (const [name, records] of [["as it is", file.records], ["the other way about", [...file.records].reverse()]] as const) {
      const other = await aPhone({ seed: `a file, ${name}` });
      expect([name, (await other.wallet.importAll(JSON.stringify({ ...file, records }))).records, await ends(other)]).toEqual([name, 1, [[null, "none-declared"]]]);
    }
  });

  test("but a record of any other kind keeps the end it was first held with, as before", async () => {
    const { p, guesthouse } = await aScene("another kind");
    for (const says of [LATER, LATER + DAY, null, LATER - DAY]) {
      guesthouse.keptUntil = says;
      expect((await collect(p, guesthouse.offer({ to: null, credentials: [record] }))).status).toBe("stored");
      const held = (await p.wallet.records.list()).filter((e) => e.artifact.kind === "dsse");
      expect([says, held.map((e) => [e.manifest.expiresAtUnix, e.manifest.retentionSource])]).toEqual([says, [[LATER, "issuer-declared"]]]);
    }
  });
});

/** The host's copy with its request withdrawn at this time, built as a hand-over has it before it is held. */
async function withdrawnCopy(p: Phone, done: Accepted, atUnix: number): Promise<HeldRecord> {
  const value = await withdrawnAt(bookedAs(done.body), atUnix, host);
  const built = await coreOf(p.wallet).records.build({ kind: "countersign-bundle", value }, { relationship: done.countersignerDid, declaredRetention: null, keepUnlisted: true });
  if (built.status !== "ready") throw new Error(built.status);
  return built.record;
}

describe("two writes of one record at a time", () => {
  test("the mark of what was sent and a withdrawal that comes meanwhile are both kept, whichever is written first", async () => {
    for (const first of ["the mark", "the withdrawal"]) {
      const { p, done, own } = await aScene(`at once, ${first}`);
      const { records } = coreOf(p.wallet);
      const copy = await withdrawnCopy(p, done, T0 - 60);
      const mark = (): Promise<unknown> => records.updateLocal(done.slot, { ...own.local, sent: "confirmed" });
      const take = (): Promise<unknown> => records.hold(copy, own.local);
      await Promise.all(first === "the mark" ? [mark(), take()] : [take(), mark()]);
      const now = (await p.wallet.records.get(done.slot))!;
      expect<unknown>([first, now.local.sent, now.artifact.value]).toEqual([first, "confirmed", copy.artifact.value]);
    }
  });

  test("of two withdrawals that come at once the one dated first stands, whichever is written last", async () => {
    for (const order of [[T0 - 90, T0 - 60], [T0 - 60, T0 - 90]] as const) {
      const { p, done, own } = await aScene(`two at once, ${order.join(" and ")}`);
      const { records } = coreOf(p.wallet);
      const [one, other] = [await withdrawnCopy(p, done, order[0]), await withdrawnCopy(p, done, order[1])];
      expect(await Promise.all([records.hold(one, own.local), records.hold(other, own.local)])).toEqual([done.slot, done.slot]);
      const first = order[0] < order[1] ? one : other;
      expect<unknown>([order, (await records.list()).map((e) => e.artifact.value)]).toEqual([order, [first.artifact.value]]);
    }
  });

  test("one the store refuses stops none after it", async () => {
    const { p, done, own } = await aScene("one refused");
    const { records, vault } = coreOf(p.wallet);
    const copy = await withdrawnCopy(p, done, T0 - 60);
    const write = vault.rewriteRecord.bind(vault);
    vault.rewriteRecord = () => Promise.reject(new Error("the store refused the write"));
    expect(await records.updateLocal(done.slot, { ...own.local, sent: "confirmed" }).catch((e: Error) => e.message)).toBe("the store refused the write");
    vault.rewriteRecord = write;
    expect(await records.hold(copy, own.local)).toBe(done.slot);
    expect<unknown>((await records.list()).map((e) => [e.artifact.value, e.local.sent])).toEqual([[copy.artifact.value, own.local.sent]]);
  });
});
