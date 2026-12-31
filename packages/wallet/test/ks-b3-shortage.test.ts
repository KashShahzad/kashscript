/**
 * KS-B3: a phone that is out of memory for a moment, or has no Ed25519, has said nothing of the door's request, of the
 * decision that came back, or of what is kept. The runtime's own error comes through as itself, and nothing is deleted
 * on it: a copy that arrived in such a moment keeps its key and its wait, and is read at the next `resume` without the
 * desk being asked for it twice, since a desk gives a copy once.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { verifyTrustList } from "@kashscript/attest/holder";
import { DECISION_VCT } from "@kashscript/predicate";
import { bookingReviewAboutRule, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { ERROR_MESSAGES } from "../src/errors";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import type { Wallet } from "../src/index";
import { bytesToBase64Url, utf8 } from "../src/crypto/bytes";
import type { KeyEntry } from "../src/keys";
import { guardedSend } from "../src/transport";
import { acceptAndHold, hostBooking, practiceWorld, receiveYes } from "./helpers";
import { noRoomOnceAnswered, noRoomToRead, onAnOldPhone } from "./ks-b3-host";
import { refusal, shortOnce } from "./ks-w2-host";

setDefaultTimeout(240_000);

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };
const REVIEWS = "https://reviews.practice.invalid";

const keysOf = async (wallet: Wallet): Promise<readonly string[]> =>
  (await (wallet as unknown as { core: { keys: { list(): Promise<readonly KeyEntry[]> } } }).core.keys.list()).map((k) => k.keyId);
const decisionsOf = async (wallet: Wallet) => (await wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);

/** A guest who holds one accepted booking, and review desks that decide on it at once or by a person. */
async function world(opts: { readonly hardwareSigning?: boolean } = {}) {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = (): number => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });
  const guest = await createHeadlessWallet({ practice: true, seed: `ks-b3-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did], ...opts });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const desk = async (person: boolean, origin = REVIEWS): Promise<PracticeDesk> => {
    const d = await PracticeDesk.create({ origin, name: "A practice reviews desk", now });
    d.trustLists = [hosts];
    const base = bookingReviewAboutRule({ author: d.did }, { dates: DATES });
    await d.publish(person ? { ...base, id: `${d.did}/rule/by-a-person`, outcome: { ...base.outcome, automaticYes: false } } : base);
    net.mount(d.origin, d.handler);
    return d;
  };
  const listDesks = async (...ds: readonly PracticeDesk[]) => guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  /** Every name in the store that holds a waiting decision. */
  const waits = (): number => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd.")).length;
  const asked = (): number => guest.inspect.traffic().length;
  return { clock, now, net, publisher, guest, wallet: guest.wallet, desk, listDesks, waits, asked };
}

/** The text of a copy's own payload: what the wallet reads of the decision that came back. */
const theCopy = (text: string): boolean => text.includes('"cnf"') && text.includes(DECISION_VCT);
/** What a person is told of a shortage. */
const NO_ROOM = "This device ran out of memory for a moment, so what came back couldn't be read. It wasn't refused.";

type Step = (...a: unknown[]) => Promise<unknown>;
/** The wallet's parts a test makes fail. */
interface Parts {
  readonly records: Record<"hold" | "remove", Step>;
  readonly keys: Record<"create" | "removeSlot", Step>;
  readonly vault: Record<"put" | "all" | "remove", Step>;
}
const partsOf = (wallet: Wallet): Parts => (wallet as unknown as { core: Parts }).core;
/** Run a call where one of a part's own steps finds no memory the `nth` time it is taken, of the times `which` picks. */
async function shortAt<T, K extends string>(part: Record<K, Step>, step: K, nth: number, call: () => Promise<T>, which: (...a: unknown[]) => boolean = () => true): Promise<{ readonly value: T | null; readonly error: unknown; readonly steps: number }> {
  const real = part[step].bind(part);
  let steps = 0;
  part[step] = async (...a: unknown[]) => {
    if (which(...a) && ++steps === nth) throw new RangeError("Out of memory");
    return real(...a);
  };
  try {
    return { value: await call(), error: null, steps };
  } catch (error) {
    return { value: null, error, steps };
  } finally {
    part[step] = real;
  }
}
/** The vault writes a door's decision takes, by the kind of the entry written. */
const entryOf = (kind: string) => (_name: unknown, value: unknown): boolean => (value as { kind?: unknown } | null)?.kind === kind;

describe("a door's request, on a phone out of memory for a moment", () => {
  test("is shown as it is, or the runtime's own error is thrown: never DOOR_REFUSED", async () => {
    const w = await world();
    const d = await w.desk(false);
    const request = await d.request();
    const told = new Set<string>();
    let asks = 1;
    for (let nth = 0; nth <= asks; nth += nth === 0 ? 1 : Math.max(1, Math.floor(asks / 60))) {
      const r = await shortOnce(nth, () => w.wallet.doors.open(request));
      if (nth === 0) asks = r.asked;
      if (r.word !== null) told.add(r.word);
    }
    expect(asks).toBeGreaterThan(60);
    expect([...told]).toEqual([]);
  });
});

describe("a door's decision, come back to a phone out of memory for a moment", () => {
  test("later, when a person has decided: its key and its wait stay, and the next resume keeps it without asking the desk again", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    if (sent.decision.status !== "waiting") throw new Error(`expected waiting, got ${sent.decision.status}`);
    const keys = await keysOf(w.wallet);
    await d.decide(0, "yes");
    w.clock.t = sent.decision.notBeforeUnix;
    const short = await noRoomToRead(theCopy, 1, () => w.wallet.receive.resume());
    expect(short.refused).toBe(1);
    expect(short.error).toBeNull();
    expect(short.value!.map((r) => r.status)).toEqual(["waiting"]);
    expect([await keysOf(w.wallet), w.waits(), (await decisionsOf(w.wallet)).length]).toEqual([keys, 1, 0]);
    // The desk gave its one copy: the wallet kept what came, and reads it now with nothing sent.
    const before = w.asked();
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([w.asked() - before, w.waits(), (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([0, 0, [d.provedKeys[0]!]]);
  });

  test("at the yes: the answer is sent, the copy waits, and the next resume keeps it on the key proved for it", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const short = await noRoomToRead(theCopy, 1, () => w.wallet.doors.send(view));
    expect([short.refused, short.error]).toEqual([1, null]);
    expect([short.value!.status, short.value!.decision.status]).toEqual(["sent", "waiting"]);
    expect([w.waits(), (await decisionsOf(w.wallet)).length, (await keysOf(w.wallet)).includes(d.provedKeys[0]!)]).toEqual([1, 0, true]);
    const before = w.asked();
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([w.asked() - before, w.waits(), (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([0, 0, [d.provedKeys[0]!]]);
  });

  test("at the yes, before its key was made or at the desk's nonce: the wait is asked again, and a key is made for it then", async () => {
    for (const short of ["the key", "the nonce"] as const) {
      const w = await world();
      const d = await w.desk(false);
      await w.listDesks(d);
      const view = await w.wallet.doors.open(await d.request());
      const before = await keysOf(w.wallet);
      const send = () => w.wallet.doors.send(view);
      const said = short === "the key" ? await shortAt(partsOf(w.wallet).keys, "create", 1, send) : await noRoomToRead((t) => t.includes("c_nonce"), 1, send);
      expect([short, said.error, said.value?.status, said.value?.decision.status]).toEqual([short, null, "sent", "waiting"]);
      expect([short, w.waits(), (await keysOf(w.wallet)).length - before.length]).toEqual([short, 1, short === "the key" ? 0 : 1]);
      expect([short, (await w.wallet.receive.resume()).map((r) => r.status)]).toEqual([short, ["waiting"]]); // not due yet
      w.clock.t += 60;
      expect([short, (await w.wallet.receive.resume()).map((r) => r.status)]).toEqual([short, ["stored"]]);
      const [kept] = await decisionsOf(w.wallet);
      expect([short, w.waits(), d.provedKeys, (await keysOf(w.wallet)).includes(kept!.local.boundKey!)]).toEqual([short, 0, [kept!.local.boundKey!], true]);
    }
  });

  // By KS-B3's fresh read: no test held this. The chip's key is known by a handle that is written first, and the slot's next key writes over it.
  test("at the yes, where a chip had made the key and there was no room to write it down: the next one is made in its place, and the chip keeps none that nothing names", async () => {
    const w = await world({ hardwareSigning: true });
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const before = w.guest.inspect.chipKeys();
    const short = await shortAt(partsOf(w.wallet).vault, "put", 1, () => w.wallet.doors.send(view), (name) => String(name).startsWith("w.k."));
    expect([short.steps, short.error, short.value?.decision.status]).toEqual([1, null, "waiting"]);
    w.clock.t += 60;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([w.guest.inspect.chipKeys() - before, (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([1, [...d.provedKeys]]);
  });

  test("at the yes, where the desk says a person has still to decide: what it said is read later, and nothing is asked for twice", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const short = await noRoomToRead((t) => t.includes("transaction_id"), 1, () => w.wallet.doors.send(view));
    expect([short.refused, short.error, short.value?.decision.status, w.waits()]).toEqual([1, null, "waiting", 1]);
    await d.decide(0, "yes");
    const before = w.asked();
    const [waits] = await w.wallet.receive.resume(); // reads the desk's own answer of then: its transaction, and when to ask
    expect([waits?.status, w.asked() - before]).toEqual(["waiting", 0]);
    w.clock.t += DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([d.provedKeys.length, (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([1, [...d.provedKeys]]);
  });

  test("where there is no room even to write that it waits: nothing goes on it, this run holds what came, and the next resume writes it and keeps it", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const short = await shortAt(partsOf(w.wallet).vault, "put", 1, () => noRoomToRead(theCopy, 1, () => w.wallet.doors.send(view)), entryOf("request"));
    expect([short.steps, short.error, short.value?.error]).toEqual([1, null, null]);
    expect(short.value?.value).toMatchObject({ status: "sent", decision: { status: "waiting", counterparty: d.origin } });
    expect([w.waits(), (await keysOf(w.wallet)).includes(d.provedKeys[0]!)]).toEqual([1, true]);
    const before = w.asked();
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([w.asked() - before, w.waits(), (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([0, 0, [d.provedKeys[0]!]]);
  });

  // Found by KS-B3's fresh read: a shortage lasts. What the desk answered could be neither read nor written down, so the
  // copy was lost with its key, and the next `resume` said that it did not arrive, or that the desk had ended it.
  test("longer than the first thing that found no room: what the desk answered stays in this run's memory, and the next resume keeps it, with nothing sent", async () => {
    for (const when of ["at the yes", "later"] as const) {
      const w = await world();
      const d = await w.desk(when === "later");
      await w.listDesks(d);
      const view = await w.wallet.doors.open(await d.request());
      const said = [];
      let refused = 0;
      if (when === "at the yes") {
        const short = await noRoomOnceAnswered(w.net, d, "/credential", () => w.wallet.doors.send(view));
        said.push(short.error, short.value?.status, short.value?.decision.status);
        refused = short.refused;
      } else {
        await w.wallet.doors.send(view);
        await d.decide(0, "yes");
        w.clock.t += DAY;
        const short = await noRoomOnceAnswered(w.net, d, "/deferred", () => w.wallet.receive.resume());
        said.push(short.error, "sent", short.value?.[0]?.status);
        refused = short.refused;
      }
      expect([when, refused > 1, ...said]).toEqual([when, true, null, "sent", "waiting"]);
      const keys = await keysOf(w.wallet);
      expect([when, keys.includes(d.provedKeys[0]!), (await decisionsOf(w.wallet)).length]).toEqual([when, true, 0]);
      // Still no room to write it down: the person is told that it waits, and this run holds it on.
      const still = await shortAt(partsOf(w.wallet).vault, "put", 1, () => w.wallet.receive.resume());
      expect([when, still.steps, still.error, still.value?.map((r) => r.status)]).toEqual([when, 1, null, ["waiting"]]);
      // A second shortage on the way loses nothing either.
      expect([when, (await noRoomToRead(theCopy, 9, () => w.wallet.receive.resume())).value?.map((r) => r.status)]).toEqual([when, ["waiting"]]);
      const before = w.asked();
      expect([when, (await w.wallet.receive.resume()).map((r) => r.status), w.asked() - before]).toEqual([when, ["stored"], 0]);
      expect([when, w.waits(), (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([when, 0, [d.provedKeys[0]!]]);
    }
  });

  // Found by KS-B3's fresh read. A wait and its key stood by the words of the shortages this build knows; every other error
  // was taken for a refusal of the copy, which went with its key: a phone's own module that says a shortage in its own
  // words, a store with no room left, and a phone that locked itself in between.
  test("in words nobody here knows, or by a store that takes nothing more, or by a lock: once a desk has answered, only what the wallet itself refused ends its wait", async () => {
    const stops = {
      "a word nobody knows": () => Promise.reject(Object.assign(new Error(""), { name: "NS_ERROR_OUT_OF_MEMORY" })),
      "a full store": () => Promise.reject(new DOMException("The quota has been exceeded.", "QuotaExceededError")),
      "a lock": null,
    } as const;
    for (const when of ["at the yes", "later"] as const) {
      for (const [what, stop] of Object.entries(stops)) {
        const w = await world();
        const d = await w.desk(when === "later");
        await w.listDesks(d);
        const view = await w.wallet.doors.open(await d.request());
        if (when === "later") {
          await w.wallet.doors.send(view);
          await d.decide(0, "yes");
          w.clock.t += DAY;
        }
        const { records } = partsOf(w.wallet);
        const hold = records.hold.bind(records);
        records.hold = (...a: unknown[]) => {
          records.hold = hold;
          if (stop !== null) return stop();
          w.wallet.lock();
          return hold(...a);
        };
        const said = await (when === "at the yes" ? w.wallet.doors.send(view).then((r) => r.decision.status) : w.wallet.receive.resume().then((r) => r[0]?.status)).catch((e: { code?: string }) => e.code ?? String(e));
        if (stop === null) await w.wallet.unlock();
        // A wallet that is locked says so to a `resume`; the door's answer to a yes has arrived all the same.
        expect([when, what, said]).toEqual([when, what, stop === null && when === "later" ? "LOCKED" : "waiting"]);
        expect([when, what, (await keysOf(w.wallet)).includes(d.provedKeys[0]!), (await decisionsOf(w.wallet)).length, w.waits()]).toEqual([when, what, true, 0, 1]);
        const before = w.asked();
        expect([when, what, (await w.wallet.receive.resume()).map((r) => r.status), w.asked() - before]).toEqual([when, what, ["stored"], 0]);
        expect([when, what, w.waits(), (await decisionsOf(w.wallet)).map((e) => e.local.boundKey)]).toEqual([when, what, 0, [d.provedKeys[0]!]]);
      }
    }
  });

  test("so long that the app was closed in it: this run's memory went with the app, and the next one says that it did not arrive", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const before = await keysOf(w.wallet);
    await noRoomOnceAnswered(w.net, d, "/credential", () => w.wallet.doors.send(view));
    const again = await w.guest.reopen();
    expect(await again.receive.resume()).toMatchObject([{ status: "ended", reason: "not-arrived" }]);
    expect([w.waits(), await keysOf(again)]).toEqual([0, before]);
  });

  test("where the desk refused, and there is no room to clear what the refusal ends: its refusal is what is said, and the rest goes at the next resume", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    w.net.mount(d.origin, async (req) => (new URL(req.url).pathname === "/nonce" ? { status: 400, text: '{"error":"invalid_request"}' } : d.handler(req)));
    const view = await w.wallet.doors.open(await d.request());
    const before = await keysOf(w.wallet);
    const short = await shortAt(partsOf(w.wallet).keys, "removeSlot", 1, () => w.wallet.doors.send(view));
    expect([short.steps, short.error]).toEqual([1, null]);
    expect(short.value).toMatchObject({ status: "sent", decision: { status: "refused", code: "ISSUER_REFUSED" } });
    expect(w.waits()).toBe(1);
    await w.wallet.receive.resume();
    expect([w.waits(), await keysOf(w.wallet)]).toEqual([0, before]);
  });

  test("where the door's reply itself cannot be read: the answer is sent, what it carried is the door's, and nothing says it was refused", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const short = await noRoomToRead((t) => t.includes("decision_offer"), 1, () => w.wallet.doors.send(view));
    expect([short.refused, short.error]).toEqual([1, null]);
    expect(short.value).toMatchObject({ status: "sent", door: view.door, answer: null, decision: { status: "refused", counterparty: d.origin, code: "RUNTIME_NO_ROOM" } });
    expect((await w.wallet.log.list()).filter((e) => e.kind === "presentation" && e.verifier === view.door).length).toBe(1);
    expect(w.waits()).toBe(0);
  });

  test("longer than the wallet sets aside, it is not kept: the desk is asked again, and its word stands", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    if (sent.decision.status !== "waiting") throw new Error(`expected waiting, got ${sent.decision.status}`);
    await d.decide(0, "yes");
    w.clock.t = sent.decision.notBeforeUnix;
    w.net.mount(d.origin, async (req) => {
      const res = await d.handler(req);
      return res.status === 200 && res.text.includes("credentials") ? { ...res, text: JSON.stringify({ ...(JSON.parse(res.text) as object), beside: "x".repeat(262_144) }) } : res;
    });
    expect((await noRoomToRead(theCopy, 1, () => w.wallet.receive.resume())).value?.map((r) => r.status)).toEqual(["waiting"]);
    const before = w.asked();
    expect(await w.wallet.receive.resume()).toMatchObject([{ status: "ended", reason: "desk-ended" }]);
    expect(w.asked() - before).toBe(1);
  });

  test("at the yes, where the record itself finds no room: the person's log names the copy once, as of when it came", async () => {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const short = await shortAt(partsOf(w.wallet).records, "hold", 1, () => w.wallet.doors.send(view));
    expect([short.error, short.value?.decision.status, w.waits()]).toEqual([null, "waiting", 1]);
    const came = w.clock.t;
    w.clock.t += 5 * DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    const [kept] = await decisionsOf(w.wallet);
    const lines = (await w.wallet.log.list()).filter((e) => e.kind === "presentation" && e.relationship === kept!.local.boundKey);
    expect(lines.map((e) => e.atUnix)).toEqual([came]);
  });

  test("from two desks at once: the one that cannot be read waits, and the other's is kept", async () => {
    const w = await world();
    const [one, two] = [await w.desk(true), await w.desk(true, "https://other-reviews.practice.invalid")];
    await w.listDesks(one, two);
    for (const d of [one, two]) await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    await one.decide(0, "yes");
    await two.decide(0, "yes");
    w.clock.t += DAY;
    const short = await noRoomToRead(theCopy, 1, () => w.wallet.receive.resume());
    expect(short.error).toBeNull();
    expect(short.value!.map((r) => r.status).sort()).toEqual(["stored", "waiting"]);
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect((await decisionsOf(w.wallet)).length).toBe(2);
  });

  /** The desk is too busy for the first credential request it is sent. */
  function busyOnce(w: Awaited<ReturnType<typeof world>>, d: PracticeDesk): void {
    let busy = true;
    w.net.mount(d.origin, async (req) => {
      if (!busy || new URL(req.url).pathname !== "/credential") return d.handler(req);
      busy = false;
      return { status: 503, text: "" };
    });
  }

  test("from two desks that were busy: where one's nonce cannot be read the other is asked all the same", async () => {
    const w = await world();
    const [one, two] = [await w.desk(false), await w.desk(false, "https://other-reviews.practice.invalid")];
    await w.listDesks(one, two);
    for (const d of [one, two]) {
      busyOnce(w, d);
      expect((await w.wallet.doors.send(await w.wallet.doors.open(await d.request()))).decision.status).toBe("waiting");
    }
    w.clock.t += 60;
    const short = await noRoomToRead((t) => t.includes("c_nonce"), 1, () => w.wallet.receive.resume());
    expect([short.refused, short.error, short.value?.map((r) => r.status).sort()]).toEqual([1, null, ["stored", "waiting"]]);
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect((await decisionsOf(w.wallet)).length).toBe(2);
  });

  test("where a desk that was busy says that a person has still to decide: its key stays, and what it said is read later", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    busyOnce(w, d);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await d.request()))).decision.status).toBe("waiting");
    const keys = await keysOf(w.wallet);
    w.clock.t += 60;
    const short = await noRoomToRead((t) => t.includes("transaction_id"), 1, () => w.wallet.receive.resume());
    expect([short.refused, short.error, short.value?.map((r) => r.status)]).toEqual([1, null, ["waiting"]]);
    expect([await keysOf(w.wallet), w.waits()]).toEqual([keys, 1]);
    const before = w.asked();
    expect([(await w.wallet.receive.resume()).map((r) => r.status), w.asked() - before]).toEqual([["waiting"], 0]);
    await d.decide(0, "yes");
    w.clock.t += DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
  });

  // By KS-B3's fresh read, as for a copy that came: what the desk said is no refusal where the store alone would not take it.
  test("where such a desk says so to a phone whose store takes nothing more: its key stays, and what it said is read later", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    busyOnce(w, d);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await d.request()))).decision.status).toBe("waiting");
    const keys = await keysOf(w.wallet);
    w.clock.t += 60;
    const { vault } = partsOf(w.wallet);
    const put = vault.put.bind(vault);
    vault.put = (...a: unknown[]) => {
      if (!entryOf("transaction")(a[0], a[1])) return put(...a);
      vault.put = put;
      return Promise.reject(new DOMException("The quota has been exceeded.", "QuotaExceededError"));
    };
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    expect([vault.put === put, await keysOf(w.wallet), w.waits()]).toEqual([true, keys, 1]);
    const before = w.asked();
    expect([(await w.wallet.receive.resume()).map((r) => r.status), w.asked() - before]).toEqual([["waiting"], 0]);
    await d.decide(0, "yes");
    w.clock.t += DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
  });

  test("where the desk says not yet, and when to ask again cannot be read: the time between two asks is the one it named before", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    if (sent.decision.status !== "waiting") throw new Error(`expected waiting, got ${sent.decision.status}`);
    const interval = sent.decision.notBeforeUnix - w.clock.t;
    w.clock.t += DAY;
    const short = await noRoomToRead((t) => t.includes('"interval"'), 1, () => w.wallet.receive.resume()); // the desk's answer, and not what it was asked
    expect([short.refused, short.error, short.value]).toEqual([1, null, [{ status: "waiting", counterparty: d.origin, notBeforeUnix: w.clock.t + interval }]]);
  });

  test("from a desk no list names, where the choice cannot be written down: the copy waits, and the choice is the person's at the next resume", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    await d.decide(0, "yes");
    w.clock.t += DAY;
    const short = await shortAt(partsOf(w.wallet).vault, "put", 1, () => w.wallet.receive.resume(), entryOf("choice"));
    expect([short.steps, short.error, short.value?.map((r) => r.status)]).toEqual([1, null, ["waiting"]]);
    const before = w.asked();
    const [choice] = await w.wallet.receive.resume();
    if (choice?.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${choice?.status}`);
    expect(w.asked() - before).toBe(0);
    // An app may hand back a copy of what it was given, which names one open choice: the one that never reached it is none.
    expect((await w.wallet.receive.keep(structuredClone(choice.pending) as typeof choice.pending)).status).toBe("stored");
    expect([(await decisionsOf(w.wallet)).map((e) => e.local.boundKey), w.waits()]).toEqual([[...d.provedKeys], 0]);
  });
});

describe("a door's decision, on a phone that cannot check its signature", () => {
  test("is never called one that did not check out: it waits with its key, and is kept once the phone can", async () => {
    const w = await world();
    const d = await w.desk(true);
    await w.listDesks(d);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    if (sent.decision.status !== "waiting") throw new Error(`expected waiting, got ${sent.decision.status}`);
    const keys = await keysOf(w.wallet);
    await d.decide(0, "yes");
    w.clock.t = sent.decision.notBeforeUnix;
    const said = await onAnOldPhone(w.net, [d], () => w.wallet.receive.resume());
    expect(said.map((r) => r.status)).toEqual(["waiting"]);
    expect([await keysOf(w.wallet), w.waits()]).toEqual([keys, 1]);
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
  });

  /** A decision that came at the yes to a phone that could not read it, and the phone not opened again for 30 days. */
  async function unopened() {
    const w = await world();
    const d = await w.desk(false);
    await w.listDesks(d);
    const view = await w.wallet.doors.open(await d.request());
    const before = await keysOf(w.wallet);
    const short = await noRoomToRead(theCopy, 1, () => w.wallet.doors.send(view));
    expect(short.value?.decision.status).toBe("waiting");
    w.clock.t += 30 * DAY;
    return { w, d, before, asked: w.asked() };
  }

  test("ends after the same 30 days as any wait where it still cannot be read, and says that it came", async () => {
    const { w, d, before, asked } = await unopened();
    const end: readonly unknown[] = await onAnOldPhone(w.net, [d], () => w.wallet.receive.resume());
    expect(end).toEqual([
      { status: "ended", counterparty: d.origin, reason: "not-read", words: "The decision from reviews.practice.invalid arrived, and this device couldn't read it within 30 days. Nothing of it was kept." },
    ]);
    expect([await keysOf(w.wallet), w.waits(), w.asked() - asked]).toEqual([before, 0, 0]);
  });

  test("is kept by a phone first opened after those days that can read it: it came in time, and nobody is asked again", async () => {
    const { w, d, asked } = await unopened();
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect([(await decisionsOf(w.wallet)).map((e) => e.local.boundKey), w.waits(), w.asked() - asked]).toEqual([[...d.provedKeys], 0, 0]);
  });
});

describe("the guard in front of every request, on a phone out of memory for a moment", () => {
  test("never lets another place's identifier by because it could not read a part: nothing is sent", async () => {
    const id = "did:kash:3FhD2fRLkkMYVkeEZve3mXwWrQREs6wSLTNjsUTrUR6m";
    const hidden = bytesToBase64Url(utf8(JSON.stringify({ sub: id })));
    const req = { url: "https://place.practice.invalid/in", method: "POST" as const, headers: {}, body: `proof=${hidden}.x` };
    let sent = 0;
    const transport = async () => {
      sent++;
      return { status: 200, text: "" };
    };
    const first = await shortOnce(0, () => guardedSend(transport, req, { all: [id] }, []));
    expect([first.word?.startsWith("IDENTIFIER_LEAK"), sent]).toEqual([true, 0]);
    // One part is read twice, as it is written and as its form field decodes: a shortage of a few steps loses both.
    for (const steps of [1, 2, 4, 8, 16]) {
      for (let nth = 1; nth <= first.asked; nth++) await shortOnce(nth, () => guardedSend(transport, req, { all: [id] }, []), steps);
      expect([steps, sent]).toEqual([steps, 0]);
    }
  });

  // Found by KS-B3's fresh read. The guard went by the words of the runtimes it knows, and passed a part over on any other
  // error. A runtime may say its own shortage in an error of another class, as Firefox's own interfaces do.
  test("nor on an error whose words nobody here knows: only a part that is no text of its kind is passed over", async () => {
    const id = "did:kash:3FhD2fRLkkMYVkeEZve3mXwWrQREs6wSLTNjsUTrUR6m";
    let sent = 0;
    const transport = async () => {
      sent++;
      return { status: 200, text: "" };
    };
    const at = { url: "https://place.practice.invalid/in", method: "POST" as const, headers: {} };
    const inside = { ...at, body: `proof=${bytesToBase64Url(utf8(JSON.stringify({ sub: id })))}.x` };
    const asField = { ...at, body: `sub=${encodeURIComponent(id)}` };
    for (const [holder, name, req] of [[globalThis, "atob", inside], [TextDecoder.prototype, "decode", inside], [globalThis, "decodeURIComponent", asField]] as const) {
      const h = holder as unknown as Record<string, (...args: unknown[]) => unknown>;
      const real = h[name]!;
      const thrown = Object.assign(new Error(""), { name: "NS_ERROR_OUT_OF_MEMORY" });
      const said: unknown[] = [];
      try {
        h[name] = function (): unknown {
          throw thrown;
        };
        await guardedSend(transport, req, { all: [id] }, []).catch((e: unknown) => said.push(e));
      } finally {
        h[name] = real;
      }
      expect([name, sent, said.length]).toEqual([name, 0, 1]);
      expect(await refusal(() => guardedSend(transport, req, { all: [id] }, []))).toBe("IDENTIFIER_LEAK");
    }
    // What is no text of its kind is passed over as before: a stray percent sign, a length no base64url has, bytes that are no words.
    await guardedSend(transport, { ...at, body: `a=100%&b=${"A".repeat(17)}&c=${"_".repeat(16)}` }, { all: [id] }, []);
    expect(sent).toBe(1);
  });
});

describe("a place's records, come to a phone out of memory for a moment", () => {
  test("no record held so far is taken back, and no key it is bound to goes", async () => {
    const w = await practiceWorld("ks-b3-hold");
    await w.wallet.proof.set(w.issuer.origin, "on", w.issuer.name);
    const view = await w.wallet.receive.open(w.issuer.offer(["practice-yes"]));
    // The second record's own write is refused room: the first was held, and stays, on its key.
    const short = await shortAt(partsOf(w.wallet).records, "hold", 2, () => w.wallet.receive.accept(view));
    expect([short.steps, String(short.error)]).toEqual([2, "RangeError: Out of memory"]);
    const held = await w.wallet.records.list();
    expect(held.length).toBe(1);
    const proved = [...w.issuer.seenKeys];
    expect([proved.length > 1, proved.includes(held[0]!.local.boundKey!)]).toEqual([true, true]);
    expect((await keysOf(w.wallet)).filter((k) => proved.includes(k)).sort()).toEqual(proved.sort());
    // The keys no record came to be bound to are cleared by the next resume, as after an app that stopped.
    await w.wallet.receive.resume();
    const keys = await keysOf(w.wallet);
    expect([keys.length, keys.includes(held[0]!.local.boundKey!), (await w.wallet.records.list()).length]).toEqual([2, true, 1]);
  });

  /** A batch from a sender the person's list does not name: whether it is kept is the person's to say. */
  async function strangersBatch(seed: string) {
    const w = await practiceWorld(seed);
    const stranger = await PracticeIssuer.create({ origin: "https://stranger.practice.invalid", name: "A practice stranger", now: w.now });
    w.net.mount(stranger.origin, stranger.handler);
    await w.wallet.proof.set(stranger.origin, "on", stranger.name);
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(stranger.offer(["practice-yes"])));
    if (r.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${r.status}`);
    return { wallet: w.wallet, pending: r.pending };
  }

  /** Such a batch, whose keeping finds no room at the second record. */
  async function stoppedKeep(seed: string) {
    const { wallet, pending } = await strangersBatch(seed);
    const short = await shortAt(partsOf(wallet).records, "hold", 2, () => wallet.receive.keep(pending));
    expect([short.steps, String(short.error)]).toEqual([2, "RangeError: Out of memory"]);
    return { wallet, pending };
  }

  test("a keep choice that found no room half way is made again, and keeps each record once", async () => {
    const { wallet, pending } = await stoppedKeep("ks-b3-keep");
    expect((await wallet.records.list()).length).toBe(1);
    const r = await wallet.receive.keep(pending);
    expect([r.status, (await wallet.records.list()).length]).toEqual(["stored", pending.items.length]);
  });

  test("nor is one whose own text could not be read off the list: it is the person's to make again", async () => {
    const { wallet, pending } = await stoppedKeep("ks-b3-keep-unread");
    const short = await noRoomToRead((t) => t.includes('"unlistedIssuers"'), 1, () => wallet.receive.keep(pending));
    expect([short.refused, String(short.error)]).toEqual([1, "RangeError: Out of memory"]);
    expect((await wallet.receive.keep(pending)).status).toBe("stored");
  });

  test("and one the person then ends keeps nothing: no record, and no key of theirs, though the first try finds no room", async () => {
    const { wallet, pending } = await stoppedKeep("ks-b3-discard");
    const short = await shortAt(partsOf(wallet).records, "remove", 1, () => wallet.receive.discard(pending));
    expect([short.steps, String(short.error)]).toEqual([1, "RangeError: Out of memory"]);
    await wallet.receive.discard(pending);
    const keys = await keysOf(wallet);
    expect([(await wallet.records.list()).length, pending.copyKeys.filter((k) => keys.includes(k))]).toEqual([0, []]);
  });

  test("nor does one that held every record and then found no room to end the choice: the choice is still open, and the person's last word stands", async () => {
    const { wallet, pending } = await strangersBatch("ks-b3-unsettled");
    const short = await shortAt(partsOf(wallet).vault, "all", 1, () => wallet.receive.keep(pending), (prefix) => prefix === "w.wd.");
    expect([short.steps, String(short.error), (await wallet.records.list()).length]).toEqual([1, "RangeError: Out of memory", pending.items.length]);
    await wallet.receive.discard(pending);
    const keys = await keysOf(wallet);
    expect([(await wallet.records.list()).length, pending.copyKeys.filter((k) => keys.includes(k))]).toEqual([0, []]);
  });

  test("and made again instead, that one ends the choice and keeps each record once", async () => {
    const { wallet, pending } = await strangersBatch("ks-b3-unsettled-again");
    await shortAt(partsOf(wallet).vault, "all", 1, () => wallet.receive.keep(pending), (prefix) => prefix === "w.wd.");
    expect((await wallet.receive.keep(pending)).status).toBe("stored");
    expect([(await wallet.records.list()).length, await refusal(() => wallet.receive.discard(pending))]).toEqual([pending.items.length, "CHOICE_ENDED"]);
  });

  test("nor a door's decision whose keeping found no room to take its entry away, and which the person then ends", async () => {
    const w = await world();
    const d = await w.desk(false);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await d.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const copy = sent.decision.pending;
    const unended = await shortAt(partsOf(w.wallet).vault, "remove", 1, () => w.wallet.receive.keep(copy));
    expect([unended.steps, String(unended.error), (await decisionsOf(w.wallet)).length]).toEqual([1, "RangeError: Out of memory", 1]);
    await w.wallet.receive.discard(copy);
    expect([(await decisionsOf(w.wallet)).length, w.waits(), (await keysOf(w.wallet)).includes(d.provedKeys[0]!)]).toEqual([0, 0, false]);
  });
});

describe("what a phone sends, where it has no room to read the answer", () => {
  test("is sent all the same: a verifier's answer is not read, and a place's own words are none", async () => {
    const w = await practiceWorld("ks-b3-sent");
    await receiveYes(w);
    const yes = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-unread")));
    expect((await noRoomToRead((t) => t === "{}", 1, () => w.wallet.present.yes(yes))).value?.status).toBe("sent");
    w.net.mount(w.cafe.origin, w.cafe.handler);
    await w.wallet.proof.set(w.cafe.origin, "on", w.cafe.name);
    const joined = await w.wallet.sessions.join(w.cafe.origin);
    if (joined.status !== "joined") throw new Error(joined.status);
    await w.wallet.sessions.cosign(w.cafe.origin, await w.cafe.open(joined.personDid));
    const asked = await w.cafe.askToAccept(joined.personDid);
    const done = await w.wallet.countersign.accept(await w.wallet.countersign.open(asked.request, asked.record));
    if (done.status !== "signed") throw new Error(done.status);
    const short = await noRoomToRead((t) => t === '{"kept":true}', 1, () => w.wallet.countersign.send(done));
    expect([short.refused, short.error, short.value]).toEqual([1, null, { status: "sent", answer: null }]);
    expect((await w.wallet.countersign.signed(asked.request))?.sent).toBe("confirmed");
  });
});

describe("the words", () => {
  test("for a shortage say that nothing was refused", () => {
    expect((ERROR_MESSAGES as Readonly<Record<string, string>>).RUNTIME_NO_ROOM).toBe(NO_ROOM);
  });
});
