/**
 * KS-W1, step 4: the six limits of `specs/wallet.md` §9 that could be closed in code, with no ruling and no other part
 * (ADR-0049's note, *Honest limits* sorted). In the note's order.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import type { WalletCore } from "../src/core";
import { REQUEST_RETRY_SEC, WAIT_LIMIT_SEC } from "../src/door-decision";
import { createHeadlessWallet, PracticeIssuer, PracticeLocks } from "../src/headless";
import type { Wallet } from "../src/index";
import { fetchTransport } from "../src/index";
import type { HttpResponse } from "../src/platform";
import { practiceWorld, receiveYes, type World } from "./helpers";
import { OWN_WORD, practiceDoor } from "./ks-w1-door";

setDefaultTimeout(120_000);
const coreOf = (w: unknown): WalletCore => (w as { core: WalletCore }).core;
const codeOf = (p: Promise<unknown>): Promise<string | null> => p.then(() => null, (e: unknown) => (e as { code?: string }).code ?? String(e));
const keysOf = async (w: Wallet): Promise<readonly string[]> => (await coreOf(w).keys.list()).map((k) => k.keyId);
type RawStore = { get(name: string): Promise<Uint8Array | null>; put(name: string, bytes: Uint8Array): Promise<void>; delete(name: string): Promise<void>; list(prefix: string): Promise<readonly string[]> };
const storeOf = (w: Wallet): RawStore => (coreOf(w).vault as unknown as { store: RawStore }).store;
/** Slots with a sealed seed and no key entry: what an app stopped while a key was made leaves. */
const loneSeeds = async (w: Wallet): Promise<readonly string[]> => {
  const keys = new Set((await storeOf(w).list("w.k.")).map((n) => n.slice(4)));
  return (await storeOf(w).list("w.ks.")).map((n) => n.slice(5)).filter((s) => !keys.has(s));
};
/** The store stops (as a phone that dies does) at the first write of a name that begins so; nothing after it lands. */
function stopAt(w: Wallet, prefix: string): void {
  const store = storeOf(w);
  const dead = async (): Promise<never> => {
    throw new Error("the app stopped here");
  };
  const put = store.put.bind(store);
  store.put = async (name, bytes) => {
    if (!name.startsWith(prefix)) return put(name, bytes);
    store.put = dead;
    store.delete = dead;
    return dead();
  };
}

describe("1: a page's locks are counted once, however many copies of the wallet's code it loads", () => {
  test("a second copy's open is told the wallet is open here (OPEN_ALREADY), never in another tab, and opens once the first is closed", async () => {
    const a = await import("../src/adapters/store-hold");
    const again = "../src/adapters/store-hold.ts?a-second-copy";
    const b = (await import(again)) as typeof a;
    expect(b.holdForTheTab).not.toBe(a.holdForTheTab);
    const locks = new PracticeLocks();
    const page = locks.tab();
    const give = await a.holdForTheTab(page, `${a.STORE_LOCK}/one`)();
    expect(typeof give).toBe("function");
    expect(await codeOf(b.holdForTheTab(page, `${a.STORE_LOCK}/one`)())).toBe("OPEN_ALREADY");
    // Another tab of the browser is still told so.
    expect(await b.holdForTheTab(locks.tab(), `${a.STORE_LOCK}/one`)()).toBeNull();
    await give!();
    const next = await b.holdForTheTab(page, `${a.STORE_LOCK}/one`)();
    expect(typeof next).toBe("function");
    await next!();
  });
});

describe("2: a busy desk's Retry-After", () => {
  /** What the yes answers when `path` is busy with this header, and then what `resume` does at `after` seconds. */
  async function busy(path: "/nonce" | "/credential", retryAfter: string | undefined) {
    const d = await practiceDoor(`ks-w1-retry-${path}-${retryAfter}`);
    let asked = 0;
    let on = true;
    const slow = async (req: { url: string }, res: HttpResponse): Promise<HttpResponse> => {
      if (new URL(req.url).pathname !== path || !on) return res;
      asked++;
      return { status: 503, text: "", ...(retryAfter !== undefined ? { retryAfter } : {}) } as HttpResponse;
    };
    const sent = await d.send(async (req, inner) => slow(req, await inner(req)));
    d.wire.on = async (req) => slow(req, await d.net.transport(req));
    return { d, decision: sent.decision, asked: () => asked, settle: () => void (on = false) };
  }
  const T = (d: { clock: { t: number } }): number => d.clock.t;

  for (const path of ["/nonce", "/credential"] as const) {
    test(`${path} busy at the yes: asked again when it says, never sooner than our own 60 seconds, and as before when it says nothing or nothing readable`, async () => {
      const cases: readonly (readonly [string | undefined, number])[] = [
        [undefined, REQUEST_RETRY_SEC],
        ["600", 600],
        ["5", REQUEST_RETRY_SEC],
        ["-600", REQUEST_RETRY_SEC],
        ["soon", REQUEST_RETRY_SEC],
        ["1e3", REQUEST_RETRY_SEC],
        ["2099-01-01T00:00:00Z", REQUEST_RETRY_SEC], // a date, and not as the header writes one
        ["", REQUEST_RETRY_SEC],
      ];
      for (const [header, sec] of cases) {
        const b = await busy(path, header);
        expect([header, b.decision.status, b.decision.status === "waiting" ? b.decision.notBeforeUnix - T(b.d) : null]).toEqual([header, "waiting", sec]);
      }
    });
  }

  test("an HTTP date is read as well, and an ask again that is busy again is put off by the new answer", async () => {
    const probe = await practiceDoor("ks-w1-retry-date");
    const b = await busy("/nonce", new Date((T(probe) + 900) * 1000).toUTCString());
    if (b.decision.status !== "waiting") throw new Error(b.decision.status);
    expect(b.decision.notBeforeUnix - T(b.d)).toBe(900);
    b.d.clock.t += 899;
    const seen = b.asked();
    expect((await b.d.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    expect(b.asked()).toBe(seen); // not asked before its time
    b.d.clock.t += 1;
    const [again] = await b.d.wallet.receive.resume(); // busy again: the same date, now past
    expect([again!.status, again!.status === "waiting" ? again!.notBeforeUnix - T(b.d) : null, b.asked()]).toEqual(["waiting", REQUEST_RETRY_SEC, seen + 1]);
    b.settle();
    b.d.clock.t += REQUEST_RETRY_SEC;
    expect((await b.d.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
  });

  test("one that would outlast the 30 days is asked once more just before they end, and the 30 days do not move", async () => {
    for (const header of [String(400 * 86_400), "9".repeat(40), new Date(253_402_300_799_000).toUTCString()]) {
      const b = await busy("/credential", header);
      if (b.decision.status !== "waiting") throw new Error(b.decision.status);
      expect(b.decision.notBeforeUnix - T(b.d)).toBe(WAIT_LIMIT_SEC - REQUEST_RETRY_SEC);
      b.settle();
      b.d.clock.t += WAIT_LIMIT_SEC - REQUEST_RETRY_SEC;
      expect((await b.d.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    }
  });

  test("a decision a person has still to make: a desk busy at its deferred endpoint is asked again when it says, and at the next resume when it says nothing", async () => {
    const d = await practiceDoor("ks-w1-retry-deferred");
    let retryAfter: string | undefined;
    const real = d.net.transport;
    let asked = 0;
    // The desk defers: a person decides. Its deferred endpoint is then busy.
    const meta = JSON.parse((await real({ url: `${d.desk.origin}/.well-known/openid-credential-issuer`, method: "GET", headers: {}, body: null })).text) as { deferred_credential_endpoint: string };
    const sent = await d.send(async (req, inner) => (new URL(req.url).pathname === "/credential" ? { status: 202, text: JSON.stringify({ transaction_id: "a-transaction", interval: 10 }) } : inner(req)));
    expect(sent.decision.status).toBe("waiting");
    d.wire.on = async (req) => (req.url === meta.deferred_credential_endpoint ? (asked++, { status: 503, text: "", ...(retryAfter !== undefined ? { retryAfter } : {}) }) : real(req));
    d.clock.t += 10;
    const at = async (): Promise<number> => {
      const [r] = await d.wallet.receive.resume();
      return r!.status === "waiting" ? r!.notBeforeUnix - d.clock.t : Number.NaN;
    };
    expect([await at(), await at(), asked]).toEqual([0, 0, 2]);
    retryAfter = "300";
    expect([await at(), await at(), asked]).toEqual([300, 300, 3]);
  });

  test("the transport hands back the header when the answer has it, and nothing more of the answer's", async () => {
    const answered = (headers: Record<string, string>) => fetchTransport((async () => new Response("{}", { status: 503, headers })) as unknown as typeof fetch)({ url: "https://desk.practice.invalid/", method: "GET", headers: {}, body: null });
    expect(await answered({ "Retry-After": "120", "Set-Cookie": "a=b", Location: "https://elsewhere.invalid" })).toEqual({ status: 503, text: "{}", retryAfter: "120" });
    expect(await answered({})).toEqual({ status: 503, text: "{}" });
  });
});

describe("3: a keep of several records is all or nothing", () => {
  /** A sender no list names, its offer waiting for the person's keep choice, and a hold that fails at the second record. */
  async function aChoice(seed: string) {
    const w = await practiceWorld(seed);
    await receiveYes(w);
    const unlisted = await PracticeIssuer.create({ origin: "https://unlisted.practice.invalid", name: "A practice desk no list names", now: w.now });
    w.net.mount(unlisted.origin, unlisted.handler);
    await w.wallet.proof.set(unlisted.origin, "on", unlisted.name);
    const got = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-visit", "practice-yes"])));
    if (got.status !== "needs-keep-choice") throw new Error(got.status);
    return { w, pending: got.pending };
  }
  function failAt(w: World, nth: number): () => void {
    const { records } = coreOf(w.wallet) as unknown as { records: { hold(...a: unknown[]): Promise<string> } };
    const real = records.hold.bind(records);
    let n = 0;
    records.hold = async (...a) => {
      if (++n === nth) throw new Error("the store refused the write");
      return real(...a);
    };
    return () => void (records.hold = real);
  }

  test("a hold that fails part way keeps none of them and touches nothing held before; the choice stays open, and a keep tried again keeps them all, once", async () => {
    const { w, pending } = await aChoice("ks-w1-keep");
    const before = (await w.wallet.records.list()).map((e) => e.slot);
    const undo = failAt(w, 3);
    expect(await codeOf(w.wallet.receive.keep(pending))).toContain("the store refused the write");
    undo();
    expect((await w.wallet.records.list()).map((e) => e.slot)).toEqual(before);
    const kept = await w.wallet.receive.keep(pending);
    expect([kept.status, (await w.wallet.records.list()).length]).toEqual(["stored", before.length + pending.items.length]);
  });

  test("a record it already held before is not one of those taken back", async () => {
    const { w, pending } = await aChoice("ks-w1-keep-held");
    // The first record of the choice is held already, as one kept from an earlier handoff of the same record is.
    const first = pending.items[0]!;
    const slot = await coreOf(w.wallet).records.hold({ ...first.record, manifest: { ...first.record.manifest, keptUnlistedAtUnix: w.clock.t } }, first.local);
    const undo = failAt(w, 3);
    expect(await codeOf(w.wallet.receive.keep(pending))).toContain("the store refused the write");
    undo();
    expect(await w.wallet.records.get(slot)).not.toBeNull();
  });
});

describe("4: an own-word key is named before it is made", () => {
  const doorPosts = (d: Awaited<ReturnType<typeof practiceDoor>>): number => d.person.inspect.traffic().filter((r) => r.method === "POST" && new URL(r.url).pathname === "/door").length;
  const entries = async (w: Wallet) => (await storeOf(w).list("w.ho.")).length;

  test("a send whose entry will not go once its copies are claimed sends nothing, and what it made is cleared at the next resume", async () => {
    const d = await practiceDoor("ks-w1-word-entry");
    const before = await keysOf(d.wallet);
    const store = storeOf(d.wallet);
    const del = store.delete.bind(store);
    store.delete = async (name) => {
      if (name.startsWith("w.ho.")) throw new Error("the store refused the write");
      return del(name);
    };
    const view = await d.wallet.doors.open(await d.desk.request());
    const refused = await codeOf(d.wallet.doors.send(view, OWN_WORD));
    store.delete = del;
    expect([refused, doorPosts(d), d.desk.received.length]).toEqual(["Error: the store refused the write", 0, 0]);
    expect(await d.wallet.receive.resume()).toEqual([]);
    expect([(await keysOf(d.wallet)).filter((k) => !before.includes(k)), await entries(d.wallet)]).toEqual([[], 0]);
    // The same door asks again and is answered: the copies it claimed are still this door's.
    expect((await d.send()).status).toBe("sent");
  });

  test("the entry is gone before the transport has the request, so a send that left is never cleared by it, and its key stays", async () => {
    const d = await practiceDoor("ks-w1-word-left");
    const before = await keysOf(d.wallet);
    let during = -1;
    const sent = await d.send(async (req, inner) => {
      if (new URL(req.url).pathname === "/door") during = await entries(d.wallet);
      return inner(req);
    });
    expect([sent.status, during]).toEqual(["sent", 0]);
    const next = await d.person.reopen();
    await next.receive.resume();
    const bound = new Set((await next.records.list()).map((e) => e.local.boundKey));
    expect((await keysOf(next)).filter((k) => !before.includes(k) && !bound.has(k)).length).toBe(1);
  });

  test("a resume while the send is being made leaves its entry and its key alone", async () => {
    const d = await practiceDoor("ks-w1-word-live");
    const core = coreOf(d.wallet) as unknown as { claimCopies(...a: unknown[]): Promise<void> };
    const claim = core.claimCopies.bind(core);
    core.claimCopies = async (...a) => {
      await d.wallet.receive.resume();
      return claim(...a);
    };
    expect((await d.send()).status).toBe("sent");
  });
});

describe("5: a place's own key is named before it is made", () => {
  const PLACE = "https://place.practice.invalid";
  const make = (w: Wallet) => coreOf(w).relationships.ensure(PLACE).then((r) => coreOf(w).relationships.ensureKey(r));

  for (const hardwareSigning of [false, true]) {
    test(`an app stopped between the key and its relationship finds that very key the next time (${hardwareSigning ? "in the chip" : "sealed"})`, async () => {
      const h = await createHeadlessWallet({ practice: true, seed: `ks-w1-place-${hardwareSigning}`, now: () => 1_800_000_000, hardwareSigning });
      // Named first, then made; the relationship's second write, with the key in it, never lands.
      const { relationships } = coreOf(h.wallet) as unknown as { relationships: { save(r: { keyId: string | null }): Promise<unknown> } };
      const save = relationships.save.bind(relationships);
      relationships.save = async (r) => {
        if (r.keyId !== null) throw new Error("the app stopped here");
        return save(r);
      };
      expect(await codeOf(make(h.wallet))).toContain("the app stopped here");
      const left = await keysOf(h.wallet);
      expect(left.length).toBe(1);
      const next = await h.reopen();
      await next.unlock();
      expect((await make(next)).keyId).toBe(left[0]!);
      expect(await keysOf(next)).toEqual(left);
      expect((await make(next)).keyId).toBe(left[0]!);
    });
  }

  test("an app stopped between the seed and its key's entry leaves no seed alone once the place is used again", async () => {
    const h = await createHeadlessWallet({ practice: true, seed: "ks-w1-place-seed", now: () => 1_800_000_000 });
    stopAt(h.wallet, "w.k.");
    expect(await codeOf(make(h.wallet))).toContain("the app stopped here");
    const next = await h.reopen();
    await next.unlock();
    expect((await loneSeeds(next)).length).toBe(1);
    const r = await make(next);
    expect([await loneSeeds(next), (await keysOf(next)).length]).toEqual([[], 1]);
    await coreOf(next).keys.withSigner(r.keyId, async () => undefined); // the key opens
  });

  test("in the chip too: a key whose own entry was never written goes before another is made in its slot", async () => {
    const h = await createHeadlessWallet({ practice: true, seed: "ks-w1-place-chip-seed", now: () => 1_800_000_000, hardwareSigning: true });
    stopAt(h.wallet, "w.k.");
    expect(await codeOf(make(h.wallet))).toContain("the app stopped here");
    expect(h.inspect.chipKeys()).toBe(1);
    const next = await h.reopen();
    await next.unlock();
    await make(next);
    expect([h.inspect.chipKeys(), (await keysOf(next)).length]).toEqual([1, 1]);
  });

  test("a use that read the place before its key was made gets that key, and makes no other", async () => {
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-w1-place-stale", now: () => 1_800_000_000 });
    const early = await coreOf(wallet).relationships.ensure(PLACE);
    const made = await make(wallet);
    expect([(await coreOf(wallet).relationships.ensureKey(early)).keyId, await keysOf(wallet)]).toEqual([made.keyId, [made.keyId]]);
  });

  test("two uses of a place at once make one key, and both get it", async () => {
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-w1-place-twice", now: () => 1_800_000_000 });
    const r = await coreOf(wallet).relationships.ensure(PLACE);
    const [a, b] = await Promise.all([coreOf(wallet).relationships.ensureKey(r), coreOf(wallet).relationships.ensureKey(r)]);
    expect([a.keyId, await keysOf(wallet)]).toEqual([b.keyId, [a.keyId]]);
    await coreOf(wallet).keys.withSigner(a.keyId, async () => undefined);
  });

  test("a relationship whose key is made is stored as it was before this version", async () => {
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-w1-place-shape", now: () => 1_800_000_000 });
    await make(wallet);
    const [r] = await wallet.relationships.list();
    expect(Object.keys(r!).sort()).toEqual(["counterparty", "createdAtUnix", "id", "keyId", "label", "mailbox", "proof", "slot", "theirDid"]);
  });
});

describe("6: one record that does not open is set aside, and the others go on", () => {
  /** A person whose one record's content the device damaged. */
  async function damaged(seed: string, which: "w.c." | "w.d." = "w.c.") {
    const w = await practiceWorld(seed);
    await receiveYes(w);
    const all = await w.wallet.records.list();
    const slot = all.find((e) => e.artifact.kind === "kash-event")!.slot;
    const store = storeOf(w.wallet);
    const bytes = (await store.get(which + slot))!;
    await store.put(which + slot, bytes.map((b, i) => (i === bytes.length - 1 ? b ^ 1 : b)));
    return { w, slot, others: all.map((e) => e.slot).filter((s) => s !== slot) };
  }

  for (const which of ["w.c.", "w.d."] as const) {
    test(`${which === "w.c." ? "its content" : "its key"} damaged: the others list, answer, resume and export; it is named, its own read says so, and nothing removes it but the person`, async () => {
      const { w, slot, others } = await damaged(`ks-w1-damaged-${which}`, which);
      expect((await w.wallet.records.list()).map((e) => e.slot)).toEqual(others);
      expect(await w.wallet.records.unreadable()).toEqual([slot]);
      expect(await codeOf(w.wallet.records.get(slot))).toBe("VAULT_CORRUPT");
      const view = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-damaged")));
      expect((await w.wallet.present.yes(view)).status).toBe("sent");
      expect(await w.wallet.receive.resume()).toEqual([]);
      await w.wallet.records.sweep();
      const file = await w.wallet.exportAll({ passphrase: "a practice passphrase" });
      expect([file.report.ok, file.records, file.leftOut]).toEqual([true, others.length, [{ kind: "record", id: slot, reasons: ["VAULT_CORRUPT"] }]]);
      const next = await w.person.reopen();
      await next.unlock();
      expect(await next.records.unreadable()).toEqual([slot]);
      await next.records.remove(slot);
      expect([await next.records.unreadable(), (await next.records.list()).length]).toEqual([[], others.length]);
    });
  }

  test("a copy brought in again from a saved file stands beside it", async () => {
    const w = await practiceWorld("ks-w1-damaged-import");
    await receiveYes(w);
    const saved = await w.wallet.exportAll();
    const n = (await w.wallet.records.list()).length;
    const [e] = await w.wallet.records.list();
    await storeOf(w.wallet).put(`w.c.${e!.slot}`, new Uint8Array([1, 2, 3]));
    await w.wallet.importAll(saved.text);
    expect([(await w.wallet.records.list()).length, (await w.wallet.records.unreadable()).length]).toEqual([n, 1]);
  });

  test("while there is one, no key it might be bound to is cleared: a handoff's entry and a lapsed wait keep theirs, and go once the person removes it", async () => {
    const d = await practiceDoor("ks-w1-damaged-keys");
    const store = storeOf(d.wallet);
    // A decision waiting on a busy desk, its key named by its entry.
    const sent = await d.send(async (req, inner) => (new URL(req.url).pathname === "/credential" ? { status: 503, text: "" } : inner(req)));
    expect(sent.decision.status).toBe("waiting");
    const [entry] = await store.list("w.wd.");
    const keySlot = entry!.slice(5);
    expect(await coreOf(d.wallet).keys.atSlot(keySlot)).not.toBeNull();
    // Its copy could have been held just before the device damaged a record: no one can tell which record it is.
    const [r] = await d.wallet.records.list();
    await store.put(`w.c.${r!.slot}`, new Uint8Array([1, 2, 3]));
    d.clock.t += WAIT_LIMIT_SEC;
    const first = await d.wallet.receive.resume().catch((e) => e.code);
    expect([first, await coreOf(d.wallet).keys.atSlot(keySlot) !== null, (await store.list("w.wd.")).length]).toEqual([[], true, 1]);
    // Within its days it is asked still, and a desk that ends it does not take the key either.
    d.clock.t -= WAIT_LIMIT_SEC / 2;
    d.wire.on = async (req) => (new URL(req.url).pathname === "/credential" ? { status: 400, text: "{}" } : d.net.transport(req));
    expect((await d.wallet.receive.resume()).map((x) => x.status)).toEqual(["waiting"]);
    expect([await coreOf(d.wallet).keys.atSlot(keySlot) !== null, (await store.list("w.wd.")).length]).toEqual([true, 1]);
    d.clock.t += WAIT_LIMIT_SEC / 2;
    await d.wallet.records.remove(r!.slot);
    expect((await d.wallet.receive.resume()).map((x) => (x.status === "ended" ? x.reason : x.status))).toEqual(["no-answer"]);
    expect([await coreOf(d.wallet).keys.atSlot(keySlot), await store.list("w.wd.")]).toEqual([null, []]);
  });

  test("while there is one, what an earlier run's handoff left is not cleared; it is once the person removes the record", async () => {
    const w = await practiceWorld("ks-w1-damaged-handoff");
    await receiveYes(w);
    const { beginHandoff } = await import("../src/handoff");
    const begun = await beginHandoff(coreOf(w.wallet), w.issuer.origin, 1);
    const key = await coreOf(w.wallet).keys.create("copy", { slot: begun.keySlots[0]! });
    const next = await w.person.reopen();
    const [r] = await next.records.list();
    await storeOf(next).put(`w.c.${r!.slot}`, new Uint8Array([1, 2, 3]));
    expect(await next.receive.resume()).toEqual([]);
    expect(await keysOf(next)).toContain(key.keyId);
    await next.records.remove(r!.slot);
    await next.receive.resume();
    expect([(await keysOf(next)).includes(key.keyId), (await storeOf(next).list("w.ho.")).length]).toEqual([false, 0]);
  });

  test("a wallet that is locked, or closed, is refused in those words, and nothing is set aside", async () => {
    const { w } = await damaged("ks-w1-damaged-locked");
    w.wallet.lock();
    expect([await codeOf(w.wallet.records.list()), await codeOf(w.wallet.records.unreadable())]).toEqual(["LOCKED", "LOCKED"]);
    await w.wallet.unlock();
    await w.wallet.close();
    expect(await codeOf(w.wallet.records.list())).toBe("CLOSED");
  });

  test("a store that fails to answer is no damaged record: the list fails as the store did", async () => {
    const { w } = await damaged("ks-w1-damaged-store");
    const store = storeOf(w.wallet);
    store.get = async () => {
      throw new Error("the store did not answer");
    };
    expect(await codeOf(w.wallet.records.list())).toContain("the store did not answer");
  });
});

