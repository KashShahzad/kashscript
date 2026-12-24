/**
 * TM-29y (ADR-0049): the wallet's five, from TM-29x's fresh read, and what was found on the way.
 *
 * The read's four `NEXT:` tests are turned on where the read wrote them (`tm-29x-read.test.ts`). The tests here are the
 * block's new ones: each hole is closed from a test committed failing before its fix, and each new guard has a test
 * that fails when the guard is switched off.
 */

import { describe, expect, test } from "bun:test";
import type { PresentationLogEntry } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { decodeJws, didOfJwk } from "@kashscript/attest/sd-jwt";
import { ecdsaRawToDer } from "@kashscript/identity-core";
import { DECISION_VCT } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { openAead } from "../src/crypto/aead";
import { base64UrlToBytes, buf, bytesToBase64Url } from "../src/crypto/bytes";
import { ERROR_MESSAGES, isWalletError, WalletError } from "../src/errors";
import { createExpoWallet, type NativeRootModule } from "../src/expo";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeLocks, PracticeNetwork, PracticePublisher, PRACTICE_T0, type Handler } from "../src/headless";
import { MemoryStore } from "../src/adapters/memory-store";
import { holdForTheProcess } from "../src/adapters/store-hold";
import { newAgreementKeyPair, softwareRoot } from "../src/adapters/software-root";
import { systemRandom, type BlobStore, type HardwareRoot, type HttpRequest, type HttpResponse, type WalletPlatform } from "../src/platform";
import { Vault } from "../src/vault";
import { openWallet, type Wallet } from "../src/index";
import { createWebWallet, memoryWebBackend, STORE_LOCK, type WebBackend } from "../src/web";
import { acceptAndHold, hostBooking, practiceWorld, receiveYes } from "./helpers";

const PASSPHRASE = "a practice passphrase";
const DAY = 86_400;
const PLACE = "https://portal.practice.invalid";
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

/** A refusal's code, or null when the call went through. */
const codeOf = (p: Promise<unknown>): Promise<string | null> => p.then(() => null, (e: unknown) => (e as { code?: string }).code ?? String(e));

/** Every key the wallet holds, by its identifier. */
const keyIdsOf = async (wallet: unknown): Promise<readonly string[]> =>
  (await (wallet as { core: { keys: { list(): Promise<readonly { keyId: string }[]> } } }).core.keys.list()).map((k) => k.keyId);

/** One endpoint of a host answered otherwise; the rest as the host answers. */
const onPath = (handler: Handler, method: "GET" | "POST", path: string, answer: (res: HttpResponse, req: HttpRequest) => HttpResponse | Promise<HttpResponse>): Handler => async (req) => {
  if (req.method !== method || new URL(req.url).pathname !== path) return handler(req);
  return answer(await handler(req), req);
};

/** A guest holding a booking a host countersigned, and review desks that read it (TM-29w's and TM-29x's reads' world). */
async function guestWorld() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });
  const desk = async (origin: string, name: string): Promise<PracticeDesk> => {
    const d = await PracticeDesk.create({ origin, name, now });
    d.trustLists = [hosts];
    await d.publish(bookingReviewAboutRule({ author: d.did }, { dates: DATES }));
    net.mount(d.origin, d.handler);
    return d;
  };
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29y-guest-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  /** Every name in the store that holds a waiting decision. */
  const waiting = () => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."));
  return { clock, now, net, guest, wallet: guest.wallet, desk, listDesks, waiting };
}

/** A stand-in for the phone's native module (as `adapters.test.ts` has one), naming every call that reaches its store. */
function aPhone() {
  let pair: CryptoKeyPair | null = null;
  const blobs = new Map<string, string>();
  const signing = new Map<string, CryptoKeyPair>();
  const calls: string[] = [];
  const native: NativeRootModule = {
    isAvailable: async () => ({ available: true, reason: null }),
    create: async () => {
      calls.push("create");
      if (pair !== null) throw new Error("E_EXISTS");
      pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
      return bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    },
    publicKey: async () => {
      calls.push("publicKey");
      return pair === null ? null : bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    },
    where: async () => (pair === null ? null : "strongbox"),
    agree: async (_alias, peer) => {
      calls.push("agree");
      const p = await crypto.subtle.importKey("raw", buf(base64UrlToBytes(peer)), { name: "ECDH", namedCurve: "P-256" }, false, []);
      return bytesToBase64Url(new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: p }, pair!.privateKey, 256)));
    },
    remove: async () => {
      const had = pair !== null;
      pair = null;
      return had;
    },
    blobPut: async (name, b64) => {
      calls.push(`put ${name}`);
      blobs.set(name, b64);
    },
    blobGet: async (name) => {
      calls.push(`get ${name}`);
      return blobs.get(name) ?? null;
    },
    blobDelete: async (name) => {
      calls.push(`delete ${name}`);
      blobs.delete(name);
    },
    blobList: async (prefix) => {
      calls.push(`list ${prefix}`);
      return [...blobs.keys()].filter((n) => n.startsWith(prefix));
    },
    createSigningKey: async (alias) => {
      const k = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
      signing.set(alias, k);
      return { publicKey: bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey))), where: "strongbox" };
    },
    signWithKey: async (alias, message) => {
      const k = signing.get(alias);
      if (k === undefined) throw new Error("E_NO_KEY");
      const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, buf(base64UrlToBytes(message))));
      return bytesToBase64Url(ecdsaRawToDer(raw));
    },
    removeSigningKey: async (alias) => signing.delete(alias),
  };
  return { native, blobs, calls };
}

/** A web backend over a memory store whose writes can be held at the store, to see what waits for them. */
function aHeldBackend() {
  const inner = memoryWebBackend();
  let gate: { reached: () => void; opened: Promise<void> } | null = null;
  const store: BlobStore = {
    get: (n) => inner.store.get(n),
    list: (p) => inner.store.list(p),
    delete: (n) => inner.store.delete(n),
    put: async (n, b) => {
      if (gate !== null) {
        const g = gate;
        gate = null;
        g.reached();
        await g.opened;
      }
      return inner.store.put(n, b);
    },
  };
  const backend: WebBackend = { getRoot: inner.getRoot, putRoot: inner.putRoot, store, lockName: inner.lockName! };
  /** The next write waits at the store until `open` is called; `reached` settles once it is waiting there. */
  const holdNextWrite = () => {
    let reached!: () => void;
    let open!: () => void;
    const atStore = new Promise<void>((r) => {
      reached = r;
    });
    const opened = new Promise<void>((r) => {
      open = r;
    });
    gate = { reached, opened };
    return { atStore, open };
  };
  return { backend, holdNextWrite };
}

const settledYet = async (p: Promise<unknown>): Promise<boolean> => {
  let done = false;
  void p.then(
    () => {
      done = true;
    },
    () => {
      done = true;
    },
  );
  for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 1));
  return done;
};

/** The holder key an SD-JWT presentation shows: its `cnf`, by its `did:kash`. */
function holderKeyOf(presentation: string): string | null {
  const cnf = (decodeJws(presentation.split("~")[0]!)?.payload as { cnf?: { jwk?: unknown } } | undefined)?.cnf;
  return cnf?.jwk === undefined ? null : didOfJwk(cnf.jwk as never);
}

/** The holder's own log, reached as the wallet's own code reaches it. */
const coreLogOf = (wallet: unknown) => (wallet as { core: { log: { append(...entries: readonly PresentationLogEntry[]): Promise<void> } } }).core.log;

/** The log refuses its next append, once: as a store that is full refuses a write, or an app stopped there leaves it unwritten. */
function refuseTheNextLine(wallet: unknown): void {
  const log = coreLogOf(wallet);
  const real = log.append.bind(log);
  log.append = async () => {
    log.append = real;
    throw new WalletError("VAULT_CORRUPT", "the store refused the write");
  };
}

describe("TM-29y · found on the way: an import logs before it holds (ADR-0049 §7)", () => {
  test("an import whose log merge the device refuses holds nothing, so no copy is held there marked with no line saying whose it is; brought in again it keeps the copy shown to Y as Y's, and a third device, from this one's export, never shows that copy to anyone else", async () => {
    const w = await practiceWorld(`tm-29y-import-${Math.random()}`);
    await receiveYes(w);
    // One copy is shown to Y, the practice insurer: the holder's log says so.
    await w.wallet.present.yes(await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-l1"))));
    const toY = holderKeyOf(w.verifier.received[0]!.presentation)!;
    const { text } = await w.wallet.exportAll({ passphrase: PASSPHRASE });

    const device = async (name: string) => (await createHeadlessWallet({ practice: true, seed: `tm-29y-${name}-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [w.publisher.did] })).wallet;
    const second = await device("second");
    refuseTheNextLine(second);
    const refused = await second.importAll(text, { passphrase: PASSPHRASE }).catch((e: unknown) => e);
    expect({ refused: isWalletError(refused, "VAULT_CORRUPT"), held: (await second.records.list()).length, lines: (await second.log.list()).length }).toEqual({ refused: true, held: 0, lines: 0 });

    // Brought in again, the import keeps the copy as Y's: the log says so, and the mark follows it.
    await second.importAll(text, { passphrase: PASSPHRASE });
    const there = (await second.records.list()).find((e) => e.local.boundKey === toY);
    expect(there?.local.assignedVerifier).toBe(w.verifier.did);

    // This device's export, brought into a third: the other verifier asks until no copy is left for it.
    const third = await device("third");
    await third.importAll((await second.exportAll({ passphrase: PASSPHRASE })).text, { passphrase: PASSPHRASE });
    for (let i = 0; i < 6; i++) {
      const view = await third.present.open(await w.other.request(w.other.ask(`ask:practice-x${i}`))).catch(() => null);
      if (view !== null) await third.present.yes(view).catch(() => null);
    }
    const toX = w.other.received.map((r) => holderKeyOf(r.presentation));
    expect({ answered: toX.length > 0, yKeyToX: toX.includes(toY) }).toEqual({ answered: true, yKeyToX: false });
  }, 30_000);
});

describe("TM-29y · found on the way: a write the lock lands in is sealed under the vault's key, never a wiped one", () => {
  test("lock() while a write waits on the random source (an async one: the headless mode's, or a platform's own) never seals that write under the wiped key: the value is sealed under the vault's key, so it opens under no other and reads back once unlocked", async () => {
    const store = new MemoryStore();
    const root = await softwareRoot(await newAgreementKeyPair(), { strength: "practice", where: "memory", unlock: "none", weaker: true, text: "Practice keys." });
    let gate: Promise<void> | null = null;
    const random = async (n: number): Promise<Uint8Array> => {
      if (gate !== null) await gate;
      return crypto.getRandomValues(new Uint8Array(n));
    };
    const vault = await Vault.create(store, root, random, "Unlock your records");
    let release!: () => void;
    gate = new Promise<void>((r) => {
      release = r;
    });
    const writing = vault.put("w.log", { a: "line" });
    await settledYet(writing);
    vault.lock();
    gate = null;
    release();
    await writing;
    const sealed = (await store.get("w.log"))!;
    const underWiped = await openAead(new Uint8Array(32), sealed, "w.log");
    await vault.unlock();
    expect({ underWiped: underWiped !== null, readBack: await vault.get("w.log") }).toEqual({ underWiped: false, readBack: { a: "line" } });
  });
});

describe("TM-29y · a door's decision is logged before it is held (step 1, ADR-0049 §2)", () => {
  test("a keep whose line was logged and whose hold then failed (the store refused the record's write) leaves the choice open; kept again, the copy is held, and the log says once, not twice, whose it is", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const key = sent.decision.pending.copyKeys[0]!;
    const records = (w.wallet as unknown as { core: { records: { hold(...a: unknown[]): Promise<string> } } }).core.records;
    const holding = records.hold.bind(records);
    records.hold = async () => {
      records.hold = holding;
      throw new Error("the store refused the write");
    };
    const failed = await w.wallet.receive.keep(sent.decision.pending).then(() => null, (e: unknown) => (e as Error).message);
    const linesOnKey = async () => (await w.wallet.log.list()).filter((e) => e.kind === "presentation" && e.relationship === key).length;
    const afterFailed = { held: (await w.wallet.records.list()).some((e) => e.local.boundKey === key), lines: await linesOnKey() };
    const kept = await w.wallet.receive.keep(sent.decision.pending);
    expect({ failed, afterFailed, kept: kept.status, held: (await w.wallet.records.list()).some((e) => e.local.boundKey === key), lines: await linesOnKey() }).toEqual({
      failed: "the store refused the write",
      afterFailed: { held: false, lines: 1 },
      kept: "stored",
      held: true,
      lines: 1,
    });
  });
});

describe("TM-29y · one run in a process, and a way to close a wallet (step 2, ADR-0049 §3)", () => {
  test("on a phone, a second wallet over a store this process holds is refused at once (OPEN_ALREADY, in its words) before it reads anything; another phone's store opens beside it; and once the first is closed, the wallet is made again over its store and reads what the first wrote", async () => {
    const one = aPhone();
    const two = aPhone();
    const first = await createExpoWallet({ native: one.native, transport: null });
    await first.proof.set(PLACE, "on");
    const before = one.calls.length;
    const err = await createExpoWallet({ native: one.native, transport: null }).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, words: (err as Error).message, touched: one.calls.slice(before) }).toEqual({ code: "OPEN_ALREADY", words: ERROR_MESSAGES.OPEN_ALREADY, touched: [] });
    const beside = await createExpoWallet({ native: two.native, transport: null });
    expect(beside.unlocked).toBe(true);
    await first.close();
    const again = await createExpoWallet({ native: one.native, transport: null });
    await again.unlock();
    expect(await again.proof.get(PLACE)).toBe("on");
    await again.close();
    await beside.close();
  });

  test("a process hold is given back once: its give-back called again, after another wallet holds the store, leaves that wallet's hold (a wallet calls it once, since close() runs once; this is the hold's own wall)", async () => {
    const store = { aStore: "of its own" };
    const hold = holdForTheProcess(store);
    const first = await hold();
    first!();
    const second = await hold();
    first!();
    expect(await codeOf(hold())).toBe("OPEN_ALREADY");
    second!();
    const third = await hold();
    third!();
  });

  test("a closed wallet reads and writes nothing more: every call is refused in CLOSED's words, it does not unlock again, its key is gone from memory, the store is as it was, and closing it again does nothing", async () => {
    const h = await createHeadlessWallet({ practice: true, seed: `tm-29y-closed-${Math.random()}`, now: () => PRACTICE_T0, transport: null });
    await h.wallet.proof.set(PLACE, "on");
    const store = h.inspect.snapshot();
    await h.wallet.close();
    expect({
      set: await codeOf(h.wallet.proof.set(PLACE, "off")),
      get: await codeOf(h.wallet.proof.get(PLACE)),
      records: await codeOf(h.wallet.records.list()),
      log: await codeOf(h.wallet.log.list()),
      resume: await codeOf(h.wallet.receive.resume()),
      exportAll: await codeOf(h.wallet.exportAll()),
      unlock: await codeOf(h.wallet.unlock()),
    }).toEqual({ set: "CLOSED", get: "CLOSED", records: "CLOSED", log: "CLOSED", resume: "CLOSED", exportAll: "CLOSED", unlock: "CLOSED" });
    expect({ unlocked: h.wallet.unlocked, store: h.inspect.snapshot() === store, words: ((await h.wallet.unlock().catch((e: unknown) => e)) as Error).message }).toEqual({ unlocked: false, store: true, words: ERROR_MESSAGES.CLOSED });
    // Closing it again is the first close, its very promise: nothing of it runs twice.
    expect(h.wallet.close()).toBe(h.wallet.close());
    await h.wallet.close();
  });

  test("a wallet closed while its unlock waits on the person (the root's prompt) keeps no key: when the prompt answers, the unlock is refused (CLOSED), and the wallet stays locked", async () => {
    const base = await softwareRoot(await newAgreementKeyPair(), { strength: "practice", where: "memory", unlock: "none", weaker: true, text: "Practice keys." });
    let gate: Promise<void> | null = null;
    const root: HardwareRoot = {
      info: () => base.info(),
      publicKey: () => base.publicKey(),
      agree: async (peer, prompt) => {
        if (gate !== null) await gate;
        return base.agree(peer, prompt);
      },
    };
    const platform: WalletPlatform = { roots: { open: async () => root, create: async () => root }, store: new MemoryStore(), random: async (n) => crypto.getRandomValues(new Uint8Array(n)), now: () => PRACTICE_T0, transport: null };
    const wallet = await openWallet(platform);
    await wallet.proof.set(PLACE, "on");
    wallet.lock();
    let release!: () => void;
    gate = new Promise<void>((r) => {
      release = r;
    });
    const unlocking = wallet.unlock();
    const closing = wallet.close();
    release();
    expect({ unlock: await codeOf(unlocking), unlocked: wallet.unlocked }).toEqual({ unlock: "CLOSED", unlocked: false });
    await closing;
  });

  test("a closed vault never asks the person: an unlock after close is refused (CLOSED) before the root is asked, even over a store that still answers (a wallet's own store refuses first, so this is the vault's own wall)", async () => {
    const base = await softwareRoot(await newAgreementKeyPair(), { strength: "practice", where: "memory", unlock: "none", weaker: true, text: "Practice keys." });
    let asked = 0;
    const root: HardwareRoot = {
      info: () => base.info(),
      publicKey: () => base.publicKey(),
      agree: async (peer, prompt) => {
        asked += 1;
        return base.agree(peer, prompt);
      },
    };
    const store = new MemoryStore();
    await Vault.create(store, root, systemRandom, "Unlock your records");
    const vault = await Vault.open(store, root, systemRandom, "Unlock your records");
    vault.close();
    const before = asked;
    expect({ unlock: await codeOf(vault.unlock()), asked: asked - before, unlocked: vault.unlocked }).toEqual({ unlock: "CLOSED", asked: 0, unlocked: false });
  });

  test("close() waits for a write already begun, and only then gives the store back: until then the same page is still refused (OPEN_ALREADY); after it, the same page opens its wallet again with no reload, and reads that write", async () => {
    const browser = new PracticeLocks();
    const page = browser.tab();
    const { backend, holdNextWrite } = aHeldBackend();
    const wallet = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: page });
    await wallet.proof.set(PLACE, "off");
    const held = holdNextWrite();
    const writing = wallet.proof.set(PLACE, "on");
    await held.atStore;
    const closing = wallet.close();
    expect(await settledYet(closing)).toBe(false);
    expect(await codeOf(createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: page }))).toBe("OPEN_ALREADY");
    held.open();
    await writing;
    await closing;
    expect(browser.heldNames()).toEqual([]);
    const again = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: page });
    await again.unlock();
    expect(await again.proof.get(PLACE)).toBe("on");
  });

  test("on the web, once the first tab's wallet is closed, a second tab opens over the store, with the first tab still open", async () => {
    const browser = new PracticeLocks();
    const backend = memoryWebBackend();
    const first = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: browser.tab() });
    await first.proof.set(PLACE, "on");
    const second = browser.tab();
    expect(await codeOf(createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: second }))).toBe("OPEN_ELSEWHERE");
    await first.close();
    const opened = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: second });
    await opened.unlock();
    expect(await opened.proof.get(PLACE)).toBe("on");
  });

  test("the headless reopen() closes the run before it: the wallet it replaces refuses every call (CLOSED), and the new one reads what the old one kept", async () => {
    const h = await createHeadlessWallet({ practice: true, seed: `tm-29y-reopen-${Math.random()}`, now: () => PRACTICE_T0, transport: null });
    await h.wallet.proof.set(PLACE, "on");
    const again = await h.reopen();
    expect({ old: await codeOf(h.wallet.proof.get(PLACE)), again: await again.proof.get(PLACE) }).toEqual({ old: "CLOSED", again: "on" });
  });

  test("a door's send in flight when its wallet closes writes nothing after: the desk's late answer is refused at the send's next touch of the store (CLOSED), and the next run's resume clears what it left, the entry and its key", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    let reached!: () => void;
    const out = new Promise<void>((r) => {
      reached = r;
    });
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/credential", async (res) => {
      reached();
      await gate;
      return res;
    }));
    const view = await w.wallet.doors.open(await desk.request());
    const before = await keyIdsOf(w.wallet);
    const sending = w.wallet.doors.send(view);
    await out;
    // The app is closed while the credential request is out, and opened again.
    const again = await w.guest.reopen();
    const store = w.guest.inspect.snapshot();
    release();
    expect(await codeOf(sending)).toBe("CLOSED");
    expect(w.guest.inspect.snapshot()).toBe(store);
    expect((await again.receive.resume()).map((r) => (r.status === "ended" ? r.reason : r.status))).toEqual(["not-arrived"]);
    expect({ left: (await keyIdsOf(again)).filter((k) => !before.includes(k)), waiting: w.waiting() }).toEqual({ left: [], waiting: [] });
  });
});

describe("TM-29y · one lock name for an origin (step 3, ADR-0049 §4)", () => {
  /** Each lock some tab holds now, as `mode name`, sorted. */
  const locksOf = (browser: PracticeLocks) => browser.heldLocks().map((l) => `${l.mode} ${l.name}`).sort();
  /** A backend over a store of its own that names no lock: held under the origin's one name. */
  const unnamed = (): WebBackend => {
    const m = memoryWebBackend();
    return { getRoot: m.getRoot, putRoot: m.putRoot, store: m.store };
  };
  const open = (backend: WebBackend, locks: ReturnType<PracticeLocks["tab"]>) => createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks });

  test("two backends that each name their own lock open beside each other in two tabs, each holding the origin's one name shared and its own exclusive; a backend that names no lock is refused beside them (OPEN_ELSEWHERE), holding nothing, and opens once both are closed, after which a named one is refused beside it", async () => {
    const browser = new PracticeLocks();
    const a = memoryWebBackend();
    const b = memoryWebBackend();
    const wa = await open(a, browser.tab());
    const wb = await open(b, browser.tab());
    const both = [`exclusive ${a.lockName!}`, `exclusive ${b.lockName!}`, `shared ${STORE_LOCK}`, `shared ${STORE_LOCK}`].sort();
    expect(locksOf(browser)).toEqual(both);
    const tab = browser.tab();
    const none = unnamed();
    expect({ code: await codeOf(open(none, tab)), held: locksOf(browser) }).toEqual({ code: "OPEN_ELSEWHERE", held: both });
    await wa.close();
    await wb.close();
    expect(locksOf(browser)).toEqual([]);
    const opened = await open(none, tab);
    expect({ unlocked: opened.unlocked, held: locksOf(browser) }).toEqual({ unlocked: true, held: [`exclusive ${STORE_LOCK}`] });
    expect({ code: await codeOf(open(memoryWebBackend(), browser.tab())), held: locksOf(browser) }).toEqual({ code: "OPEN_ELSEWHERE", held: [`exclusive ${STORE_LOCK}`] });
  });

  test("a second request refused gives the first back: a backend naming the lock another tab holds is refused (OPEN_ELSEWHERE) and keeps none of the origin's name, so once that tab's wallet is closed nothing is held and a backend that names no lock opens over the store", async () => {
    const browser = new PracticeLocks();
    const named = memoryWebBackend();
    const first = await open(named, browser.tab());
    await first.proof.set(PLACE, "on");
    const copyOf: WebBackend = { getRoot: named.getRoot, putRoot: named.putRoot, store: named.store, lockName: named.lockName! };
    expect({ code: await codeOf(open(copyOf, browser.tab())), held: locksOf(browser) }).toEqual({ code: "OPEN_ELSEWHERE", held: [`exclusive ${named.lockName!}`, `shared ${STORE_LOCK}`].sort() });
    await first.close();
    expect(locksOf(browser)).toEqual([]);
    const over = await open({ getRoot: named.getRoot, putRoot: named.putRoot, store: named.store }, browser.tab());
    await over.unlock();
    expect(await over.proof.get(PLACE)).toBe("on");
  });

  test("a page that holds two stores under their own names holds the origin's name shared twice, so a backend that names no lock is refused in that page in the page's own words (OPEN_ALREADY) until both are closed, and then opens there", async () => {
    const browser = new PracticeLocks();
    const page = browser.tab();
    const wa = await open(memoryWebBackend(), page);
    const wb = await open(memoryWebBackend(), page);
    const codes = [await codeOf(open(unnamed(), page))];
    await wa.close();
    codes.push(await codeOf(open(unnamed(), page)));
    await wb.close();
    codes.push(await codeOf(open(unnamed(), page)));
    expect({ codes, held: locksOf(browser) }).toEqual({ codes: ["OPEN_ALREADY", "OPEN_ALREADY", null], held: [`exclusive ${STORE_LOCK}`] });
  });
});

/** A door's rule that reads the person's own declaration and nothing else (as TM-29x's read has it). */
const readsAWord = (author: string) =>
  bookingReviewRule(
    { author },
    {
      dates: DATES,
      id: `${author}/rule/a-declaration`,
      title: "Declare it",
      purpose: "A door that reads the person's own declaration, and nothing else.",
      criteria: [
        {
          id: "declaration",
          subject: "person",
          label: "The person's declaration",
          purpose: "The person declares it, in their own word, under a key made for this door alone.",
          answer: { by: "own-word", statement: "This is my own declaration.", fields: { declared: "boolean" } },
          condition: { feel: "declared = true", types: {} },
        },
      ],
    },
  );

describe("TM-29y · no key that nothing names: the own-word key of a send refused before it leaves (step 4 A, ADR-0049 §5)", () => {
  /** A guest at a door that reads only their own word, its `/door` answered by `answer`. */
  async function aWordAtADoor(answer?: (res: HttpResponse, req: HttpRequest) => HttpResponse | Promise<HttpResponse>) {
    const w = await guestWorld();
    const d = await PracticeDesk.create({ origin: "https://word.practice.invalid", name: "A practice door that reads a declaration", now: w.now });
    await d.publish(readsAWord(d.did));
    w.net.mount(d.origin, answer === undefined ? d.handler : onPath(d.handler, "POST", "/door", answer));
    const view = await w.wallet.doors.open(await d.request());
    const before = await keyIdsOf(w.wallet);
    const send = async () => {
      const err = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } }).then(() => null, (e: unknown) => e);
      return { err, made: (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k)) };
    };
    return { w, d, send };
  }
  const doorPosts = (w: Awaited<ReturnType<typeof guestWorld>>) => w.guest.inspect.traffic().filter((r) => r.method === "POST" && new URL(r.url).pathname === "/door").length;

  test("a send whose claim is refused before it leaves (claimCopies refusing, as when another send took a copy meanwhile) removes the key made for the person's own word, and sends nothing", async () => {
    const { w, send } = await aWordAtADoor();
    const core = (w.wallet as unknown as { core: { claimCopies: (...a: unknown[]) => Promise<void> } }).core;
    const real = core.claimCopies.bind(core);
    core.claimCopies = async () => {
      core.claimCopies = real;
      throw new WalletError("NOT_ANSWERABLE", "a copy this answer carries was just shown to someone else");
    };
    const r = await send();
    expect({ code: (r.err as { code?: string }).code, made: r.made, posted: doorPosts(w) }).toEqual({ code: "NOT_ANSWERABLE", made: [], posted: 0 });
  });

  test("a send that left and whose answer was lost on the way back (SEND_UNCONFIRMED) keeps the key made for the person's own word: the request reached the door, which holds that key", async () => {
    const { w, d, send } = await aWordAtADoor(() => {
      throw new Error("the connection was lost on the way back");
    });
    const r = await send();
    expect({ code: (r.err as { code?: string }).code, made: r.made.length, reached: d.received.length, posted: doorPosts(w) }).toEqual({ code: "SEND_UNCONFIRMED", made: 1, reached: 1, posted: 1 });
  });

  test("a send the door answered is sent, and keeps its own-word key: the one key it made that no held record is bound to (the door's decision, kept on the yes, brings a copy key of its own)", async () => {
    const { w, d, send } = await aWordAtADoor();
    // The door on the person's list, so its decision is held on the yes, bound to its own copy key.
    await w.listDesks(d);
    const r = await send();
    const bound = new Set((await w.wallet.records.list()).flatMap((e) => (e.local.boundKey === null ? [] : [e.local.boundKey])));
    expect({ err: r.err, ownWord: r.made.filter((k) => !bound.has(k)).length, reached: d.received.length, posted: doorPosts(w) }).toEqual({ err: null, ownWord: 1, reached: 1, posted: 1 });
  });

  test("a removal that fails leaves the key, never sent and still named by the send's entry (since KS-W1), and what is thrown is the send's own refusal, never the removal's", async () => {
    const w = await guestWorld();
    const d = await PracticeDesk.create({ origin: "https://word.practice.invalid", name: "A practice door that reads a declaration", now: w.now });
    await d.publish(readsAWord(d.did));
    const view = await w.wallet.doors.open(await d.request());
    const core = (w.wallet as unknown as { core: { transport: unknown; keys: { removeSlot(slot: string): Promise<void> } } }).core;
    core.transport = null; // offline from here: the send is refused before it leaves
    const removing = core.keys.removeSlot.bind(core.keys);
    let tried = 0;
    core.keys.removeSlot = async () => {
      tried += 1;
      throw new Error("the store refused the write");
    };
    const before = await keyIdsOf(w.wallet);
    const err = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } }).catch((e: unknown) => e);
    core.keys.removeSlot = removing;
    const made = async () => (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k)).length;
    expect({ code: (err as { code?: string }).code, tried, made: await made(), posted: doorPosts(w) }).toEqual({ code: "OFFLINE", tried: 1, made: 1, posted: 0 });
    expect({ resumed: await w.wallet.receive.resume(), made: await made() }).toEqual({ resumed: [], made: 0 });
  });
});

describe("TM-29y · no key that nothing names: a handoff's copy keys, named in an entry before they are made (step 4 B, ADR-0049 §5)", () => {
  /** Every copy key the wallet holds (the place's own key is named by its relationship, and is not one). */
  const copyKeysOf = async (wallet: unknown): Promise<readonly string[]> =>
    (await (wallet as { core: { keys: { list(): Promise<readonly { keyId: string; purpose: string }[]> } } }).core.keys.list()).filter((k) => k.purpose === "copy").map((k) => k.keyId);
  /** Every name in the store that holds a handoff's entry. */
  const handoffs = (person: { inspect: { blobs(): ReadonlyMap<string, Uint8Array> } }) => [...person.inspect.blobs().keys()].filter((n) => n.startsWith("w.ho."));
  /** The practice world, and a sender no pinned list names, both with the switch on. */
  async function aHandoffWorld() {
    const w = await practiceWorld(`tm-29y-handoff-${Math.random()}`);
    const unlisted = await PracticeIssuer.create({ origin: "https://unlisted.practice.invalid", name: "A practice desk no list names", now: w.now });
    w.net.mount(unlisted.origin, unlisted.handler);
    await w.wallet.proof.set(w.issuer.origin, "on", w.issuer.name);
    await w.wallet.proof.set(unlisted.origin, "on", unlisted.name);
    return { w, unlisted };
  }
  /** Keys bound to a held copy that the wallet no longer holds: none, ever. */
  const boundButGone = async (wallet: Wallet) => {
    const keys = new Set(await keyIdsOf(wallet));
    return (await wallet.records.list()).flatMap((e) => (e.local.boundKey !== null && !keys.has(e.local.boundKey) ? [e.local.boundKey] : []));
  };

  test("a handoff stopped while its credential request is out (the app closed) leaves no copy key once the app is opened again and resumed, and resume says nothing of it", async () => {
    const { w } = await aHandoffWorld();
    let reached!: () => void;
    const out = new Promise<void>((r) => {
      reached = r;
    });
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    w.net.mount(w.issuer.origin, onPath(w.issuer.handler, "POST", "/credential", async (res) => {
      reached();
      await gate;
      return res;
    }));
    const accepting = w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    await out;
    const made = await copyKeysOf(w.wallet);
    const again = await w.person.reopen();
    release();
    expect(await codeOf(accepting)).toBe("CLOSED");
    const resumed = await again.receive.resume();
    expect({ made: made.length, left: await copyKeysOf(again), entries: handoffs(w.person), resumed, held: (await again.records.list()).length }).toEqual({ made: 5, left: [], entries: [], resumed: [], held: 0 });
  });

  test("an unlisted sender's keep choice open when the app closed leaves no copy key after the next resume, and resume says nothing of it", async () => {
    const { w, unlisted } = await aHandoffWorld();
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-yes"])));
    expect(r.status).toBe("needs-keep-choice");
    const made = await copyKeysOf(w.wallet);
    const again = await w.person.reopen();
    const resumed = await again.receive.resume();
    expect({ made: made.length, left: await copyKeysOf(again), entries: handoffs(w.person), resumed }).toEqual({ made: 5, left: [], entries: [], resumed: [] });
  });

  test("an export while a handoff's keep choice is open carries none of its keys; once the copies are kept, an export carries them", async () => {
    const { w, unlisted } = await aHandoffWorld();
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-yes"])));
    if (r.status !== "needs-keep-choice") throw new Error(r.status);
    const made = await copyKeysOf(w.wallet);
    const restoredFrom = async (text: string) => {
      const elsewhere = await createHeadlessWallet({ practice: true, seed: `tm-29y-elsewhere-${Math.random()}`, now: w.now, transport: null });
      await elsewhere.wallet.importAll(text, { passphrase: PASSPHRASE });
      const there = new Set(await keyIdsOf(elsewhere.wallet));
      return made.filter((k) => there.has(k)).length;
    };
    const whileOpen = await restoredFrom((await w.wallet.exportAll({ passphrase: PASSPHRASE })).text);
    expect((await w.wallet.receive.keep(r.pending)).status).toBe("stored");
    const afterKept = await restoredFrom((await w.wallet.exportAll({ passphrase: PASSPHRASE })).text);
    expect({ made: made.length, whileOpen, afterKept, entries: handoffs(w.person) }).toEqual({ made: 5, whileOpen: 0, afterKept: 5, entries: [] });
  });

  test("a keep choice live in this run is left alone by resume: its keys stay, and the keep then keeps every copy on its key", async () => {
    const { w, unlisted } = await aHandoffWorld();
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-yes"])));
    if (r.status !== "needs-keep-choice") throw new Error(r.status);
    const made = await copyKeysOf(w.wallet);
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect({ left: (await copyKeysOf(w.wallet)).length, entries: handoffs(w.person).length }).toEqual({ left: 5, entries: 1 });
    expect((await w.wallet.receive.keep(r.pending)).status).toBe("stored");
    const bound = (await w.wallet.records.list()).flatMap((e) => (e.local.boundKey === null ? [] : [e.local.boundKey]));
    expect({ bound: made.every((k) => bound.includes(k)), gone: await boundButGone(w.wallet), entries: handoffs(w.person) }).toEqual({ bound: true, gone: [], entries: [] });
  });

  test("a handoff whose records were held but whose entry was not cleared (the store refused the removal) keeps every key a held copy is bound to: the next resume clears the entry alone", async () => {
    const { w } = await aHandoffWorld();
    const vault = (w.wallet as unknown as { core: { vault: { remove(name: string): Promise<void> } } }).core.vault;
    const removing = vault.remove.bind(vault);
    vault.remove = async (name: string) => {
      if (name.startsWith("w.ho.")) {
        vault.remove = removing;
        throw new Error("the store refused the write");
      }
      return removing(name);
    };
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    expect(r.status).toBe("stored");
    const held = (await w.wallet.records.list()).length;
    const keys = await copyKeysOf(w.wallet);
    const leftOver = handoffs(w.person).length;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect({ held: (await w.wallet.records.list()).length, keys: await copyKeysOf(w.wallet), gone: await boundButGone(w.wallet), leftOver, entries: handoffs(w.person) }).toEqual({ held, keys, gone: [], leftOver: 1, entries: [] });
  });

  test("an export before that resume, while the entry is still there, carries every key a held copy is bound to: only a key no held copy is bound to stays out of a backup", async () => {
    const { w } = await aHandoffWorld();
    const vault = (w.wallet as unknown as { core: { vault: { remove(name: string): Promise<void> } } }).core.vault;
    const removing = vault.remove.bind(vault);
    vault.remove = async (name: string) => {
      if (name.startsWith("w.ho.")) {
        vault.remove = removing;
        throw new Error("the store refused the write");
      }
      return removing(name);
    };
    const r = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    expect(r.status).toBe("stored");
    const bound = (await w.wallet.records.list()).flatMap((e) => (e.local.boundKey === null ? [] : [e.local.boundKey]));
    const leftOver = handoffs(w.person).length;
    const elsewhere = await createHeadlessWallet({ practice: true, seed: `tm-29y-elsewhere-${Math.random()}`, now: w.now, transport: null });
    await elsewhere.wallet.importAll((await w.wallet.exportAll({ passphrase: PASSPHRASE })).text, { passphrase: PASSPHRASE });
    const there = new Set(await keyIdsOf(elsewhere.wallet));
    // A record whose key the backup left out is held there bound to nothing, so it could never be shown as the person's.
    const boundThere = (await elsewhere.wallet.records.list()).filter((e) => e.local.boundKey !== null).length;
    expect({ leftOver, bound: bound.length, carried: bound.filter((k) => there.has(k)).length, boundThere, gone: await boundButGone(elsewhere.wallet) }).toEqual({ leftOver: 1, bound: 5, carried: 5, boundThere: 5, gone: [] });
  });

  test("no handoff entry outlives a handoff that is stored, kept, discarded or refused, and a discarded or refused one leaves no copy key", async () => {
    const { w, unlisted } = await aHandoffWorld();
    const stored = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    const afterStored = handoffs(w.person);
    const kept = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-yes"])));
    if (kept.status !== "needs-keep-choice") throw new Error(kept.status);
    await w.wallet.receive.keep(kept.pending);
    const afterKept = handoffs(w.person);
    const keysBefore = await copyKeysOf(w.wallet);
    const discarded = await w.wallet.receive.accept(await w.wallet.receive.open(unlisted.offer(["practice-yes"])));
    if (discarded.status !== "needs-keep-choice") throw new Error(discarded.status);
    await w.wallet.receive.discard(discarded.pending);
    const afterDiscarded = { entries: handoffs(w.person), keys: (await copyKeysOf(w.wallet)).filter((k) => !keysBefore.includes(k)) };
    w.net.mount(w.issuer.origin, onPath(w.issuer.handler, "POST", "/credential", () => ({ status: 400, text: JSON.stringify({ error: "invalid_proof" }) })));
    const refused = await codeOf(w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"]))));
    const afterRefused = { entries: handoffs(w.person), keys: (await copyKeysOf(w.wallet)).filter((k) => !keysBefore.includes(k)) };
    expect({ stored: stored.status, afterStored, afterKept, afterDiscarded, refused, afterRefused, gone: await boundButGone(w.wallet) }).toEqual({
      stored: "stored",
      afterStored: [],
      afterKept: [],
      afterDiscarded: { entries: [], keys: [] },
      refused: "ISSUER_REFUSED",
      afterRefused: { entries: [], keys: [] },
      gone: [],
    });
  });

  test("an entry this version cannot read (one a later version wrote) is left as it is by resume, and so is the key it names: only what this version reads is cleared", async () => {
    const { w } = await aHandoffWorld();
    const core = (w.wallet as unknown as { core: { vault: { newSlot(): Promise<string>; put(name: string, value: unknown): Promise<void> }; keys: { create(purpose: "copy", opts: { slot: string }): Promise<{ keyId: string }> } } }).core;
    const slot = await core.vault.newSlot();
    const key = await core.keys.create("copy", { slot });
    const name = `w.ho.${await core.vault.newSlot()}`;
    await core.vault.put(name, { v: 2, begunAtUnix: w.now(), counterparty: w.issuer.origin, keySlots: [slot] });
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect({ entries: handoffs(w.person), key: (await keyIdsOf(w.wallet)).includes(key.keyId) }).toEqual({ entries: [name], key: true });
  });

  test("an offer naming a record the place's metadata lacks is refused (ISSUER_REFUSED) before any key is made, even the place's own: the store is as it was, byte for byte", async () => {
    const { w, unlisted } = await aHandoffWorld();
    const view = await w.wallet.receive.open(unlisted.offer(["practice-yes", "no-such-record"]));
    const before = w.person.inspect.snapshot();
    const keys = await keyIdsOf(w.wallet);
    const refused = await codeOf(w.wallet.receive.accept(view));
    expect({ refused, same: w.person.inspect.snapshot() === before, keys: (await keyIdsOf(w.wallet)).filter((k) => !keys.includes(k)) }).toEqual({ refused: "ISSUER_REFUSED", same: true, keys: [] });
  });

  test("a handoff whose records the store refuses part way (a hold that fails) keeps none of them (since KS-W1; until then it kept those held before), and leaves no copy key that nothing names and no entry", async () => {
    const { w } = await aHandoffWorld();
    const records = (w.wallet as unknown as { core: { records: { hold(...a: unknown[]): Promise<string> } } }).core.records;
    const holding = records.hold.bind(records);
    let holds = 0;
    records.hold = async (...a: unknown[]) => {
      holds += 1;
      if (holds === 2) throw new Error("the store refused the write");
      return holding(...a);
    };
    const before = await copyKeysOf(w.wallet);
    const err = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"]))).catch((e: unknown) => e);
    records.hold = holding;
    const bound = new Set((await w.wallet.records.list()).flatMap((e) => (e.local.boundKey === null ? [] : [e.local.boundKey])));
    const unbound = (await copyKeysOf(w.wallet)).filter((k) => !before.includes(k) && !bound.has(k));
    expect({ refused: (err as Error).message, held: (await w.wallet.records.list()).length, unbound, entries: handoffs(w.person), gone: await boundButGone(w.wallet) }).toEqual({
      refused: "the store refused the write",
      held: 0,
      unbound: [],
      entries: [],
      gone: [],
    });
  });
});

describe("TM-29y · a busy nonce endpoint at the yes is a wait (step 5, ADR-0049 §6)", () => {
  /** A guest at a listed desk whose nonce endpoint answers `status` while `busy()` says so, as the desk answers otherwise. */
  async function aBusyNonce(status: number | "lost") {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    let busy = true;
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/nonce", (res) => {
      if (!busy) return res;
      if (status === "lost") throw new Error("the connection was lost");
      return { status, text: JSON.stringify({ error: "temporarily_unavailable" }) };
    }));
    const before = await keyIdsOf(w.wallet);
    const keysLeft = async () => (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k));
    const yes = async () => {
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      return sent.decision;
    };
    return { w, desk, yes, keysLeft, settle: () => void (busy = false) };
  }
  const statusOf = (r: { readonly status: string; readonly reason?: string; readonly code?: string }) => (r.status === "ended" ? `ended ${r.reason}` : r.status === "refused" ? `refused ${r.code}` : r.status);

  test("a 503 at the nonce endpoint on the yes waits, as a busy credential endpoint does: the entry becomes a credential request, asked again no sooner than a minute later, when the copy is collected and held on the key first made for it", async () => {
    const b = await aBusyNonce(503);
    const decision = await b.yes();
    expect({ status: decision.status, notBefore: decision.status === "waiting" ? decision.notBeforeUnix - b.w.now() : null, waiting: b.w.waiting().length, keys: (await b.keysLeft()).length }).toEqual({ status: "waiting", notBefore: 60, waiting: 1, keys: 1 });
    b.settle();
    expect((await b.w.wallet.receive.resume()).map(statusOf)).toEqual(["waiting"]);
    b.w.clock.t += 60;
    const collected = await b.w.wallet.receive.resume();
    const held = (await b.w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    const keys = await b.keysLeft();
    expect({ collected: collected.map(statusOf), held: held.length, onKey: held[0]?.local.boundKey === keys[0], keys: keys.length, waiting: b.w.waiting() }).toEqual({ collected: ["stored"], held: 1, onKey: true, keys: 1, waiting: [] });
  });

  test("429 and 408 at the nonce endpoint on the yes wait too", async () => {
    const out: Record<string, string> = {};
    for (const status of [429, 408]) {
      const b = await aBusyNonce(status);
      out[status] = (await b.yes()).status;
    }
    expect(out).toEqual({ 429: "waiting", 408: "waiting" });
  });

  test("a nonce endpoint busy for 30 days ends as no answer when next read: its key and its entry go, and nothing more is asked", async () => {
    const b = await aBusyNonce(503);
    expect((await b.yes()).status).toBe("waiting");
    b.w.clock.t += 60;
    expect((await b.w.wallet.receive.resume()).map(statusOf)).toEqual(["waiting"]);
    b.w.clock.t += 30 * DAY;
    const asked = b.w.guest.inspect.traffic().length;
    expect((await b.w.wallet.receive.resume()).map(statusOf)).toEqual(["ended no-answer"]);
    expect({ keys: await b.keysLeft(), waiting: b.w.waiting(), asked: b.w.guest.inspect.traffic().length - asked }).toEqual({ keys: [], waiting: [], asked: 0 });
  });

  test("anything else at the nonce endpoint on the yes stays a refusal (a 400, or a connection lost, which says nothing of what the desk did): no key and no entry are left", async () => {
    const out: Record<string, unknown> = {};
    for (const status of [400, "lost"] as const) {
      const b = await aBusyNonce(status);
      const decision = await b.yes();
      out[String(status)] = { decision: statusOf(decision as never), keys: await b.keysLeft(), waiting: b.w.waiting() };
    }
    expect(out).toEqual({ 400: { decision: "refused ISSUER_REFUSED", keys: [], waiting: [] }, lost: { decision: "refused SEND_FAILED", keys: [], waiting: [] } });
  });

  test("a busy answer from the nonce endpoint that finds its entry gone (its 30 days ended while it was out) writes nothing again: the copy is refused, and no key or entry is left", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    let reached!: () => void;
    const out = new Promise<void>((r) => {
      reached = r;
    });
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/nonce", async () => {
      reached();
      await gate;
      return { status: 503, text: "" };
    }));
    const before = await keyIdsOf(w.wallet);
    const sending = w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    await out;
    w.clock.t += 30 * DAY;
    expect((await w.wallet.receive.resume()).map(statusOf)).toEqual(["ended no-answer"]);
    release();
    const decision = (await sending).decision;
    expect({ decision: statusOf(decision as never), keys: (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k)), waiting: w.waiting() }).toEqual({ decision: "refused RECORD_REFUSED", keys: [], waiting: [] });
  });
});
