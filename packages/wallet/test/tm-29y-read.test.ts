/**
 * TM-29y's fresh read (ADR-0049): an adversarial read of the block by a session that built none of it.
 *
 * Each hole found inside the block has its test here, committed failing before its fix. What lies outside the block is
 * characterised by a passing test, and what a block closing it must do is a skipped `NEXT:` test that fails when
 * unskipped, unless it could be closed safely here. An attack that held is kept as a test that says what stops it.
 */

import { describe, expect, mock, test } from "bun:test";
import { verifyTrustList } from "@kashscript/attest/holder";
import { DECISION_VCT } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0, type Handler } from "../src/headless";
import type { HttpRequest, HttpResponse } from "../src/platform";
import { ecdsaRawToDer } from "@kashscript/identity-core";
import { decodeJws, didOfJwk } from "@kashscript/attest/sd-jwt";
import { base64UrlToBytes, buf, bytesToBase64Url } from "../src/crypto/bytes";
import { createExpoWallet, type NativeRootModule } from "../src/expo";
import type { Wallet } from "../src/index";
import { acceptAndHold, hostBooking, practiceWorld, receiveYes } from "./helpers";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

/** A guest holding a booking a host countersigned, and review desks that read it (as the block's own tests have it). */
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
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29y-read-guest-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  /** Every name in the store that holds a waiting decision. */
  const waiting = () => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."));
  return { clock, now, net, guest, wallet: guest.wallet, desk, listDesks, waiting };
}

/** Every key the wallet holds, by its identifier. */
const keyIdsOf = async (wallet: unknown): Promise<readonly string[]> => (await coreOf(wallet).keys.list()).map((k) => k.keyId);

/** A refusal's code, or null when the call went through. */
const codeOf = (p: Promise<unknown>): Promise<string | null> => p.then(() => null, (e: unknown) => (e as { code?: string }).code ?? String(e));

/** One endpoint of a host answered otherwise; the rest as the host answers. */
const onPath = (handler: Handler, method: "GET" | "POST", path: string, answer: (res: HttpResponse, req: HttpRequest) => HttpResponse | Promise<HttpResponse>): Handler => async (req) => {
  if (req.method !== method || new URL(req.url).pathname !== path) return handler(req);
  return answer(await handler(req), req);
};

/** A gate a test opens: `reached` settles once something waits at it, `open` lets it through. */
function aGate() {
  let reached!: () => void;
  let open!: () => void;
  const atGate = new Promise<void>((r) => {
    reached = r;
  });
  const opened = new Promise<void>((r) => {
    open = r;
  });
  return { atGate, opened, reached: () => reached(), open: () => open() };
}

/** What the wallet's own code reaches, as a test reaches it. */
interface CoreView {
  readonly vault: { put(name: string, value: unknown): Promise<void> };
  readonly keys: { list(): Promise<readonly { keyId: string; purpose: string }[]> };
}
const coreOf = (wallet: unknown): CoreView => (wallet as { core: CoreView }).core;

/** Every copy key the wallet holds (the place's own key is named by its relationship, and is not one). */
const copyKeysOf = async (wallet: unknown): Promise<readonly string[]> => (await coreOf(wallet).keys.list()).filter((k) => k.purpose === "copy").map((k) => k.keyId);

/** Every name in the store that holds a handoff's entry. */
const handoffs = (person: { inspect: { blobs(): ReadonlyMap<string, Uint8Array> } }) => [...person.inspect.blobs().keys()].filter((n) => n.startsWith("w.ho."));

async function aHandoffWorld() {
  const w = await practiceWorld(`tm-29y-read-${Math.random()}`);
  const unlisted = await PracticeIssuer.create({ origin: "https://unlisted.practice.invalid", name: "A practice desk no list names", now: w.now });
  w.net.mount(unlisted.origin, unlisted.handler);
  await w.wallet.proof.set(w.issuer.origin, "on", w.issuer.name);
  await w.wallet.proof.set(unlisted.origin, "on", unlisted.name);
  return { w, unlisted };
}

/**
 * The handoff entry's write has landed in the store but `beginHandoff` has not yet marked it live in this run: the
 * `resume` an app calls on opening (or on coming back to the front) lands there.
 */
function holdTheEntryWrite(wallet: unknown) {
  const vault = coreOf(wallet).vault;
  const real = vault.put.bind(vault);
  const gate = aGate();
  (vault as { put(name: string, value: unknown): Promise<void> }).put = async (name: string, value: unknown) => {
    await real(name, value);
    if (name.startsWith("w.ho.")) {
      (vault as { put: typeof real }).put = real;
      gate.reached();
      await gate.opened;
    }
  };
  return gate;
}

describe("TM-29y's fresh read · inside the block: a handoff's entry and a resume at once (step 4 B, ADR-0049 §5 B)", () => {
  test("a resume that lands while a handoff's entry is being written never clears that entry: the handoff is live in this run from before its entry is written, so a refusal after it still removes every copy key it made", async () => {
    const { w } = await aHandoffWorld();
    w.net.mount(w.issuer.origin, onPath(w.issuer.handler, "POST", "/credential", () => ({ status: 400, text: JSON.stringify({ error: "invalid_proof" }) })));
    const before = await copyKeysOf(w.wallet);
    const gate = holdTheEntryWrite(w.wallet);
    const accepting = w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    await gate.atGate;
    const resumed = await w.wallet.receive.resume();
    const entriesAtResume = handoffs(w.person).length;
    gate.open();
    const refused = await codeOf(accepting);
    expect({ resumed, entriesAtResume, refused, left: (await copyKeysOf(w.wallet)).filter((k) => !before.includes(k)), entries: handoffs(w.person) }).toEqual({
      resumed: [],
      entriesAtResume: 1,
      refused: "ISSUER_REFUSED",
      left: [],
      entries: [],
    });
  });

  test("an entry whose write is refused after it landed is not begun: the handoff is refused before any key is made, and a resume in the same run clears the entry, which names no key", async () => {
    const { w } = await aHandoffWorld();
    const vault = coreOf(w.wallet).vault;
    const real = vault.put.bind(vault);
    (vault as { put(name: string, value: unknown): Promise<void> }).put = async (name: string, value: unknown) => {
      await real(name, value);
      if (name.startsWith("w.ho.")) {
        (vault as { put: typeof real }).put = real;
        throw new Error("the store refused the write");
      }
    };
    const before = await copyKeysOf(w.wallet);
    const refused = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"]))).then(() => null, (e: unknown) => (e as Error).message);
    const landed = handoffs(w.person).length;
    const resumed = await w.wallet.receive.resume();
    expect({ refused, landed, resumed, made: (await copyKeysOf(w.wallet)).filter((k) => !before.includes(k)), entries: handoffs(w.person) }).toEqual({
      refused: "the store refused the write",
      landed: 1,
      resumed: [],
      made: [],
      entries: [],
    });
  });
});

/** The first write of a door's `asking` entry lands, and its promise waits at a gate: as `holdTheEntryWrite` does. */
function holdTheAskingWrite(wallet: unknown) {
  const vault = coreOf(wallet).vault;
  const real = vault.put.bind(vault);
  const gate = aGate();
  (vault as { put(name: string, value: unknown): Promise<void> }).put = async (name: string, value: unknown) => {
    await real(name, value);
    if (name.startsWith("w.wd.") && (value as { kind?: unknown }).kind === "asking") {
      (vault as { put: typeof real }).put = real;
      gate.reached();
      await gate.opened;
    }
  };
  return gate;
}

const statusOf = (r: { readonly status: string; readonly reason?: string; readonly code?: string }) => (r.status === "ended" ? `ended ${r.reason}` : r.status === "refused" ? `refused ${r.code}` : r.status);

describe("TM-29y's fresh read · outside the block's words (TM-29w's redeem, which step 5 changed): a door's waiting entry and a resume at once", () => {
  test("a resume that lands while a door's waiting entry is being written leaves it alone: the yes is still being sent, so resume reports nothing for it, and the decision is kept on the key made for it", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    const gate = holdTheAskingWrite(w.wallet);
    const sending = w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    await gate.atGate;
    const resumed = (await w.wallet.receive.resume()).map(statusOf);
    gate.open();
    const sent = await sending;
    const held = (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT).length;
    expect({ resumed, decision: statusOf(sent.decision as never), held, waiting: w.waiting() }).toEqual({ resumed: [], decision: "stored", held: 1, waiting: [] });
  });

  test("a waiting entry whose write is refused after it landed is cleared by the send's own refusal, removed before it is unmarked: no entry, no key, and a resume after it reports nothing", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    const vault = coreOf(w.wallet).vault;
    const real = vault.put.bind(vault);
    (vault as { put(name: string, value: unknown): Promise<void> }).put = async (name: string, value: unknown) => {
      await real(name, value);
      if (name.startsWith("w.wd.") && (value as { kind?: unknown }).kind === "asking") {
        (vault as { put: typeof real }).put = real;
        throw new Error("the store refused the write");
      }
    };
    const before = await copyKeysOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    const waitingAfter = w.waiting();
    const resumed = (await w.wallet.receive.resume()).map(statusOf);
    expect({ decision: statusOf(sent.decision as never), waitingAfter, resumed, made: (await copyKeysOf(w.wallet)).filter((k) => !before.includes(k)) }).toEqual({
      decision: "refused RECORD_REFUSED",
      waitingAfter: [],
      resumed: [],
      made: [],
    });
  });
});

/** The run's own store under the vault: every sealed write goes through it. */
interface RawStore {
  put(name: string, bytes: Uint8Array): Promise<void>;
}
const storeOf = (wallet: unknown): RawStore => (coreOf(wallet).vault as unknown as { store: RawStore }).store;

describe("TM-29y's fresh read · outside the block's words (the sealed store, PL-6): a record's two blobs, written while something else reads or stops", () => {
  test("a listing that lands while a new record's key is being written leaves the record alone: once its key lands it is held, and nothing it wrote was removed as an orphan", async () => {
    const { w } = await aHandoffWorld();
    const before = (await w.wallet.records.list()).length;
    const store = storeOf(w.wallet);
    const real = store.put.bind(store);
    const gate = aGate();
    store.put = async (name: string, bytes: Uint8Array) => {
      if (name.startsWith("w.d.")) {
        store.put = real;
        gate.reached();
        await gate.opened;
      }
      return real(name, bytes);
    };
    const accepting = w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"])));
    await gate.atGate;
    const listedDuring = (await w.wallet.records.list()).length;
    gate.open();
    const accepted = (await accepting) as { status: string; slots?: readonly string[] };
    const slots = accepted.slots ?? [];
    const opened = await Promise.all(slots.map(async (s) => (await w.wallet.records.get(s)) !== null));
    expect({ status: accepted.status, listedDuring, held: (await w.wallet.records.list()).length - before, opened: opened.every((x) => x) }).toEqual({
      status: "stored",
      listedDuring: before,
      held: slots.length,
      opened: true,
    });
    expect(slots.length).toBeGreaterThan(0);
  });

  test("an app stopped between the two writes of a copy's mark leaves a record that still opens: the next run lists every record, and the copy is marked or not, never sealed under a key that is gone", async () => {
    const w = await practiceWorld(`tm-29y-read-mark-${Math.random()}`);
    await receiveYes(w);
    const heldBefore = (await w.wallet.records.list()).map((e) => e.slot).sort();
    const store = storeOf(w.wallet);
    const real = store.put.bind(store);
    // A held record's content written again (its mark) lands, and the app stops there: nothing after it runs.
    let stopped = false;
    store.put = async (name: string, bytes: Uint8Array) => {
      if (stopped) throw new Error("the app stopped here");
      await real(name, bytes);
      if (name.startsWith("w.c.") && heldBefore.includes(name.slice("w.c.".length))) {
        stopped = true;
        throw new Error("the app stopped here");
      }
    };
    const view = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-l1")));
    const yes = await codeOf(w.wallet.present.yes(view));
    const again = await w.person.reopen();
    const listed = await codeOf(again.records.list());
    const slots = listed === null ? (await again.records.list()).map((e) => e.slot).sort() : [];
    expect({ stoppedAtTheMark: stopped, yesRefused: yes !== null, reached: w.verifier.received.length, listed, slots }).toEqual({ stoppedAtTheMark: true, yesRefused: true, reached: 0, listed: null, slots: heldBefore });
  });

  test("an orphan an earlier run left (a record's content with no key) is never listed, stays while this run lists, and the next open removes it", async () => {
    const w = await practiceWorld(`tm-29y-read-orphan-${Math.random()}`);
    await receiveYes(w);
    const [one] = await w.wallet.records.list();
    // The record's key goes, as a run stopped before its key landed would leave it.
    await (storeOf(w.wallet) as unknown as { delete(name: string): Promise<void> }).delete(`w.d.${one!.slot}`);
    const listed = (await w.wallet.records.list()).map((e) => e.slot);
    const during = w.person.inspect.blobs().has(`w.c.${one!.slot}`);
    const again = await w.person.reopen();
    expect({ listed: listed.includes(one!.slot), during, afterOpen: w.person.inspect.blobs().has(`w.c.${one!.slot}`), listedAgain: (await again.records.list()).some((e) => e.slot === one!.slot) }).toEqual({
      listed: false,
      during: true,
      afterOpen: false,
      listedAgain: false,
    });
  });

  test("held: a wallet closed while an import is holding records writes nothing after close() resolves; the next run opens and lists without fault, and the same file brought in again holds every record", async () => {
    const w = await practiceWorld(`tm-29y-read-import-${Math.random()}`);
    await receiveYes(w);
    const { text } = await w.wallet.exportAll({ passphrase: "a practice passphrase" });
    const other = await createHeadlessWallet({ practice: true, seed: `tm-29y-read-import-other-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [w.publisher.did] });
    const store = storeOf(other.wallet);
    const real = store.put.bind(store);
    let closing: Promise<void> | null = null;
    store.put = async (name: string, bytes: Uint8Array) => {
      // The first record's content: the app closes the wallet as this write is begun.
      if (closing === null && name.startsWith("w.c.")) closing = other.wallet.close();
      return real(name, bytes);
    };
    const importing = codeOf(other.wallet.importAll(text, { passphrase: "a practice passphrase" }));
    while (closing === null) await new Promise((r) => setTimeout(r, 1));
    await closing;
    const atClose = other.inspect.snapshot();
    const refused = await importing;
    const afterImport = other.inspect.snapshot();
    const again = await other.reopen();
    const listed = await codeOf(again.records.list());
    await again.importAll(text, { passphrase: "a practice passphrase" });
    expect({ refused, unchanged: afterImport === atClose, listed, held: (await again.records.list()).length }).toEqual({ refused: "CLOSED", unchanged: true, listed: null, held: (await w.wallet.records.list()).length });
  });

  test("a record written again after the person deleted it is not brought back: with its key gone, the rewrite writes nothing", async () => {
    const w = await practiceWorld(`tm-29y-read-rewrite-${Math.random()}`);
    await receiveYes(w);
    const [one] = await w.wallet.records.list();
    await w.wallet.records.remove(one!.slot);
    const vault = coreOf(w.wallet).vault as unknown as { rewriteRecord(slot: string, value: unknown): Promise<boolean> };
    const wrote = await vault.rewriteRecord(one!.slot, { manifest: one!.manifest, artifact: one!.artifact, local: one!.local });
    expect({ wrote, content: w.person.inspect.blobs().has(`w.c.${one!.slot}`), key: w.person.inspect.blobs().has(`w.d.${one!.slot}`) }).toEqual({ wrote: false, content: false, key: false });
  });
});

/* ── Expo: the app's own module, as the module the app loads (a module mock stands in for the native build) ── */

/** What `loadNativeRoot()` hands back while a test sets it: null otherwise, as in every test that passes a stand-in. */
let theAppsModule: NativeRootModule | null = null;
mock.module("../src/expo/native", () => ({ loadNativeRoot: () => theAppsModule }));

/** A stand-in native module: WebCrypto where the phone would use its chip, and a map for the app's files. */
function aNativeModule(): NativeRootModule {
  let pair: CryptoKeyPair | null = null;
  const blobs = new Map<string, string>();
  const signing = new Map<string, CryptoKeyPair>();
  const raw = async (k: CryptoKey) => bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", k)));
  return {
    isAvailable: async () => ({ available: true, reason: null }),
    create: async () => {
      if (pair !== null) throw new Error("E_EXISTS");
      pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
      return raw(pair.publicKey);
    },
    publicKey: async () => (pair === null ? null : raw(pair.publicKey)),
    where: async () => (pair === null ? null : "strongbox"),
    agree: async (_alias, peer) => {
      const p = await crypto.subtle.importKey("raw", buf(base64UrlToBytes(peer)), { name: "ECDH", namedCurve: "P-256" }, false, []);
      return bytesToBase64Url(new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: p }, pair!.privateKey, 256)));
    },
    remove: async () => {
      const had = pair !== null;
      pair = null;
      return had;
    },
    blobPut: async (name, b64) => void blobs.set(name, b64),
    blobGet: async (name) => blobs.get(name) ?? null,
    blobDelete: async (name) => void blobs.delete(name),
    blobList: async (prefix) => [...blobs.keys()].filter((n) => n.startsWith(prefix)),
    createSigningKey: async (alias) => {
      const k = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
      signing.set(alias, k);
      return { publicKey: await raw(k.publicKey), where: "strongbox" };
    },
    signWithKey: async (alias, message) => {
      const k = signing.get(alias);
      if (k === undefined) throw new Error("E_NO_KEY");
      return bytesToBase64Url(ecdsaRawToDer(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, buf(base64UrlToBytes(message))))));
    },
    removeSigningKey: async (alias) => signing.delete(alias),
  };
}

describe("TM-29y's fresh read · the Expo adapter's default store name (said to be reached by no test)", () => {
  test("reached with the app's own module mocked: a second createExpoWallet() is refused (OPEN_ALREADY) while the first is open, and opens once it is closed; but the same module passed as `native` (an option for tests) is held as a store of its own, so it opens beside the default wallet, over the same files", async () => {
    const appsModule = aNativeModule();
    theAppsModule = appsModule;
    const opened: Wallet[] = [];
    try {
      const first = await createExpoWallet({ transport: null });
      opened.push(first);
      const second = await codeOf(createExpoWallet({ transport: null }));
      const beside = await createExpoWallet({ native: appsModule, transport: null }).then(
        (w) => {
          opened.push(w);
          return "opened";
        },
        (e: unknown) => (e as { code?: string }).code ?? String(e),
      );
      await first.close();
      opened.splice(opened.indexOf(first), 1);
      // The one beside it still holds its own name: the default opens again over the same files.
      const again = await createExpoWallet({ transport: null }).then(
        (w) => {
          opened.push(w);
          return "opened";
        },
        (e: unknown) => (e as { code?: string }).code ?? String(e),
      );
      expect({ second, beside, again }).toEqual({ second: "OPEN_ALREADY", beside: "opened", again: "opened" });
    } finally {
      theAppsModule = null;
      for (const w of opened) await w.close();
    }
  });
});

/* ── an own-word key, and an app stopped while its send is being made ── */

/** A door's rule that reads the person's own declaration and nothing else (as the block's own tests have it). */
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

/** The app closes (the headless `reopen()`: the run before ends) as the send reaches its claim, before it leaves. */
async function aSendStoppedBeforeItLeaves() {
  const w = await guestWorld();
  const d = await PracticeDesk.create({ origin: "https://word.practice.invalid", name: "A practice door that reads a declaration", now: w.now });
  await d.publish(readsAWord(d.did));
  w.net.mount(d.origin, d.handler);
  const view = await w.wallet.doors.open(await d.request());
  const before = await keyIdsOf(w.wallet);
  const core = coreOf(w.wallet) as unknown as { claimCopies: (...a: unknown[]) => Promise<void> };
  const claim = core.claimCopies.bind(core);
  let again: Wallet | null = null;
  core.claimCopies = async (...a: unknown[]) => {
    core.claimCopies = claim;
    again = await w.guest.reopen();
    return claim(...a);
  };
  const refused = await codeOf(w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } }));
  const next = again as unknown as Wallet;
  const resumed = await next.receive.resume();
  const left = (await keyIdsOf(next)).filter((k) => !before.includes(k));
  return { refused, resumed, left, reached: d.received.length };
}

describe("TM-29y's fresh read · inside the block's area, beyond its words (step 4 A): an own-word key and an app stopped before the send left", () => {
  test("characterised: an app stopped (here, closed) after a send made its own-word key and before it claimed its copies leaves that key, never sent and named by nothing; the next run's resume does not clear it (a stray sealed key, which a backup carries)", async () => {
    const r = await aSendStoppedBeforeItLeaves();
    expect({ refused: r.refused, resumed: r.resumed, left: r.left.length, reached: r.reached }).toEqual({ refused: "CLOSED", resumed: [], left: 1, reached: 0 });
  });

  test.skip("NEXT: a send the app stopped before it left leaves no own-word key once the app is opened again and resumed: a block closing it names the key's slot in a sealed entry before the key is made, as a handoff does, ends the entry when the copies are claimed, and clears what an earlier run left at resume", async () => {
    const r = await aSendStoppedBeforeItLeaves();
    expect({ refused: r.refused, left: r.left, reached: r.reached }).toEqual({ refused: "CLOSED", left: [], reached: 0 });
  });
});

/* ── the seal: a read that lock() lands in (the block's own finding, recorded and not built) ── */

describe("TM-29y's fresh read · inside the block (its finding on the seal, recorded as not built): a read that lock() lands in", () => {
  test("a read waiting on the store when the wallet is locked is refused as locked (LOCKED), never as records that cannot be read (VAULT_CORRUPT); unlocked again, it reads what was there", async () => {
    const w = await practiceWorld(`tm-29y-read-lock-${Math.random()}`);
    await receiveYes(w);
    const before = (await w.wallet.records.list()).length;
    const store = storeOf(w.wallet) as unknown as { get(name: string): Promise<Uint8Array | null> };
    const real = store.get.bind(store);
    const gate = aGate();
    store.get = async (name: string) => {
      const got = await real(name);
      if (name.startsWith("w.d.")) {
        store.get = real;
        gate.reached();
        await gate.opened;
      }
      return got;
    };
    const reading = codeOf(w.wallet.records.list());
    await gate.atGate;
    w.wallet.lock();
    gate.open();
    const refused = await reading;
    await w.wallet.unlock();
    expect({ refused, after: (await w.wallet.records.list()).length }).toEqual({ refused: "LOCKED", after: before });
  });
});

/* ── the busy nonce wait (step 5): a desk busy, busy again, busy after binding, then answering ── */

/** The key each credential request proved, by the `jwk` of its proof, and where it went. */
function proofsIn(traffic: readonly HttpRequest[]): { readonly origin: string; readonly key: string }[] {
  const out: { origin: string; key: string }[] = [];
  for (const r of traffic) {
    if (r.method !== "POST" || r.body === null || r.body === undefined || !r.body.includes("\"proofs\"")) continue;
    const body = JSON.parse(r.body) as { proofs?: { jwt?: string[] } };
    for (const jwt of body.proofs?.jwt ?? []) {
      const header = decodeJws(jwt)?.header as { jwk?: unknown; kid?: unknown } | undefined;
      const key = header?.jwk !== undefined ? didOfJwk(header.jwk as never) : String(header?.kid);
      out.push({ origin: new URL(r.url).origin, key: key ?? "none" });
    }
  }
  return out;
}

describe("TM-29y's fresh read · attacks that held: the busy nonce wait (step 5, ADR-0049 §6)", () => {
  test("held: a desk busy at the yes (503), busy again (429), then binding a copy and answering busy (503), then answering: nothing is asked but when resume is called, every proof names the one key made for the copy and goes to the desk's own origin, and the copy is kept on that key", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    const nonceAnswers = [503, 429];
    let busyAfterBinding = 1;
    w.net.mount(desk.origin, async (req) => {
      const path = new URL(req.url).pathname;
      if (req.method === "POST" && path === "/nonce" && nonceAnswers.length > 0) return { status: nonceAnswers.shift()!, text: "" };
      const res = await desk.handler(req);
      if (req.method === "POST" && path === "/credential" && busyAfterBinding > 0 && res.status === 200) {
        busyAfterBinding--;
        return { status: 503, text: "" };
      }
      return res;
    });
    const before = await keyIdsOf(w.wallet);
    const atYes = statusOf((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision as never);
    const asked = w.guest.inspect.traffic().length;
    w.clock.t += 7 * DAY;
    const idle = w.guest.inspect.traffic().length - asked;
    const asks: string[][] = [];
    for (let i = 0; i < 3; i++) {
      asks.push((await w.wallet.receive.resume()).map(statusOf));
      w.clock.t += 60;
    }
    const made = (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k));
    const held = (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    const proofs = proofsIn(w.guest.inspect.traffic());
    expect({
      atYes,
      idle,
      asks,
      made: made.length,
      onTheKey: held.length === 1 && held[0]!.local.boundKey === made[0],
      proofKeys: [...new Set(proofs.map((p) => p.key))].filter((k) => !before.includes(k)).length,
      proofOrigins: [...new Set(proofs.filter((p) => !before.includes(p.key)).map((p) => p.origin))],
      waiting: w.waiting(),
    }).toEqual({
      atYes: "waiting",
      idle: 0,
      asks: [["waiting"], ["waiting"], ["stored"]],
      made: 1,
      onTheKey: true,
      proofKeys: 1,
      proofOrigins: [desk.origin],
      waiting: [],
    });
  });
});

/* ── a closed wallet and the secure chip: a key made there after close() ── */

describe("TM-29y's fresh read · inside the block (step 2, a closed wallet writes nothing more): the secure chip", () => {
  test("held: a handoff in flight when its wallet closes makes no key in the chip after close() resolves: its next touch of the store (reading the record it was handed) is refused before the next key is made; only a close() that lands during the chip's own making, or in the moment between the store's last answer and it, leaves one (the chip key of §9)", async () => {
    const clock = { t: PRACTICE_T0 };
    const now = () => clock.t;
    const net = new PracticeNetwork();
    const issuer = await PracticeIssuer.create({ origin: "https://records.practice.invalid", name: "A practice records desk", now });
    const person = await createHeadlessWallet({ practice: true, seed: `tm-29y-read-chip-${Math.random()}`, now, transport: net.transport, hardwareSigning: true });
    await person.wallet.proof.set(issuer.origin, "on", issuer.name);
    const gate = aGate();
    let gated = false;
    net.mount(issuer.origin, onPath(issuer.handler, "POST", "/credential", async (res) => {
      if (!gated) {
        gated = true;
        gate.reached();
        await gate.opened;
      }
      return res;
    }));
    // The work record first (on the place's own key), then the batch of copies of a yes (a key in the chip for each).
    const accepting = codeOf(person.wallet.receive.accept(await person.wallet.receive.open(issuer.offer(["practice-visit", "practice-yes"]))));
    await gate.atGate;
    await person.wallet.close();
    const atClose = { chip: person.inspect.chipKeys(), store: person.inspect.snapshot() };
    gate.open();
    const refused = await accepting;
    expect({ refused, chipAfter: person.inspect.chipKeys() - atClose.chip, storeUnchanged: person.inspect.snapshot() === atClose.store }).toEqual({ refused: "CLOSED", chipAfter: 0, storeUnchanged: true });
  });
});
