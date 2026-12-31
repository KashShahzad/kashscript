/**
 * TM-29x's fresh read (ADR-0048, its dated note *the fresh read*): the block's four, attacked by a session that built
 * none of it.
 *
 * Each hole found inside the block has its test here, committed failing before its fix. What lies outside the block is
 * characterised by a passing test, and what a block closing it must do is a skipped `NEXT:` test that fails when
 * unskipped. An attack that held is kept as a test that says what stops it. TM-29y (ADR-0049) closed the four outside
 * the block: each `NEXT:` test is turned on and named for what holds, and each characterisation now tests what holds.
 */

import { describe, expect, test } from "bun:test";
import { ASK_FORMAT, askRequest, issuePredicateCredential, PREDICATE_VCT, type Ask, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { decodeJws, didOfJwk } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { isWalletError, WalletError } from "../src/errors";
import { createExpoWallet, type NativeRootModule } from "../src/expo";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeLocks, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { HttpRequest } from "../src/platform";
import { DEFAULT_COPY, type DoorView, type Wallet } from "../src/index";
import { base64ToBytes, base64UrlToBytes, buf, bytesToBase64Url } from "../src/crypto/bytes";
import { ecdsaRawToDer } from "@kashscript/identity-core";
import { createWebWallet, memoryWebBackend, STORE_LOCK, type WebBackend } from "../src/web";
import { acceptAndHold, hostBooking } from "./helpers";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };
const ELSEWHERE = "https://elsewhere.practice.invalid";
const OTHER = "https://other.practice.invalid";
const PASSPHRASE = "a practice passphrase";

/** Every holder key an answer's `vp_token` showed: each SD-JWT's `cnf`, by its `did:kash` (TM-29w's read's helper). */
function holderKeysIn(req: HttpRequest): string[] {
  const token = JSON.parse(new URLSearchParams(req.body ?? "").get("vp_token") ?? "{}") as Record<string, unknown>;
  const out: string[] = [];
  for (const list of Object.values(token)) {
    for (const p of Array.isArray(list) ? list : [list]) {
      if (typeof p !== "string") continue;
      const cnf = (decodeJws(p.split("~")[0]!)?.payload as { cnf?: { jwk?: unknown } } | undefined)?.cnf;
      const key = cnf?.jwk === undefined ? null : didOfJwk(cnf.jwk as never);
      if (key !== null) out.push(key);
    }
  }
  return out;
}

/** Whatever reaches `origin`, kept; each answered 200 with nothing. */
function listen(net: PracticeNetwork, origin: string): HttpRequest[] {
  const got: HttpRequest[] = [];
  net.mount(origin, async (req) => {
    got.push(req);
    return json(200, {});
  });
  return got;
}

const offered = (view: DoorView): readonly string[] => view.checklist.rows.flatMap((r) => r.receipts);

/** Every key the wallet holds, by its identifier. */
const keyIdsOf = async (wallet: unknown): Promise<readonly string[]> =>
  (await (wallet as { core: { keys: { list(): Promise<readonly { keyId: string }[]> } } }).core.keys.list()).map((k) => k.keyId);

/** The holder's own log, reached as the wallet's own code reaches it. */
const coreLogOf = (wallet: unknown) => (wallet as { core: { log: { append(...entries: readonly PresentationLogEntry[]): Promise<void> } } }).core.log;

/**
 * The log refuses, once, the line that keeps a door's decision: as a store that is full refuses a write, or as an app
 * stopped just there leaves it unwritten.
 */
function refuseTheDecisionLine(wallet: unknown): void {
  const log = coreLogOf(wallet);
  const real = log.append.bind(log);
  log.append = async (...entries: readonly PresentationLogEntry[]) => {
    if (entries.some((e) => e.kind === "presentation" && e.credentials.some((c) => c.vct === DECISION_VCT))) {
      log.append = real;
      throw new WalletError("VAULT_CORRUPT", "the store refused the write");
    }
    return real(...entries);
  };
}

/** A door that reads, as a yes, a decision copy (TM-29i's read's rule): where a decision's key could be shown again. */
const readsAGrant = (author: string) =>
  bookingReviewRule(
    { author },
    {
      dates: DATES,
      id: `${author}/rule/a-review-right-granted-here`,
      title: "Show a review right granted here",
      purpose: "A door that reads the review right this desk granted, as a yes, and nothing else about it.",
      criteria: [
        {
          id: "granted",
          subject: "person",
          label: "A review right this desk granted",
          purpose: "The desk's own decision, read only as a yes, shows the right was granted.",
          answer: { by: "receipts", query: [{ id: "granted", format: "dc+sd-jwt", meta: { vct_values: [DECISION_VCT] }, claims: [{ id: "outcome", path: ["decision", "outcome"], values: ["yes"] }] }] },
          condition: { feel: "count(receipts) >= 1", types: {} },
        },
      ],
    },
  );

/** A door that asks only the person's own word (an own-word criterion, as predicate's CPD rule has one). */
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

/** The guest of TM-29i's read: a booking a host countersigned, and review desks that read it (TM-29w's read's world). */
async function guestWorld(opts: { readonly transport?: null } = {}) {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });
  const desk = async (origin: string, name: string, person = false): Promise<PracticeDesk> => {
    const d = await PracticeDesk.create({ origin, name, now });
    d.trustLists = [hosts];
    const base = bookingReviewAboutRule({ author: d.did }, { dates: DATES });
    await d.publish(person ? { ...base, id: `${d.did}/rule/booking-review-listing-person`, outcome: { ...base.outcome, automaticYes: false } } : base);
    net.mount(d.origin, d.handler);
    return d;
  };
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29x-read-guest-${Math.random()}`, now, transport: opts.transport === null ? null : net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  /** Every name in the store that holds a waiting decision. */
  const waiting = () => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."));
  /** The person's export, brought into a new phone. */
  const moveTo = async () => {
    const { text } = await guest.wallet.exportAll({ passphrase: PASSPHRASE });
    const moved = await createHeadlessWallet({ practice: true, seed: `tm-29x-read-moved-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
    await moved.wallet.importAll(text, { passphrase: PASSPHRASE });
    return { text, moved };
  };
  return { clock, now, net, publisher, booking, guest, wallet: guest.wallet, desk, listDesks, waiting, moveTo };
}

const decisionsOf = async (wallet: Wallet) => (await wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
const decisionLines = async (wallet: Wallet) => (await wallet.log.list()).filter((e) => e.kind === "presentation" && e.credentials.some((c) => c.vct === DECISION_VCT));
/** Every holder key a wallet's sends to `origin`'s door carried. */
const keysSentTo = (traffic: readonly HttpRequest[], origin: string): readonly string[] =>
  traffic.filter((r) => r.method === "POST" && new URL(r.url).origin === origin && new URL(r.url).pathname === "/door").flatMap(holderKeysIn);

/** An ask (presentation §1) for an issuer's yes, naming `who` as the verifier: anyone can write one (TM-29w's read's). */
const anAsk = (who: string, now: number): Ask => ({
  format: ASK_FORMAT,
  key: "ask:the-issuers-yes",
  version: 1,
  title: "Show the issuer's yes",
  who: { name: "Whoever wrote this ask", id: who },
  needs: [{ id: "n1", predicate: "followed", withinDays: 90 }],
  why: "A practice check: we accept the issuer's yes under the rule.",
  answer: { form: "yes", restsOn: "issuers" },
  goodFor: "A practice step is skipped.",
  declining: "costs-only-goodFor",
  linking: "separate",
  published: { library: "https://asks.practice.invalid/library", atUnix: now - DAY },
  expiresAtUnix: now + 60 * DAY,
  state: "published",
});
const anAskTo = (origin: string, who: string, now: number, n: string) => askRequest(anAsk(who, now), { nonce: `a-read-ask-nonce-${n}-0123456789`, responseUri: `${origin}/response` });

/** An issuer of a yes under a door's rule (TM-29r's read's), and a list naming it: for a person's copies of the yes. */
async function aYesIssuer(now: () => number) {
  registerPracticeTypes();
  const publisher = await PracticePublisher.create(now);
  const desk = await PracticeDesk.create({ origin: "https://door.practice.invalid", name: "A practice door that reads a yes", now });
  let rule: ReadRule | null = null;
  const issuer = await PracticeIssuer.create({
    origin: "https://yes.practice.invalid",
    name: "A practice issuer of a yes",
    now,
    extra: {
      "door-yes": {
        vct: PREDICATE_VCT,
        issue: async ({ holder, now: t, signer }) =>
          issuePredicateCredential({
            issuer: signer,
            holderPublicKey: holder,
            predicate: { kind: "followed", answer: true, rule: { id: rule!.body.id, version: String(rule!.body.version), hash: rule!.hash }, window: { from: iso(t - 30 * DAY), to: iso(t - DAY) } },
            restsOn: ["ab".repeat(32)],
            credentialStatus: null,
            iatUnix: t,
            expUnix: t + 365 * DAY,
          }),
      },
    },
  });
  rule = await desk.publish(
    bookingReviewRule(
      { author: desk.did },
      {
        dates: DATES,
        id: `${desk.did}/rule/a-yes-from-the-issuer`,
        title: "Show the issuer's yes",
        purpose: "A door that reads one issuer's yes under this rule's version, and nothing else.",
        criteria: [
          {
            id: "followed",
            subject: "person",
            label: "The issuer's yes under this rule",
            purpose: "The issuer read the records and said yes under this rule's version; the door reads only that yes.",
            answer: { by: "receipts", query: [{ id: "followed", format: "dc+sd-jwt", meta: { vct_values: [PRACTICE_VCT.cpdRecord] }, claims: [{ id: "hours", path: ["hours"] }] }] },
            predicate: { issuers: [{ id: issuer.did, name: "A practice issuer of a yes" }], freshDays: 31 },
            condition: { feel: "count(receipts) >= 1", types: {} },
          },
        ],
      },
    ),
  );
  const list = await publisher.list([{ did: issuer.did, label: issuer.name, dsts: [PREDICATE_VCT] }]);
  /** Copies of the yes into `wallet`, over `net`. */
  const give = async (wallet: Wallet) => {
    await wallet.trust.add(list);
    await wallet.proof.set(issuer.origin, "on", issuer.name);
    const r = await wallet.receive.accept(await wallet.receive.open(issuer.offer(["door-yes"])));
    if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  };
  return { publisher, desk, issuer, give };
}

/** A person, and a sender no list names: every record it hands over waits for the person's keep choice. */
async function strangerWorld() {
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const stranger = await PracticeIssuer.create({ origin: "https://stranger.practice.invalid", name: "A practice sender no list names", now });
  net.mount(stranger.origin, stranger.handler);
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29x-read-stranger-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(await publisher.list([]));
  await person.wallet.proof.set(stranger.origin, "on", stranger.name);
  /** A handoff of `ids` from the stranger: its keep choice, as the wallet hands it to the app. A second after the last one, so its records are new: one this wallet holds already raises no choice (KS-W4). */
  const offer = async (ids: readonly string[] = ["practice-visit"]) => {
    clock.t += 1;
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(stranger.offer([...ids])));
    if (r.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${r.status}`);
    return r.pending;
  };
  return { clock, now, net, stranger, person, wallet: person.wallet, offer };
}

describe("TM-29x's fresh read · a keep choice that names no copy key, handed back as a copy (step 3)", () => {
  test("a handoff whose records are bound to the place's own key (a work record: no copy key) is named by an unchanged copy too, as the README says a copy names its choice: serialised and read back, keep keeps it and discard discards it; a copy changed in any way is still refused, and the choice stays open", async () => {
    const w = await strangerWorld();
    const first = await w.offer();
    expect(first.copyKeys).toEqual([]);
    const kept = await w.wallet.receive.keep(JSON.parse(JSON.stringify(first)));
    expect(kept.status).toBe("stored");
    expect(isWalletError(await w.wallet.receive.keep(first).catch((e: unknown) => e), "CHOICE_ENDED")).toBe(true);

    const second = await w.offer();
    const before = w.person.inspect.snapshot();
    await w.wallet.receive.discard(structuredClone(second));
    expect(w.person.inspect.snapshot()).toBe(before);
    expect(isWalletError(await w.wallet.receive.keep(second).catch((e: unknown) => e), "CHOICE_ENDED")).toBe(true);

    const third = await w.offer();
    const changed = { ...JSON.parse(JSON.stringify(third)), counterparty: "https://elsewhere.practice.invalid" };
    expect(isWalletError(await w.wallet.receive.keep(changed).catch((e: unknown) => e), "CHOICE_ENDED")).toBe(true);
    expect((await w.wallet.receive.keep(third)).status).toBe("stored");
  });
});

describe("TM-29x's fresh read · what a page that opens its wallet twice reads (step 2's words)", () => {
  test("a page that opens its wallet a second time over the store it holds is refused, as a second tab is, and touches nothing, but is never told the wallet is open in another tab, which it is not; a second tab is still told so, in the founder's sentence; and a page whose first open failed holds nothing, so its next open is told what is wrong", async () => {
    const browser = new PracticeLocks();
    const backend = memoryWebBackend();
    const page = browser.tab();
    const wallet = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: page });
    await wallet.proof.set("https://portal.practice.invalid", "on");
    const before = [...(backend.store as unknown as { snapshot(): Map<string, Uint8Array> }).snapshot().keys()].sort();
    const twice = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: page }).catch((e: unknown) => e);
    const beside = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: browser.tab() }).catch((e: unknown) => e);
    expect({
      refused: isWalletError(twice),
      saysAnotherTab: /another tab/i.test((twice as Error).message),
      // TM-29y (ADR-0049 §3): the words are true on a phone too, so they say the wallet is open here.
      saysOpenHere: /already open here/i.test((twice as Error).message),
      beside: (beside as { code?: string }).code,
      besideWords: (beside as Error).message,
    }).toEqual({ refused: true, saysAnotherTab: false, saysOpenHere: true, beside: "OPEN_ELSEWHERE", besideWords: DEFAULT_COPY.openInAnotherTab });
    expect([...(backend.store as unknown as { snapshot(): Map<string, Uint8Array> }).snapshot().keys()].sort()).toEqual(before);
    expect(await wallet.proof.get("https://portal.practice.invalid")).toBe("on");

    // The root is gone and the vault is not: the page's open fails, gives the lock back, and fails again the same way.
    const rootless: WebBackend = { getRoot: async () => null, putRoot: backend.putRoot, store: backend.store, lockName: `${backend.lockName!}:rootless` };
    const other = browser.tab();
    const tries: (string | undefined)[] = [];
    for (let i = 0; i < 2; i++) tries.push(((await createWebWallet({ acknowledgeWeaker: true, backend: rootless, transport: null, locks: other }).catch((x: unknown) => x)) as { code?: string }).code);
    expect(tries).toEqual(["ROOT_LOST", "ROOT_LOST"]);
  });
});

/* ── outside the block, each characterised by the read, and closed by TM-29y (ADR-0049): its `NEXT:` tests turned on ── */

/** A door's decision kept on the yes (its desk on the person's list), whose log line the store refuses. */
async function aDecisionWhoseLineIsRefused() {
  const w = await guestWorld();
  const a = await w.desk("https://a.practice.invalid", "A practice reviews desk");
  await w.listDesks(a);
  refuseTheDecisionLine(w.wallet);
  const view0 = await w.wallet.doors.open(await a.request());
  const before = await keyIdsOf(w.wallet);
  const sent = await w.wallet.doors.send(view0);
  const keysLeft = (await keyIdsOf(w.wallet)).filter((k) => !before.includes(k));
  const [copy] = await decisionsOf(w.wallet);
  const lines = (await decisionLines(w.wallet)).length;
  const waiting = w.waiting();
  // The person's export, brought into a new phone, and another door that reads a decision copy as a yes.
  const { moved } = await w.moveTo();
  const [again] = await decisionsOf(moved.wallet);
  const b = await w.desk("https://b.practice.invalid", "Another practice reviews desk");
  await b.publish(readsAGrant(b.did));
  const view = await moved.wallet.doors.open(await b.request());
  const toB = again !== undefined && offered(view).includes(again.slot);
  if (toB) await moved.wallet.doors.send(view).catch(() => null);
  return { w, a, b, sent, copy, lines, keysLeft, waiting, again, toB, keysToB: keysSentTo(moved.inspect.traffic(), b.origin) };
}

describe("TM-29x's fresh read · closed by TM-29y (ADR-0049 §2): a door's decision is logged before it is held (holdPending)", () => {
  test("closed: a decision kept on the yes whose log line is refused (as a full store refuses a write) is not held at all, so the send's refusal is true: no copy, no key made for it, no entry; after an export and an import there is nothing to offer another door", async () => {
    const r = await aDecisionWhoseLineIsRefused();
    expect({ decision: r.sent.decision.status, code: r.sent.decision.status === "refused" ? r.sent.decision.code : null }).toEqual({ decision: "refused", code: "VAULT_CORRUPT" });
    expect({ held: r.copy !== undefined, lines: r.lines, keysLeft: r.keysLeft, waiting: r.waiting }).toEqual({ held: false, lines: 0, keysLeft: [], waiting: [] });
    expect({ movedHeld: r.again !== undefined, offeredToB: r.toB, keysToB: r.keysToB.length }).toEqual({ movedHeld: false, offeredToB: false, keysToB: 0 });
  });

  test("closed, the keep choice's way: a keep of an unlisted desk's decision whose line is refused holds nothing and leaves the choice open; resume leaves it, since it is live in this run, and the keep tried again keeps the copy, with its one line, as the deciding desk's", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    refuseTheDecisionLine(w.wallet);
    expect(isWalletError(await w.wallet.receive.keep(sent.decision.pending).catch((e: unknown) => e), "VAULT_CORRUPT")).toBe(true);
    expect({ held: (await decisionsOf(w.wallet)).length, lines: (await decisionLines(w.wallet)).length }).toEqual({ held: 0, lines: 0 });
    expect((await w.wallet.receive.resume()).map((x) => x.status)).toEqual([]);
    expect((await w.wallet.receive.keep(sent.decision.pending)).status).toBe("stored");
    const [copy] = await decisionsOf(w.wallet);
    expect({ mark: copy?.local.assignedVerifier, lines: (await decisionLines(w.wallet)).length, waiting: w.waiting() }).toEqual({ mark: desk.clientId, lines: 1, waiting: [] });
  });

  test("a door's decision is logged before it is held (as claimCopies logs before it marks), so a line the log refuses holds nothing: after an export and an import the copy is not held at all, and no other door is offered it or sent its key", async () => {
    const r = await aDecisionWhoseLineIsRefused();
    expect({ stillTheDoors: r.again === undefined || r.again.local.assignedVerifier === r.a.clientId, offeredToB: r.toB, keyToB: r.copy !== undefined && r.keysToB.includes(r.copy.local.boundKey!) }).toEqual({ stillTheDoors: true, offeredToB: false, keyToB: false });
  });
});

/** A stand-in for the phone's native module (as `adapters.test.ts` has one), whose writes can be held back for a moment. */
function aPhone() {
  let pair: CryptoKeyPair | null = null;
  const blobs = new Map<string, string>();
  const signing = new Map<string, CryptoKeyPair>();
  let gate: { reads: number; open: () => void; opened: Promise<void> } | null = null;
  const native: NativeRootModule = {
    isAvailable: async () => ({ available: true, reason: null }),
    create: async () => {
      if (pair !== null) throw new Error("E_EXISTS");
      pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
      return bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    },
    publicKey: async () => (pair === null ? null : bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)))),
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
    blobPut: async (name, b64) => {
      if (gate !== null) await gate.opened;
      blobs.set(name, b64);
    },
    blobGet: async (name) => {
      if (gate !== null && name === "w.log" && ++gate.reads >= 4) gate.open();
      return blobs.get(name) ?? null;
    },
    blobDelete: async (name) => {
      if (gate !== null) await gate.opened;
      blobs.delete(name);
    },
    blobList: async (prefix) => [...blobs.keys()].filter((n) => n.startsWith(prefix)),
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
  /**
   * From now, nothing is written until the log has been read four times: each of two sends reading it to check it, and
   * again to append to it. That is the order two runs with no lock in common may take; held so, it is the order they take.
   */
  const holdWrites = () => {
    let open!: () => void;
    const opened = new Promise<void>((r) => {
      open = r;
    });
    gate = { reads: 0, open, opened };
    // Never held for good: should the reads not come, the writes go after a while.
    setTimeout(open, 3000);
  };
  return { native, holdWrites, blobs };
}

/** The phone's whole store, as one comparable string: a refused open must not change it. */
const storeText = (blobs: ReadonlyMap<string, string>): string => [...blobs.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([n, v]) => `${n}=${v}`).join("\n");

/** Two wallets made over one phone's store in one process, each saying yes to its own ask at once, if the second opens. */
async function twoRunsOnOnePhone() {
  // The phone's wallet reads the device's own clock, so the practice issuer and the asks do too.
  const now = () => Math.floor(Date.now() / 1000);
  const net = new PracticeNetwork();
  const yes = await aYesIssuer(now);
  net.mount(yes.issuer.origin, yes.issuer.handler);
  const phone = aPhone();
  const first = await createExpoWallet({ native: phone.native, transport: net.transport, pinnedPublishers: [yes.publisher.did] });
  await yes.give(first);
  // The app makes its wallet a second time in the same process (a second screen, a remount).
  const storeBefore = storeText(phone.blobs);
  const made = await createExpoWallet({ native: phone.native, transport: net.transport, pinnedPublishers: [yes.publisher.did] }).catch((e: unknown) => e);
  const second = isWalletError(made) ? null : (made as Wallet);
  const untouched = storeText(phone.blobs) === storeBefore;
  if (second !== null) await second.unlock();
  const gotA = listen(net, ELSEWHERE);
  const gotB = listen(net, OTHER);
  const a = await first.present.open(await anAskTo(ELSEWHERE, "did:web:a.practice.invalid", now(), "expo-a"));
  const b = second === null ? null : await second.present.open(await anAskTo(OTHER, "did:web:b.practice.invalid", now(), "expo-b"));
  if (second !== null) phone.holdWrites();
  const settled = await Promise.allSettled([first.present.yes(a), ...(second !== null && b !== null ? [second.present.yes(b)] : [])]);
  const there = new Set(gotA.flatMap(holderKeysIn));
  return {
    refused: isWalletError(made) ? made.code : null,
    words: isWalletError(made) ? made.message : null,
    untouched,
    opened: second !== null,
    sameCopy: b !== null && a.chosen.n1 === b.chosen.n1,
    sent: settled.filter((s) => s.status === "fulfilled").length,
    shared: gotB.flatMap(holderKeysIn).filter((k) => there.has(k)).length,
    logged: (await first.log.list()).filter((e) => e.kind === "presentation").length,
    phone,
    first,
    net,
    yes,
  };
}

describe("TM-29x's fresh read · closed by TM-29y (ADR-0049 §3): two wallets over one phone's store in one process", () => {
  test("closed: an app that makes its wallet twice in one process is refused the second while the first is open (OPEN_ALREADY, in words true on a phone that never say another tab), and the refused open touches nothing; once the first is closed, a wallet made again opens over the store and reads what the first kept", async () => {
    const r = await twoRunsOnOnePhone();
    expect({ refused: r.refused, here: /already open here/i.test(r.words ?? ""), anotherTab: /another tab/i.test(r.words ?? ""), untouched: r.untouched, opened: r.opened }).toEqual({ refused: "OPEN_ALREADY", here: true, anotherTab: false, untouched: true, opened: false });
    const kept = (await r.first.records.list()).length;
    await r.first.close();
    const again = await createExpoWallet({ native: r.phone.native, transport: r.net.transport, pinnedPublishers: [r.yes.publisher.did] });
    await again.unlock();
    expect({ kept: kept > 0, again: (await again.records.list()).length }).toEqual({ kept: true, again: kept });
  }, 30_000);

  test("two wallets over one phone's store in one process never give one copy to two parties: the second is refused while the first is open (a hold for the process, which close() gives back), so the one yes sends its copy alone and the holder's log keeps its line", async () => {
    const r = await twoRunsOnOnePhone();
    expect({ shared: r.shared, logged: r.logged === r.sent }).toEqual({ shared: 0, logged: true });
  }, 30_000);
});

describe("TM-29x's fresh read · closed by TM-29y (ADR-0049 §4): a backend that names no lock, beside one that names its own", () => {
  async function twoNamesOneStore() {
    const browser = new PracticeLocks();
    const named = memoryWebBackend();
    const first = await createWebWallet({ acknowledgeWeaker: true, backend: named, transport: null, locks: browser.tab() });
    await first.proof.set("https://portal.practice.invalid", "on");
    // An app's own backend over the same store (here, a wrapper that forgot the lock's name): held under the origin's one name.
    const wrapped: WebBackend = { getRoot: named.getRoot, putRoot: named.putRoot, store: named.store };
    const second = await createWebWallet({ acknowledgeWeaker: true, backend: wrapped, transport: null, locks: browser.tab() }).catch((e: unknown) => e);
    return { named, browser, first, wrapped, second };
  }

  /** Each lock some tab holds now, as `mode name`, sorted. */
  const locksOf = (browser: PracticeLocks) => browser.heldLocks().map((l) => `${l.mode} ${l.name}`).sort();

  test("closed: a backend that names no lock, over a store another tab holds under its own name, is refused (OPEN_ELSEWHERE) and holds nothing, since the first tab holds the origin's one name shared; once the first tab's wallet is closed, it opens over the store and reads what the first kept", async () => {
    const { named, browser, first, wrapped, second } = await twoNamesOneStore();
    expect({ code: (second as { code?: string }).code, held: locksOf(browser) }).toEqual({ code: "OPEN_ELSEWHERE", held: [`exclusive ${named.lockName!}`, `shared ${STORE_LOCK}`].sort() });
    await first.close();
    expect(locksOf(browser)).toEqual([]);
    const again = await createWebWallet({ acknowledgeWeaker: true, backend: wrapped, transport: null, locks: browser.tab() });
    await again.unlock();
    expect({ choice: await again.proof.get("https://portal.practice.invalid"), held: locksOf(browser) }).toEqual({ choice: "on", held: [`exclusive ${STORE_LOCK}`] });
  });

  test("a backend that names no lock never opens beside one that holds a store under its own name, since every web wallet also takes the origin's one name (shared when its backend names its own lock, exclusive when it names none): the second tab here is refused (OPEN_ELSEWHERE)", async () => {
    const { second } = await twoNamesOneStore();
    expect(isWalletError(second, "OPEN_ELSEWHERE")).toBe(true);
  });
});

describe("TM-29x's fresh read · closed by TM-29y (ADR-0049 §5 A): a door's send refused before it leaves keeps no own-word key it made", () => {
  async function aWordRefusedOffline() {
    const w = await guestWorld({ transport: null });
    const d = await PracticeDesk.create({ origin: "https://word.practice.invalid", name: "A practice door that reads a declaration", now: w.now });
    await d.publish(readsAWord(d.did));
    const view = await w.wallet.doors.open(await d.request());
    const before = await keyIdsOf(w.wallet);
    const err = await w.wallet.doors.send(view, { ownWord: { declaration: { declared: true } } }).catch((e: unknown) => e);
    const after = await keyIdsOf(w.wallet);
    return { w, err, before, made: after.filter((k) => !before.includes(k)) };
  }

  test("closed: offline, the send is refused (OFFLINE, nothing sent), and the key made for the person's own word is removed with the refusal: no key is left that nothing names, no entry waits, and every key held before is still held", async () => {
    const r = await aWordRefusedOffline();
    const keys = await keyIdsOf(r.w.wallet);
    expect({ code: (r.err as { code?: string }).code, sent: r.w.guest.inspect.traffic().length, made: r.made.length, kept: r.before.every((k) => keys.includes(k)), waiting: r.w.waiting() }).toEqual({ code: "OFFLINE", sent: 0, made: 0, kept: true, waiting: [] });
  });

  test("a door's send refused before it leaves removes the own-word keys it made for that send, as a refused handoff removes its copy keys: none is left", async () => {
    const r = await aWordRefusedOffline();
    expect(r.made).toEqual([]);
  });
});

/* ── attacks that held, each kept as a test that says what stops it ── */

/** A person on the practice clock, holding copies of an issuer's yes. */
async function aPersonWithYeses() {
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const yes = await aYesIssuer(now);
  net.mount(yes.issuer.origin, yes.issuer.handler);
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29x-read-yes-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [yes.publisher.did] });
  await yes.give(person.wallet);
  const another = () => createHeadlessWallet({ practice: true, seed: `tm-29x-read-another-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [yes.publisher.did] });
  return { clock, now, net, yes, person, wallet: person.wallet, another };
}

describe("TM-29x's fresh read · attacks that held", () => {
  test("an import into a device that already holds a copy, of a file whose log says the copy was since shown to someone, never lets that device show it to another party: the import keeps the old record and its empty mark (as TM-29x found), and the send's check reads the holder's log, marks the copy as the log says and refuses (NOT_ANSWERABLE), so the other party never gets its key", async () => {
    const w = await aPersonWithYeses();
    const Y = "did:web:y.practice.invalid";
    const X = "did:web:x.practice.invalid";
    const second = await w.another();
    await second.wallet.importAll((await w.wallet.exportAll({ passphrase: PASSPHRASE })).text, { passphrase: PASSPHRASE });
    listen(w.net, ELSEWHERE);
    const gotX = listen(w.net, OTHER);
    // On the first device, one copy is shown to Y; then the person brings the file over again.
    const toY = await w.wallet.present.open(await anAskTo(ELSEWHERE, Y, w.now(), "y"));
    await w.wallet.present.yes(toY);
    const shown = (await w.wallet.records.get(toY.chosen.n1!))!;
    await second.wallet.importAll((await w.wallet.exportAll({ passphrase: PASSPHRASE })).text, { passphrase: PASSPHRASE });
    const there = (await second.wallet.records.list()).find((e) => e.artifact.value === shown.artifact.value)!;
    expect(there.local.assignedVerifier).toBeNull();
    // The second device answers X until its view chooses that copy (the others are X's to have).
    let refused: unknown = null;
    for (let i = 0; i < 8 && refused === null; i++) {
      const view = await second.wallet.present.open(await anAskTo(OTHER, X, w.now(), `x${i}`));
      if (view.chosen.n1 !== there.slot) {
        await second.wallet.present.yes(view);
        continue;
      }
      refused = await second.wallet.present.yes(view).catch((e: unknown) => e);
    }
    expect({ refused: isWalletError(refused, "NOT_ANSWERABLE"), mark: (await second.wallet.records.get(there.slot))!.local.assignedVerifier, keyToX: gotX.flatMap(holderKeysIn).includes(there.local.boundKey!) }).toEqual({ refused: true, mark: Y, keyToX: false });
  });

  test("a record the person deletes while a yes is being signed (here, just before its claim) is not sent: claimCopies reads each copy again and refuses one no longer held, in NOT_ANSWERABLE's words, and nothing reaches the asker (claimCopies' check that a copy is gone, reached; that it is bound to another key no code path reaches, since nothing rewrites a held copy's key)", async () => {
    const w = await aPersonWithYeses();
    const got = listen(w.net, ELSEWHERE);
    const view = await w.wallet.present.open(await anAskTo(ELSEWHERE, "did:web:a.practice.invalid", w.now(), "gone"));
    const core = (w.wallet as unknown as { core: { claimCopies: (...args: unknown[]) => Promise<void> } }).core;
    const claim = core.claimCopies.bind(core);
    core.claimCopies = async (...args: unknown[]) => {
      core.claimCopies = claim;
      await w.wallet.records.remove(view.chosen.n1!);
      return claim(...args);
    };
    const err = await w.wallet.present.yes(view).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, reached: got.length, lines: (await w.wallet.log.list()).length }).toEqual({ code: "NOT_ANSWERABLE", reached: 0, lines: 0 });
  });

  test("two settlements of one keep choice at once never both run: the choice is taken off the open list before anything is awaited, so of two keeps one keeps and the other is refused as ended, and of a keep and a discard the first wins and the other is refused; the copy, its key and the entry agree with the one that ran", async () => {
    for (const pair of [["keep", "keep"], ["keep", "discard"], ["discard", "keep"]] as const) {
      const w = await guestWorld();
      const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
      const p = sent.decision.pending;
      const settled = await Promise.allSettled(pair.map((act) => (act === "keep" ? w.wallet.receive.keep(p) : w.wallet.receive.discard(p))));
      const refused = settled.flatMap((s) => (s.status === "rejected" ? [(s.reason as { code?: string }).code] : []));
      const kept = pair[0] === "keep";
      expect({ pair, refused, held: (await decisionsOf(w.wallet)).length, key: (await keyIdsOf(w.wallet)).includes(p.copyKeys[0]!), lines: (await decisionLines(w.wallet)).length, waiting: w.waiting() }).toEqual({
        pair,
        refused: ["CHOICE_ENDED"],
        held: kept ? 1 : 0,
        key: kept,
        lines: kept ? 1 : 0,
        waiting: [],
      });
    }
  });

  test("a pending one wallet handed out names no open choice in another wallet: keep and discard there are refused (CHOICE_ENDED), with copy keys or without, and nothing is kept, written or removed there; the choice stays open where it was made", async () => {
    const w = await strangerWorld();
    const other = await createHeadlessWallet({ practice: true, seed: `tm-29x-read-other-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [] });
    for (const ids of [["practice-visit"], ["practice-yes"]] as const) {
      const p = await w.offer(ids);
      const before = other.inspect.snapshot();
      for (const act of ["keep", "discard"] as const) {
        const err = await (act === "keep" ? other.wallet.receive.keep(p) : other.wallet.receive.discard(p)).then(() => null, (e: unknown) => e);
        expect({ ids, act, refused: isWalletError(err, "CHOICE_ENDED") }).toEqual({ ids, act, refused: true });
      }
      expect(other.inspect.snapshot()).toBe(before);
      expect((await w.wallet.receive.keep(p)).status).toBe("stored");
    }
  });

  test("an export made while a door's keep choice is open and a decision waits at its desk carries neither entry, no access token and no nonce, and the backup brings back no key that only such an entry names: the new phone holds neither key, and waits for nothing", async () => {
    const w = await guestWorld();
    const unlisted = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const choice = await w.wallet.doors.send(await w.wallet.doors.open(await unlisted.request()));
    if (choice.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${choice.decision.status}`);
    const person = await w.desk("https://person.practice.invalid", "A practice desk where a person decides", true);
    await w.listDesks(person);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await person.request()))).decision.status).toBe("waiting");
    const traffic = w.guest.inspect.traffic();
    const tokens = traffic.flatMap((r) => (typeof r.headers.authorization === "string" ? [r.headers.authorization.replace(/^Bearer /, "")] : []));
    const proofs = traffic.filter((r) => r.method === "POST" && new URL(r.url).pathname === "/credential").map((r) => decodeJws((JSON.parse(r.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!)!);
    const nonces = proofs.map((p) => p.payload.nonce as string);
    const waitKey = didOfJwk(proofs.find((p) => p.payload.aud === person.origin)!.header.jwk as never)!;
    const { text, moved } = await w.moveTo();
    const movedKeys = await keyIdsOf(moved.wallet);
    expect({
      tokens: tokens.length > 0 && tokens.every((t) => !text.includes(t)),
      nonces: nonces.length === 2 && nonces.every((n) => !text.includes(n)),
      keys: [choice.decision.pending.copyKeys[0]!, waitKey].filter((k) => movedKeys.includes(k)),
      entries: [...moved.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd.")),
    }).toEqual({ tokens: true, nonces: true, keys: [], entries: [] });
    // And on the first phone, the choice is still open and the wait still waits.
    expect((await w.wallet.receive.keep(choice.decision.pending)).status).toBe("stored");
  });
});

describe("TM-29x's fresh read · what a refused keep says (step 3's words)", () => {
  test("a pending this wallet did not hand out (here a copy of an open choice, changed) is refused in words that never say the choice is no longer open, which the wallet did not see: the choice is open, and the very pending then keeps it; the words still say nothing was changed", async () => {
    const w = await strangerWorld();
    const p = await w.offer(["practice-yes"]);
    const changed = { ...p, copyKeys: [...p.copyKeys, "did:kash:not-a-key-this-wallet-holds"] };
    const err = await w.wallet.receive.keep(changed).catch((e: unknown) => e);
    expect({ refused: isWalletError(err, "CHOICE_ENDED"), saysNotOpen: /isn't open any more|no longer open/i.test((err as Error).message), saysNothingChanged: /nothing was changed/i.test((err as Error).message) }).toEqual({ refused: true, saysNotOpen: false, saysNothingChanged: true });
    expect((await w.wallet.receive.keep(p)).status).toBe("stored");
  });
});

describe("TM-29x's fresh read · attacks that held: the send lock is never held across the transport", () => {
  test("a yes whose answer never comes holds no lock: once its copy is claimed, a second yes, to another party, is sent at once with another copy, since the lock is held for the claim's few writes alone", async () => {
    const w = await aPersonWithYeses();
    w.net.mount(ELSEWHERE, () => new Promise(() => undefined));
    const gotB = listen(w.net, OTHER);
    const a = await w.wallet.present.open(await anAskTo(ELSEWHERE, "did:web:a.practice.invalid", w.now(), "never"));
    void w.wallet.present.yes(a).catch(() => null);
    // Once the first has claimed its copy (it is marked), its transport is all that is left, and it never answers.
    for (let i = 0; i < 200 && (await w.wallet.records.get(a.chosen.n1!))!.local.assignedVerifier === null; i++) await new Promise((r) => setTimeout(r, 5));
    const b = await w.wallet.present.open(await anAskTo(OTHER, "did:web:b.practice.invalid", w.now(), "free"));
    await w.wallet.present.yes(b);
    expect({ claimed: (await w.wallet.records.get(a.chosen.n1!))!.local.assignedVerifier, reached: gotB.length, another: b.chosen.n1 !== a.chosen.n1 }).toEqual({ claimed: "did:web:a.practice.invalid", reached: 1, another: true });
  });
});
