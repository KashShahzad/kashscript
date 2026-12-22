/**
 * TM-29w's fresh read (ADR-0047, its dated note *the fresh read*): the block's six, attacked by a session that built
 * none of it.
 *
 * Each hole found inside the block has its test here, committed failing before its fix. What lies outside the block is
 * characterised by a passing test, and what a block closing it must do is a skipped `NEXT:` test that fails when
 * unskipped. An attack that held is kept as a test that says what stops it.
 */

import { describe, expect, test } from "bun:test";
import { ASK_FORMAT, askRequest, issuePredicateCredential, PREDICATE_VCT, type Ask } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { decodeJws, didOfJwk } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { ERROR_MESSAGES, isWalletError } from "../src/errors";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { HttpRequest } from "../src/platform";
import type { AskView, DoorView } from "../src/index";
import { acceptAndHold, hostBooking } from "./helpers";
import { makeTestVerifier } from "./x509-builder";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

/** Another origin: whoever an app, or a request, would send the answer to instead. */
const ELSEWHERE = "https://elsewhere.practice.invalid";
const ASKER = "https://ask.practice.invalid";

/** Every holder key an answer's `vp_token` showed: each SD-JWT's `cnf`, by its `did:kash`, as the desk names them. */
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

/** A door whose one criterion an issuer's yes answers (a predicate, KS-Q1), naming the issuer (as TM-29r's read has it). */
const readsAYes = (author: string, issuer: string) =>
  bookingReviewRule(
    { author },
    {
      dates: DATES,
      id: `${author}/rule/a-yes-from-the-issuer`,
      title: "Show the issuer's yes",
      purpose: "A door that reads one issuer's yes under this rule's version, and nothing else.",
      criteria: [
        {
          id: "followed",
          subject: "person",
          label: "The issuer's yes under this rule",
          purpose: "The issuer read the records and said yes under this rule's version; the door reads only that yes.",
          answer: { by: "receipts", query: [{ id: "followed", format: "dc+sd-jwt", meta: { vct_values: [PRACTICE_VCT.cpdRecord] }, claims: [{ id: "hours", path: ["hours"] }] }] },
          predicate: { issuers: [{ id: issuer, name: "A practice issuer of a yes" }], freshDays: 31 },
          condition: { feel: "count(receipts) >= 1", types: {} },
        },
      ],
    },
  );

/** An ask (presentation §1) for the issuer's yes, naming `who` as the verifier: anyone can write one. */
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

/** A person holding copies of an issuer's yes, and the door that reads it, signing its requests (TM-29r's read's world). */
async function yesDoor() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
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
  rule = await desk.publish(readsAYes(desk.did, issuer.did));
  for (const h of [desk, issuer]) net.mount(h.origin, h.handler);
  const list = await publisher.list([
    { did: issuer.did, label: issuer.name, dsts: [PREDICATE_VCT] },
    { did: desk.did, label: desk.name, dsts: [DECISION_VCT] },
  ]);
  desk.trustLists = [await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: now() })];
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29w-read-yes-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(issuer.origin, "on", issuer.name);
  const r = await person.wallet.receive.accept(await person.wallet.receive.open(issuer.offer(["door-yes"])));
  if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  const yeses = async () => (await person.wallet.records.list()).filter((e) => e.manifest.type.tag === PREDICATE_VCT);
  return { clock, now, net, desk, issuer, rule, person, wallet: person.wallet, yeses };
}

type YesDoor = Awaited<ReturnType<typeof yesDoor>>;

/** A verifier that signs its asks under `x509_hash:` (OpenID4VP §5.9.3), answered at its own address. */
async function signingAsker(w: YesDoor) {
  const v = await makeTestVerifier(["ask.practice.invalid"]);
  const clientId = `x509_hash:${v.hash}`;
  let n = 0;
  const fields = async () => askRequest(anAsk(clientId, w.now()), { nonce: `a-signed-ask-nonce-${++n}-0123456789`, responseUri: `${ASKER}/response` });
  return {
    clientId,
    got: listen(w.net, ASKER),
    ask: async () => ({ client_id: clientId, request: await v.sign({}, await fields()) }),
  };
}

/** An unsigned ask naming `who`, answered at `ELSEWHERE`: anyone can write one. */
const unsignedAsk = (w: YesDoor, who: string, n: number) => askRequest(anAsk(who, w.now()), { nonce: `an-elsewhere-ask-nonce-${n}-0123456789`, responseUri: `${ELSEWHERE}/response` });

describe("TM-29w's fresh read · the yes sends only the view the wallet made, as it made it (step 5, d62(d)3)", () => {
  test("a checked view pointed elsewhere, and an unsigned ask's view renamed as the checked verifier's, send nothing: no fresh copy reaches another address marked as that verifier's, so the verifier's next checked ask is never offered a key someone else holds", async () => {
    for (const how of ["the checked view, pointed elsewhere", "the checked view, changed in place", "an unsigned ask's view, renamed"] as const) {
      const w = await yesDoor();
      const asker = await signingAsker(w);
      const got = listen(w.net, ELSEWHERE);
      let view: AskView;
      if (how === "an unsigned ask's view, renamed") {
        const unsigned = await w.wallet.present.open(await unsignedAsk(w, w.desk.did, 1));
        view = { ...unsigned, request: { ...unsigned.request, client_id: asker.clientId } };
      } else {
        const checked = await w.wallet.present.open(await asker.ask());
        if (how === "the checked view, pointed elsewhere") view = { ...checked, reply: { ...checked.reply, responseUri: `${ELSEWHERE}/response` } };
        else {
          (checked.reply as { responseUri: string }).responseUri = `${ELSEWHERE}/response`;
          view = checked;
        }
      }
      // A fresh copy, kept as no one's: the checks on kept copies never see it.
      expect((await w.wallet.records.get(view.chosen.n1!))!.local.assignedVerifier).toBeNull();
      const err = await w.wallet.present.yes(view).catch((e) => e);
      // The verifier's own checked ask, after.
      await w.wallet.present.yes(await w.wallet.present.open(await asker.ask()));
      const there = new Set(got.flatMap(holderKeysIn));
      const shared = asker.got.flatMap(holderKeysIn).filter((k) => there.has(k));
      expect({ how, refused: isWalletError(err, "REQUEST_INVALID"), elsewhere: got.length, shared }).toEqual({ how, refused: true, elsewhere: 0, shared: [] });
    }
  });

  test("an unsigned ask's view renamed as the door's full client identifier sends nothing, so the door's own signed request is never offered a key another address holds", async () => {
    const w = await yesDoor();
    const got = listen(w.net, ELSEWHERE);
    const unsigned = await w.wallet.present.open(await unsignedAsk(w, w.desk.did, 2));
    const err = await w.wallet.present.yes({ ...unsigned, request: { ...unsigned.request, client_id: w.desk.clientId } }).catch((e) => e);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()))).status).toBe("sent");
    const there = new Set(got.flatMap(holderKeysIn));
    expect({ refused: isWalletError(err, "REQUEST_INVALID"), elsewhere: got.length, shared: w.desk.received[0]!.holderKeys.filter((k) => there.has(k)) }).toEqual({ refused: true, elsewhere: 0, shared: [] });
  });
});

/** The guest of TM-29i's read: a booking a host countersigned, and review desks that read it (TM-29i's read's world). */
async function guestWorld(opts: { readonly hardwareSigning?: boolean } = {}) {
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
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29w-read-guest-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did], ...(opts.hardwareSigning === true ? { hardwareSigning: true } : {}) });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  /** Every name in the store that holds a waiting decision. */
  const waiting = () => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."));
  return { clock, now, net, publisher, booking, guest, wallet: guest.wallet, desk, listDesks, waiting };
}

const offered = (view: DoorView): readonly string[] => view.checklist.rows.flatMap((r) => r.receipts);

describe("TM-29w's fresh read · the words say what happened, and claim nothing the wallet did not see", () => {
  test("a wait the wallet ended itself never says the door did not send its decision: here the desk decided on the first day, and the app was simply not opened for 30 days, so the wallet never asked", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk", true);
    await w.listDesks(desk);
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    // The desk decides at once; the decision is ready to be collected from then on.
    await desk.decide(0, "yes");
    w.clock.t = t0 + 30 * DAY;
    const [r] = await w.wallet.receive.resume();
    if (r?.status !== "ended") throw new Error(`expected the wait to end, got ${r?.status}`);
    expect({ reason: r.reason, names: r.words.includes(new URL(desk.origin).host) && /\b30 days\b/.test(r.words), blames: /didn't send|did not send|didn't answer|never answered/.test(r.words) }).toEqual({
      reason: "no-answer",
      names: true,
      blames: false,
    });
  });

  test("a send the door answered 500 says only what holds after: a countersigned record it carried is still offered to the next door (it cannot be given a new key, and showing it links, by the person's choice), so the words never say none of it will be offered to anyone else", async () => {
    const w = await guestWorld();
    const a = await w.desk("https://a.practice.invalid", "A practice reviews desk");
    const b = await w.desk("https://b.practice.invalid", "Another practice reviews desk");
    w.net.mount(a.origin, async (req) => {
      const res = await a.handler(req);
      return req.method === "POST" && new URL(req.url).pathname === "/door" ? json(500, { error: "server_error" }) : res;
    });
    const err = await w.wallet.doors.send(await w.wallet.doors.open(await a.request())).catch((e) => e);
    expect(isWalletError(err, "SEND_UNCONFIRMED")).toBe(true);
    expect(a.received.length).toBe(1);
    const bundle = (await w.wallet.records.list()).find((e) => e.artifact.kind === "countersign-bundle")!;
    // By design (d62(d)3's honest limit): the record links, and the next door is offered it too.
    expect(offered(await w.wallet.doors.open(await b.request()))).toContain(bundle.slot);
    expect((err as Error).message).toBe(ERROR_MESSAGES.SEND_UNCONFIRMED);
    expect(/none of it will be offered/.test(ERROR_MESSAGES.SEND_UNCONFIRMED)).toBe(false);
  });
});

const OTHER = "https://other.practice.invalid";

/**
 * Two yeses at once, to two parties, each opened before either was sent: both read the same fresh copy as no one's
 * before either marks it, since the mark comes at `onSending`, after the signing. Older than TM-29w (before it, the mark
 * came after the answer, a wider window); step 6 narrowed it and did not close it.
 */
async function twoAtOnce(w: YesDoor, which: "two asks" | "an ask and the door") {
  const gotA = listen(w.net, ELSEWHERE);
  const a = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 3));
  const refused = (settled: readonly PromiseSettledResult<unknown>[]) => settled.flatMap((s) => (s.status === "rejected" ? [(s.reason as { code?: string }).code ?? String(s.reason)] : []));
  const logged = async () => (await w.wallet.log.list()).filter((e) => e.kind === "presentation").length;
  if (which === "two asks") {
    const gotB = listen(w.net, OTHER);
    const b = await w.wallet.present.open(await askRequest(anAsk("did:web:b.practice.invalid", w.now()), { nonce: "an-other-ask-nonce-0123456789", responseUri: `${OTHER}/response` }));
    const sameCopy = a.chosen.n1 === b.chosen.n1;
    const settled = await Promise.allSettled([w.wallet.present.yes(a), w.wallet.present.yes(b)]);
    const there = new Set(gotA.flatMap(holderKeysIn));
    return { sameCopy, refused: refused(settled), shared: gotB.flatMap(holderKeysIn).filter((k) => there.has(k)), logged: await logged() };
  }
  const door = await w.wallet.doors.open(await w.desk.request());
  const sameCopy = offered(door).includes(a.chosen.n1!);
  const settled = await Promise.allSettled([w.wallet.present.yes(a), w.wallet.doors.send(door)]);
  const there = new Set(gotA.flatMap(holderKeysIn));
  return { sameCopy, refused: refused(settled), shared: (w.desk.received[0]?.holderKeys ?? []).filter((k) => there.has(k)), logged: await logged() };
}

describe("TM-29w's fresh read · two sends at once (older than the block: characterised, not fixed)", () => {
  test("today two asks said yes to at once, each opened before either was sent, both send the one fresh copy they both chose, and two parties hold one holder key (d62(d)3); the holder's log, written read-then-write, keeps only one of the two. An ask and a door at once are stopped only by the log's own check, whose words say the records can't be read; one after the other, the second is refused", async () => {
    expect(await twoAtOnce(await yesDoor(), "two asks")).toEqual({ sameCopy: true, refused: [], shared: [expect.any(String)], logged: 1 });
    // The door's send reaches its log line after the ask's is written: the log refuses one copy under two verifiers.
    expect(await twoAtOnce(await yesDoor(), "an ask and the door")).toEqual({ sameCopy: true, refused: ["VAULT_CORRUPT"], shared: [], logged: 1 });
    // One after the other, the copy is marked before the second reads it, and the second is refused.
    const w = await yesDoor();
    listen(w.net, ELSEWHERE);
    listen(w.net, OTHER);
    const a = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 4));
    const b = await w.wallet.present.open(await askRequest(anAsk("did:web:b.practice.invalid", w.now()), { nonce: "an-other-ask-nonce-4-0123456789", responseUri: `${OTHER}/response` }));
    await w.wallet.present.yes(a);
    expect(isWalletError(await w.wallet.present.yes(b).catch((e) => e), "NOT_ANSWERABLE")).toBe(true);
  });

  test.skip("NEXT: two sends at once never give one copy to two parties: each copy's assignment is read again and marked, and the log written, under one lock per wallet at onSending; a send whose copy became another's is refused before the transport has it, in words that say so, and the log keeps both", async () => {
    for (const which of ["two asks", "an ask and the door"] as const) {
      const r = await twoAtOnce(await yesDoor(), which);
      expect({ which, refused: r.refused, shared: r.shared, logged: r.logged }).toEqual({ which, refused: ["NOT_ANSWERABLE"], shared: [], logged: 1 });
    }
  });
});

describe("TM-29w's fresh read · two runs of the app over one store (step 2's design: characterised, the founder's question)", () => {
  test("today a second run over the same store (two tabs of the web wallet both open its one IndexedDB) reads the first run's live entry as left by an earlier run: its resume clears the entry and its key while the first run's credential request is out, and the copy the desk then hands back is lost", async () => {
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
    w.net.mount(desk.origin, async (req) => {
      const res = await desk.handler(req);
      if (req.method !== "POST" || new URL(req.url).pathname !== "/credential") return res;
      reached();
      await gate;
      return res;
    });
    const sending = w.wallet.doors.open(await desk.request()).then((view) => w.wallet.doors.send(view));
    await out;
    // A second tab opens while the first is collecting the copy, and resumes, as an app does when it opens.
    const second = await w.guest.reopen();
    expect((await second.receive.resume()).map((r) => (r.status === "ended" ? r.reason : r.status))).toEqual(["not-arrived"]);
    release();
    const sent = await sending;
    expect({ decision: sent.decision.status, kept: (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT).length, waiting: w.waiting() }).toEqual({ decision: "refused", kept: 0, waiting: [] });
  });

  test.skip("NEXT: a second run over the same store leaves the first run's live entries alone, and the copy that comes is kept: the store is held by one run at a time (on the web, a lock held for the life of the tab), and an entry is read as left by an earlier run only by the run that holds it", async () => {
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
    w.net.mount(desk.origin, async (req) => {
      const res = await desk.handler(req);
      if (req.method !== "POST" || new URL(req.url).pathname !== "/credential") return res;
      reached();
      await gate;
      return res;
    });
    const sending = w.wallet.doors.open(await desk.request()).then((view) => w.wallet.doors.send(view));
    await out;
    const second = await w.guest.reopen();
    await second.receive.resume();
    release();
    expect((await sending).decision.status).toBe("stored");
  });
});

/** The sealed store of a wallet, reached as its own code reaches it: to write an entry as no version of this code would. */
const storeOf = (wallet: unknown) => (wallet as { core: { vault: { get(name: string): Promise<unknown>; put(name: string, v: unknown): Promise<void> } } }).core.vault;

/** A person's decision waiting at a desk that never decides and never ends the transaction itself. */
async function aWait() {
  const w = await guestWorld();
  const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk", true);
  await w.listDesks(desk);
  w.net.mount(desk.origin, async (req) => (req.method === "POST" && new URL(req.url).pathname === "/deferred" ? json(202, { interval: 60 }) : desk.handler(req)));
  const t0 = w.clock.t;
  expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
  const statuses = async () => (await w.wallet.receive.resume()).map((r) => (r.status === "ended" ? r.reason : r.status));
  return { ...w, desk, t0, statuses };
}

describe("TM-29w's fresh read · a wait that never ends, or ends early (step 1)", () => {
  test("held, as a limit: the 30 days are counted on the device's own clock, which is all the wallet has. A clock set back after the yes lengthens the wait by as much, and one set forward ends it early; neither lets it run for ever", async () => {
    const back = await aWait();
    // Set back ten days after the yes: the wait now ends when the clock reads 30 days after the yes.
    back.clock.t = back.t0 - 10 * DAY;
    expect(await back.statuses()).toEqual(["waiting"]);
    back.clock.t = back.t0 + 30 * DAY - 1;
    expect(await back.statuses()).toEqual(["waiting"]);
    back.clock.t = back.t0 + 30 * DAY;
    expect(await back.statuses()).toEqual(["no-answer"]);
    const forward = await aWait();
    // Set forward a month by mistake, a day after the yes: the wait ends then.
    forward.clock.t = forward.t0 + DAY + 30 * DAY;
    expect(await forward.statuses()).toEqual(["no-answer"]);
  });

  test("an entry whose start is not a number (written by no version of this code: a later version's, or damage) is read as a version-1 entry is, begun when first read and kept so, and ends 30 days after: it never waits for ever", async () => {
    const w = await aWait();
    const store = storeOf(w.wallet);
    const [name] = w.waiting();
    await store.put(name!, { ...((await store.get(name!)) as Record<string, unknown>), begunAtUnix: "the day of the yes" });
    w.clock.t = w.t0 + 10 * DAY;
    expect(await w.statuses()).toEqual(["waiting"]);
    expect(await store.get(name!)).toMatchObject({ v: 2, kind: "transaction", begunAtUnix: w.t0 + 10 * DAY });
    w.clock.t = w.t0 + 40 * DAY - 1;
    expect(await w.statuses()).toEqual(["waiting"]);
    w.clock.t = w.t0 + 40 * DAY;
    expect(await w.statuses()).toEqual(["no-answer"]);
    expect(w.waiting()).toEqual([]);
  });
});

/** Every credential request the wallet sent to `origin`: its key proof, decoded. */
const proofsTo = (w: Awaited<ReturnType<typeof guestWorld>>, origin: string) =>
  w.guest.inspect
    .traffic()
    .filter((r) => new URL(r.url).origin === origin && r.method === "POST" && new URL(r.url).pathname === "/credential")
    .map((r) => decodeJws((JSON.parse(r.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!)!);

describe("TM-29w's fresh read · attacks that held", () => {
  test("the copy's key proof, at the yes and at each ask again, in software and in the chip: a header of alg, typ and jwk alone (no kid), a jwk of public members alone, and a body of aud (the issuer), a numeric iat and the desk's nonce alone (OpenID4VCI 1.0 F.1; RFC 7515 §4.1.3; RFC 8037 §2)", async () => {
    for (const chip of [false, true]) {
      const w = await guestWorld({ hardwareSigning: chip });
      const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
      await w.listDesks(desk);
      const answers = [503];
      w.net.mount(desk.origin, async (req) => (req.method === "POST" && new URL(req.url).pathname === "/credential" && answers.length > 0 ? json(answers.shift()!, {}) : desk.handler(req)));
      expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
      w.clock.t += 60;
      expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
      const proofs = proofsTo(w, desk.origin);
      expect(proofs).toHaveLength(2);
      const jwkMembers = chip ? ["crv", "kty", "x", "y"] : ["crv", "kty", "x"];
      for (const p of proofs) {
        expect({
          chip,
          header: Object.keys(p.header).sort(),
          typ: p.header.typ,
          alg: p.header.alg,
          jwk: Object.keys(p.header.jwk as Record<string, unknown>).sort(),
          body: Object.keys(p.payload).sort(),
          aud: p.payload.aud,
          iat: typeof p.payload.iat,
        }).toEqual({ chip, header: ["alg", "jwk", "typ"], typ: "openid4vci-proof+jwt", alg: chip ? "ES256" : "EdDSA", jwk: jwkMembers, body: ["aud", "iat", "nonce"], aud: desk.origin, iat: "number" });
      }
      // One key, proved twice to this desk alone, and the copy kept on it.
      expect(new Set(proofs.map((p) => didOfJwk(p.header.jwk as never))).size).toBe(1);
      expect((await w.wallet.records.list()).find((e) => e.manifest.type.tag === DECISION_VCT)!.local.boundKey).toBe(didOfJwk(proofs[0]!.header.jwk as never));
    }
  });

  test("a copy a door kept and answered 500 for stays that door's after an export and an import, rebuilt from the holder's own log: the door's signed request is offered it again, an unsigned ask never", async () => {
    const w = await yesDoor();
    w.net.mount(w.desk.origin, async (req) => {
      const res = await w.desk.handler(req);
      return req.method === "POST" && new URL(req.url).pathname === "/door" ? json(500, { error: "server_error" }) : res;
    });
    const err = await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request())).catch((e) => e);
    expect(isWalletError(err, "SEND_UNCONFIRMED")).toBe(true);
    const shown = (await w.yeses()).find((e) => e.local.assignedVerifier === w.desk.clientId)!;
    const { text } = await w.wallet.exportAll({ passphrase: "a practice passphrase" });
    const moved = await createHeadlessWallet({ practice: true, seed: `tm-29w-read-moved-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [] });
    await moved.wallet.importAll(text, { passphrase: "a practice passphrase" });
    const again = (await moved.wallet.records.list()).find((e) => e.artifact.value === shown.artifact.value)!;
    expect(again.local.assignedVerifier).toBe(w.desk.clientId);
    w.net.mount(w.desk.origin, w.desk.handler);
    expect(offered(await moved.wallet.doors.open(await w.desk.request()))).toContain(again.slot);
    expect((await moved.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 5))).chosen.n1).not.toBe(again.slot);
  });

  test("opening a checked ask, and an unsigned one, and saying no to both, stores no byte and sends nothing (d49): the views the wallet made are remembered in memory alone", async () => {
    const w = await yesDoor();
    const asker = await signingAsker(w);
    const before = w.person.inspect.snapshot();
    const traffic = w.person.inspect.traffic().length;
    const checked = await w.wallet.present.open(await asker.ask());
    const unsigned = await w.wallet.present.open(await unsignedAsk(w, w.desk.did, 6));
    w.wallet.present.no(checked);
    w.wallet.present.no(unsigned);
    expect({ stored: w.person.inspect.snapshot() === before, sent: w.person.inspect.traffic().length - traffic, asker: asker.got.length }).toEqual({ stored: true, sent: 0, asker: 0 });
  });
});

describe("TM-29w's fresh read · a keep choice handed back changed (older than the block, TM-29i's: characterised, not fixed)", () => {
  /** A desk the person's list does not name hands its decision back: the keep choice is the app's to hand back. */
  async function aChoice() {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const pending = sent.decision.pending;
    // The app hands it back with the copy's assignment emptied and the log line dropped.
    const changed = { ...pending, items: pending.items.map((i) => ({ ...i, local: { ...i.local, assignedVerifier: null } })), log: [] };
    expect((await w.wallet.receive.keep(changed)).status).toBe("stored");
    const copy = (await w.wallet.records.list()).find((e) => e.manifest.type.tag === DECISION_VCT)!;
    const logged = (await w.wallet.log.list()).filter((e) => e.kind === "presentation" && e.verifier === desk.clientId && e.credentials.some((c) => c.vct === DECISION_VCT)).length;
    return { desk, assigned: copy.local.assignedVerifier, logged };
  }

  test("today keep holds the door's decision with whatever local fields the app hands back: emptied, the copy is kept as no one's and logged as no one's, so any other door's request may be offered a key the deciding desk holds (d62(d)3)", async () => {
    expect(await aChoice()).toMatchObject({ assigned: null, logged: 0 });
  });

  test.skip("NEXT: keep takes the door, the key and the log line from the choice entry the wallet wrote (it names the door), never from what the app hands back: the copy is kept as the door's and logged so, whatever the pending says", async () => {
    const r = await aChoice();
    expect({ assigned: r.assigned, logged: r.logged }).toEqual({ assigned: r.desk.clientId, logged: 1 });
  });
});
