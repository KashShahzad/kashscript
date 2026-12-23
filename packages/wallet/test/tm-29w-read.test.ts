/**
 * TM-29w's fresh read (ADR-0047, its dated note *the fresh read*): the block's six, attacked by a session that built
 * none of it.
 *
 * Each hole found inside the block has its test here, committed failing before its fix. What lies outside the block is
 * characterised by a passing test, and what a block closing it must do is a skipped `NEXT:` test that fails when
 * unskipped. An attack that held is kept as a test that says what stops it.
 *
 * TM-29x (ADR-0048) closed the three `NEXT:` tests, each turned on and renamed to what then holds, and the
 * characterisations they pinned became tests of what holds after. Its own tests are in the `TM-29x` blocks. The third
 * (two runs over one store) was closed once the founder answered on a second tab (ADR-0048's dated note).
 */

import { describe, expect, test } from "bun:test";
import { ASK_FORMAT, askRequest, credentialCopySha256, issuePredicateCredential, PREDICATE_VCT, type Ask, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { decodeJws, didOfJwk } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { ERROR_MESSAGES, isWalletError, type WalletError } from "../src/errors";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeLocks, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { BlobStore, HardwareRoot, HttpRequest, WalletPlatform } from "../src/platform";
import { DEFAULT_COPY, openWallet, type AskView, type DoorView, type PendingRecords, type Wallet } from "../src/index";
import { MemoryStore } from "../src/adapters/memory-store";
import { newAgreementKeyPair, softwareRoot } from "../src/adapters/software-root";
import { createWebWallet, indexedDbBackend, memoryWebBackend, STORE_LOCK, type WebBackend, type WebLocks } from "../src/web";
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

describe("TM-29w's fresh read · two sends at once (older than the block: closed by TM-29x, ADR-0048 §2)", () => {
  test("closed: of two asks said yes to at once, each opened before either was sent, one is sent and the other is refused before the transport has it, in words that say nothing was sent and to open the request again; opened again, it sends another fresh copy, so the two parties hold no key in common. After an ask and a door at once, the copy's mark and the holder's log name the same party. One after the other, the second is refused, as before", async () => {
    const w = await yesDoor();
    const gotA = listen(w.net, ELSEWHERE);
    const gotB = listen(w.net, OTHER);
    const toB = async (n: number) => askRequest(anAsk("did:web:b.practice.invalid", w.now()), { nonce: `an-other-ask-nonce-${n}-0123456789`, responseUri: `${OTHER}/response` });
    const a = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 3));
    const b = await w.wallet.present.open(await toB(3));
    expect(a.chosen.n1).toBe(b.chosen.n1);
    const settled = await Promise.allSettled([w.wallet.present.yes(a), w.wallet.present.yes(b)]);
    const lost = settled.findIndex((s) => s.status === "rejected");
    const err = lost === -1 ? null : (settled[lost] as PromiseRejectedResult).reason;
    expect({ sent: settled.filter((s) => s.status === "fulfilled").length, reached: gotA.length + gotB.length, code: err?.code, words: err?.message }).toEqual({
      sent: 1,
      reached: 1,
      code: "NOT_ANSWERABLE",
      words: ERROR_MESSAGES.NOT_ANSWERABLE,
    });
    expect({ nothingSent: /nothing was sent/i.test(ERROR_MESSAGES.NOT_ANSWERABLE), openAgain: /open the request again/i.test(ERROR_MESSAGES.NOT_ANSWERABLE) }).toEqual({ nothingSent: true, openAgain: true });
    // As the words say: the refused request, opened again, is offered another fresh copy, and that one is sent.
    const again = await w.wallet.present.open(lost === 0 ? await unsignedAsk(w, "did:web:a.practice.invalid", 33) : await toB(33));
    expect(again.chosen.n1).not.toBe(a.chosen.n1);
    await w.wallet.present.yes(again);
    const there = new Set(gotA.flatMap(holderKeysIn));
    expect({ reached: gotA.length + gotB.length, shared: gotB.flatMap(holderKeysIn).filter((k) => there.has(k)) }).toEqual({ reached: 2, shared: [] });

    // An ask and a door at once: whichever is refused wrote nothing, so the mark and the log agree.
    const d = await yesDoor();
    const r = await twoAtOnce(d, "an ask and the door");
    const marks = (await d.yeses()).flatMap((e) => (e.local.assignedVerifier === null ? [] : [e.local.assignedVerifier]));
    const logged = (await d.wallet.log.list()).flatMap((e) => (e.kind === "presentation" ? [e.verifier] : []));
    expect({ refused: r.refused, marks: marks.length, agree: marks[0] === logged[0], logged: logged.length }).toEqual({ refused: ["NOT_ANSWERABLE"], marks: 1, agree: true, logged: 1 });

    // One after the other, the copy is marked before the second reads it, and the second is refused.
    const s = await yesDoor();
    listen(s.net, ELSEWHERE);
    listen(s.net, OTHER);
    const first = await s.wallet.present.open(await unsignedAsk(s, "did:web:a.practice.invalid", 4));
    const second = await s.wallet.present.open(await askRequest(anAsk("did:web:b.practice.invalid", s.now()), { nonce: "an-other-ask-nonce-4-0123456789", responseUri: `${OTHER}/response` }));
    await s.wallet.present.yes(first);
    expect(isWalletError(await s.wallet.present.yes(second).catch((e) => e), "NOT_ANSWERABLE")).toBe(true);
  });

  test("two sends at once never give one copy to two parties: each copy is read again, logged and then marked under one lock per wallet at onSending, and a send whose copy became another's is refused before the transport has it (NOT_ANSWERABLE); the log keeps the one sent's line", async () => {
    for (const which of ["two asks", "an ask and the door"] as const) {
      const r = await twoAtOnce(await yesDoor(), which);
      expect({ which, refused: r.refused, shared: r.shared, logged: r.logged }).toEqual({ which, refused: ["NOT_ANSWERABLE"], shared: [], logged: 1 });
    }
  });
});

/** The holder's own log, reached as the wallet's own code reaches it: to write a line as a stopped send would leave it. */
const logOf = (wallet: unknown) => (wallet as { core: { log: { append(...entries: readonly PresentationLogEntry[]): Promise<void> } } }).core.log;

describe("TM-29x · the holder's log, one append at a time, and the log first (step 1, ADR-0048 §2)", () => {
  test("two notes that an ask asked too much, made at once, keep both lines, and so do a yes and a note at once: no writer drops another's line", async () => {
    const w = await yesDoor();
    listen(w.net, ELSEWHERE);
    const a = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 7));
    const b = await w.wallet.present.open(await unsignedAsk(w, "did:web:b.practice.invalid", 8));
    await Promise.all([w.wallet.present.noteExcessive(a, ["R1-predicates-only"]), w.wallet.present.noteExcessive(b, ["R1-predicates-only"])]);
    expect((await w.wallet.log.list()).map((e) => e.kind)).toEqual(["excessive-ask", "excessive-ask"]);
    await Promise.all([w.wallet.present.yes(a), w.wallet.present.noteExcessive(b, ["R1-predicates-only"], "It asked again.")]);
    expect((await w.wallet.log.list()).map((e) => e.kind).sort()).toEqual(["excessive-ask", "excessive-ask", "excessive-ask", "presentation"]);
  });

  test("a copy the holder's log names as another party's while its mark was never written (an app stopped between the log line and the mark) is not sent: refused in NOT_ANSWERABLE's words, marked as the log says, and the request opened again sends another copy", async () => {
    const w = await yesDoor();
    const got = listen(w.net, ELSEWHERE);
    const view = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 9));
    const copy = (await w.yeses()).find((e) => e.slot === view.chosen.n1)!;
    const someoneElse = "did:web:someone-else.practice.invalid";
    await logOf(w.wallet).append({
      kind: "presentation",
      atUnix: w.now(),
      verifier: someoneElse,
      relationship: copy.local.boundKey!,
      ask: { key: view.request.kash_ask.key, version: view.request.kash_ask.version, sha256: view.request.kash_ask_sha256 },
      credentials: [{ vct: PREDICATE_VCT, copySha256: await credentialCopySha256(copy.artifact.value as string) }],
      disclosed: [],
      attachedRecordIds: [],
      linkedByHolder: false,
    });
    const err = await w.wallet.present.yes(view).catch((e) => e);
    expect({ code: (err as { code?: string }).code, reached: got.length, mark: (await w.wallet.records.get(copy.slot))!.local.assignedVerifier }).toEqual({
      code: "NOT_ANSWERABLE",
      reached: 0,
      mark: someoneElse,
    });
    const again = await w.wallet.present.open(await unsignedAsk(w, "did:web:a.practice.invalid", 10));
    expect(again.chosen.n1).not.toBe(copy.slot);
    await w.wallet.present.yes(again);
    expect(got.length).toBe(1);
  });
});

describe("TM-29w's fresh read · two runs of the app over one store (step 2's design, closed by TM-29x at the founder's answer)", () => {
  test("closed: a second tab over the same store, opened while the first is collecting the copy, is refused before it reads anything, in one sentence (OPEN_ELSEWHERE): the store, the first tab's waiting entry and the traffic are as they were, and the first tab's copy is kept", async () => {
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
    const before = { store: w.guest.inspect.snapshot(), waiting: w.waiting(), sent: w.guest.inspect.traffic().length };
    // A second tab opens while the first is collecting the copy, as a person may open the app twice.
    const err = await w.guest.anotherTab().catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, words: (err as Error).message }).toEqual({ code: "OPEN_ELSEWHERE", words: DEFAULT_COPY.openInAnotherTab });
    expect({ store: w.guest.inspect.snapshot(), waiting: w.waiting(), sent: w.guest.inspect.traffic().length }).toEqual(before);
    release();
    expect((await sending).decision.status).toBe("stored");
  });

  test("a second tab over the same store leaves the first tab's live entries alone, and the copy that comes is kept: the store is held by one run at a time (on the web, a Web Lock held for the life of the tab), so a second tab never opens, and only a run that holds the store reads an entry as an earlier run's", async () => {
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
    // `reopen()` is the app closed and opened again (TM-29x); a second tab beside a live first is `anotherTab()`.
    const second: unknown = await w.guest.anotherTab().catch((e: unknown) => e);
    if (!isWalletError(second)) await (second as Wallet).receive.resume();
    release();
    expect({ second: isWalletError(second, "OPEN_ELSEWHERE"), decision: (await sending).decision.status }).toEqual({ second: true, decision: "stored" });
  });
});

/** A web backend whose every touch is counted: a tab whose wallet never opens must touch nothing. */
function countedBackend(inner: WebBackend = memoryWebBackend()) {
  const calls: string[] = [];
  const store: BlobStore = {
    put: async (n, b) => {
      calls.push(`put ${n}`);
      return inner.store.put(n, b);
    },
    get: async (n) => {
      calls.push(`get ${n}`);
      return inner.store.get(n);
    },
    delete: async (n) => {
      calls.push(`delete ${n}`);
      return inner.store.delete(n);
    },
    list: async (p) => {
      calls.push(`list ${p}`);
      return inner.store.list(p);
    },
  };
  const backend: WebBackend = {
    getRoot: async () => {
      calls.push("getRoot");
      return inner.getRoot();
    },
    putRoot: async (pair) => {
      calls.push("putRoot");
      return inner.putRoot(pair);
    },
    store,
    ...(inner.lockName !== undefined ? { lockName: inner.lockName } : {}),
  };
  return { backend, calls };
}

const practiceRootInfo = { strength: "practice", where: "memory", unlock: "none", weaker: true, text: "Practice keys." } as const;

describe("TM-29x · one run at a store (step 2, ADR-0048's dated note, at the founder's answer on a second tab)", () => {
  test("a run whose platform says another run holds the store never opens: OPEN_ELSEWHERE, in the copy's one sentence, before it reads, writes or sends anything", async () => {
    const calls: string[] = [];
    const inner = new MemoryStore();
    const store: BlobStore = {
      put: async (n, b) => {
        calls.push(`put ${n}`);
        return inner.put(n, b);
      },
      get: async (n) => {
        calls.push(`get ${n}`);
        return inner.get(n);
      },
      delete: async (n) => {
        calls.push(`delete ${n}`);
        return inner.delete(n);
      },
      list: async (p) => {
        calls.push(`list ${p}`);
        return inner.list(p);
      },
    };
    const platform: WalletPlatform = {
      roots: {
        open: async () => {
          calls.push("root open");
          return null;
        },
        create: async () => {
          calls.push("root create");
          return softwareRoot(await newAgreementKeyPair(), practiceRootInfo);
        },
      },
      store,
      random: async (n) => {
        calls.push("random");
        return crypto.getRandomValues(new Uint8Array(n));
      },
      now: () => PRACTICE_T0,
      transport: async () => {
        calls.push("send");
        return { status: 500, text: "" };
      },
      holdStore: async () => null,
    };
    const err = await openWallet(platform).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, words: (err as Error).message, calls }).toEqual({ code: "OPEN_ELSEWHERE", words: DEFAULT_COPY.openInAnotherTab, calls: [] });
  });

  test("a run that holds its store keeps it for as long as it runs, and a run that holds it and then fails to open gives it back", async () => {
    let givenBack = 0;
    const store = new MemoryStore();
    let root: HardwareRoot | null = null;
    const platform = (): WalletPlatform => ({
      roots: {
        open: async () => root,
        create: async () => {
          root = await softwareRoot(await newAgreementKeyPair(), practiceRootInfo);
          return root;
        },
      },
      store,
      random: async (n) => crypto.getRandomValues(new Uint8Array(n)),
      now: () => PRACTICE_T0,
      transport: null,
      holdStore: async () => () => {
        givenBack += 1;
      },
    });
    await (await openWallet(platform())).proof.set("https://portal.practice.invalid", "on");
    expect(givenBack).toBe(0);
    // The root is gone and the vault is not: this run cannot open, so it holds nothing.
    root = null;
    const err = await openWallet(platform()).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, givenBack }).toEqual({ code: "ROOT_LOST", givenBack: 1 });
  });

  test("on the web, a second tab over one store is refused before it touches the store, the first tab works on, and once the first tab closes a new one opens: one Web Lock per store, with the origin's one name shared beside it since TM-29y, each asked once with ifAvailable and held for the life of the tab", async () => {
    const browser = new PracticeLocks();
    const { backend, calls } = countedBackend();
    const first = browser.tab();
    const wallet = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: first });
    await wallet.proof.set("https://portal.practice.invalid", "on");
    // Since TM-29y (ADR-0049 §4) the tab holds the origin's one name too, shared, beside the store's own.
    expect(browser.heldNames()).toEqual([STORE_LOCK, backend.lockName!].sort());
    const touched = calls.length;
    const err = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: browser.tab() }).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, words: (err as Error).message, touched: calls.length }).toEqual({ code: "OPEN_ELSEWHERE", words: DEFAULT_COPY.openInAnotherTab, touched });
    // The same tab opening its wallet a second time is a second run too, refused in its own words since TM-29x's fresh
    // read (OPEN_ALREADY): no other tab need be open.
    const twice = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: first }).catch((e: unknown) => e);
    expect({ twice: isWalletError(twice, "OPEN_ALREADY"), touched: calls.length }).toEqual({ twice: true, touched });
    expect(await wallet.proof.get("https://portal.practice.invalid")).toBe("on");
    first.close();
    expect(browser.heldNames()).toEqual([]);
    const again = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: browser.tab() });
    await again.unlock();
    expect({ choice: await again.proof.get("https://portal.practice.invalid"), held: browser.heldNames() }).toEqual({ choice: "on", held: [STORE_LOCK, backend.lockName!].sort() });
  });

  test("on the web, a tab whose wallet fails to open holds nothing: the lock is given back, so the next tab is told what is wrong, not that the wallet is open elsewhere", async () => {
    const browser = new PracticeLocks();
    const inner = memoryWebBackend();
    const made = browser.tab();
    await createWebWallet({ acknowledgeWeaker: true, backend: inner, transport: null, locks: made });
    made.close();
    // The root is gone and the vault is not: this browser cleared one and not the other.
    const rootless: WebBackend = { getRoot: async () => null, putRoot: inner.putRoot, store: inner.store, lockName: inner.lockName! };
    const tries: (string | undefined)[] = [];
    for (let i = 0; i < 2; i++) {
      const e = await createWebWallet({ acknowledgeWeaker: true, backend: rootless, transport: null, locks: browser.tab() }).catch((x: unknown) => x);
      tries.push((e as { code?: string }).code);
    }
    expect({ tries, held: browser.heldNames() }).toEqual({ tries: ["ROOT_LOST", "ROOT_LOST"], held: [] });
  });

  test("on the web, without the Web Locks API the wallet does not open, in words, and touches nothing; nor where the browser rejects the request: it never guesses that it is alone", async () => {
    // Bun has no `navigator.locks`, as a browser outside a secure context has none.
    expect((globalThis as { navigator?: { locks?: unknown } }).navigator?.locks).toBeUndefined();
    const { backend, calls } = countedBackend();
    const missing = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null }).catch((e: unknown) => e);
    const rejecting: WebLocks = { request: () => Promise.reject(Object.assign(new Error("the document is not fully active"), { name: "InvalidStateError" })) };
    const rejected = await createWebWallet({ acknowledgeWeaker: true, backend, transport: null, locks: rejecting }).catch((e: unknown) => e);
    expect({ missing: (missing as { code?: string }).code, rejected: (rejected as { code?: string }).code, calls }).toEqual({ missing: "RUNTIME_UNSUPPORTED", rejected: "RUNTIME_UNSUPPORTED", calls: [] });
    expect({ missing: (missing as WalletError).detail?.includes("Web Locks"), rejected: (rejected as WalletError).detail?.includes("InvalidStateError") }).toEqual({ missing: true, rejected: true });
  });

  test("on the web, two stores under two names are both open, each in its own tab; a backend that names no lock is held under one name for the whole origin, so (since TM-29y, ADR-0049 §4) it is refused while they are open, and opens once their tabs close", async () => {
    const browser = new PracticeLocks();
    const a = memoryWebBackend();
    const b = memoryWebBackend();
    const ta = browser.tab();
    const tb = browser.tab();
    await createWebWallet({ acknowledgeWeaker: true, backend: a, transport: null, locks: ta });
    await createWebWallet({ acknowledgeWeaker: true, backend: b, transport: null, locks: tb });
    expect(indexedDbBackend("one").lockName).not.toBe(indexedDbBackend("two").lockName);
    const unnamed = (): WebBackend => {
      const m = memoryWebBackend();
      return { getRoot: m.getRoot, putRoot: m.putRoot, store: m.store };
    };
    const beside = await createWebWallet({ acknowledgeWeaker: true, backend: unnamed(), transport: null, locks: browser.tab() }).catch((e: unknown) => e);
    expect({ code: (beside as { code?: string }).code, held: browser.heldNames() }).toEqual({ code: "OPEN_ELSEWHERE", held: [a.lockName!, b.lockName!, STORE_LOCK].sort() });
    ta.close();
    tb.close();
    await createWebWallet({ acknowledgeWeaker: true, backend: unnamed(), transport: null, locks: browser.tab() });
    const err = await createWebWallet({ acknowledgeWeaker: true, backend: unnamed(), transport: null, locks: browser.tab() }).catch((e: unknown) => e);
    expect({ code: (err as { code?: string }).code, held: browser.heldNames() }).toEqual({ code: "OPEN_ELSEWHERE", held: [STORE_LOCK] });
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

describe("TM-29w's fresh read · a keep choice handed back changed (older than the block, TM-29i's: closed by TM-29x, ADR-0048 §4)", () => {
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

  test("closed: keep keeps the pending the wallet made, whatever the app hands back: with its record swapped for another the person holds and its key for the person's key with the host, the door's decision is kept all the same, on the key proved for it, as the door's (d62(d)3)", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const pending = sent.decision.pending;
    const other = (await w.wallet.records.list()).find((e) => e.artifact.kind === "countersign-bundle")!;
    const changed = { ...pending, items: pending.items.map((i) => ({ ...i, record: { manifest: other.manifest, artifact: other.artifact }, local: { ...i.local, boundKey: other.local.boundKey } })) };
    expect((await w.wallet.receive.keep(changed)).status).toBe("stored");
    const copy = (await w.wallet.records.list()).find((e) => e.manifest.type.tag === DECISION_VCT);
    expect({ kept: copy !== undefined, key: copy?.local.boundKey, assigned: copy?.local.assignedVerifier }).toEqual({ kept: true, key: pending.copyKeys[0], assigned: desk.clientId });
  });

  test("keep takes the door, the key and the log line from the keep choice the wallet made (its own text of the pending, and its choice entry), never from what the app hands back: the copy is kept as the door's and logged so, whatever the pending says", async () => {
    const r = await aChoice();
    expect({ assigned: r.assigned, logged: r.logged }).toEqual({ assigned: r.desk.clientId, logged: 1 });
  });
});

/** Every key the wallet holds, by its identifier. */
const keyIdsOf = async (wallet: unknown): Promise<readonly string[]> =>
  (await (wallet as { core: { keys: { list(): Promise<readonly { keyId: string }[]> } } }).core.keys.list()).map((k) => k.keyId);

/**
 * A guest whose list names one desk (its decision kept on its own key) and not another (its decision waits for the keep
 * choice): with the person's key for the host, bound to the booking they hold, as the two keys a choice must never take.
 */
async function aChoiceBesideKeptKeys() {
  const w = await guestWorld();
  const listed = await w.desk("https://listed.practice.invalid", "A practice reviews desk on the list");
  await w.listDesks(listed);
  const kept = await w.wallet.doors.send(await w.wallet.doors.open(await listed.request()));
  if (kept.decision.status !== "stored") throw new Error(`expected the listed desk's decision kept, got ${kept.decision.status}`);
  const unlisted = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
  const sent = await w.wallet.doors.send(await w.wallet.doors.open(await unlisted.request()));
  if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
  const held = await w.wallet.records.list();
  const others = [held.find((e) => e.manifest.type.tag === DECISION_VCT)!.local.boundKey!, held.find((e) => e.artifact.kind === "countersign-bundle")!.local.boundKey!];
  const state = async () => ({ keys: await keyIdsOf(w.wallet), records: (await w.wallet.records.list()).length, log: (await w.wallet.log.list()).length, waiting: w.waiting() });
  return { ...w, pending: sent.decision.pending, own: sent.decision.pending.copyKeys[0]!, others, state };
}

describe("TM-29x · a keep choice is the wallet's own (step 3, ADR-0048 §4)", () => {
  test("discard removes only the keys the wallet named for that choice: the very pending handed back with a held decision's key and the person's key for the host added to its copy keys removes neither, and the choice's own key and entry go", async () => {
    const t = await aChoiceBesideKeptKeys();
    (t.pending.copyKeys as string[]).push(...t.others);
    await t.wallet.receive.discard(t.pending);
    const after = await keyIdsOf(t.wallet);
    expect({ others: t.others.filter((k) => after.includes(k)).length, own: after.includes(t.own), waiting: t.waiting() }).toEqual({ others: 2, own: false, waiting: [] });
  });

  test("a pending this wallet did not hand out (one naming more keys than the choice, one naming only others, and one written by hand from a record the person holds) is refused by keep and by discard alike: nothing is kept, written or removed, and the choice it imitates stays open", async () => {
    const t = await aChoiceBesideKeptKeys();
    const before = await t.state();
    const bundle = (await t.wallet.records.list()).find((e) => e.artifact.kind === "countersign-bundle")!;
    const imitations: PendingRecords[] = [
      { ...t.pending, copyKeys: [t.own, ...t.others] },
      { ...t.pending, copyKeys: t.others },
      { counterparty: t.pending.counterparty, unlistedIssuers: [], items: [{ record: { manifest: bundle.manifest, artifact: bundle.artifact }, local: { ...bundle.local, assignedVerifier: null }, needsKeep: false }], copyKeys: [], log: [] },
    ];
    for (const [i, p] of imitations.entries()) {
      for (const act of ["keep", "discard"] as const) {
        const err = await (act === "keep" ? t.wallet.receive.keep(p) : t.wallet.receive.discard(p)).then(() => null, (e: unknown) => e);
        expect({ i, act, refused: isWalletError(err, "CHOICE_ENDED") }).toEqual({ i, act, refused: true });
      }
    }
    expect(await t.state()).toEqual(before);
    expect((await t.wallet.receive.keep(t.pending)).status).toBe("stored");
  });

  test("a keep that held its copy and then failed (here the store refused to clear the choice's entry; since TM-29y a line the log refuses holds nothing, ADR-0049 §2) leaves the choice open, and a discard after it never removes the key the held copy is bound to", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const key = sent.decision.pending.copyKeys[0]!;
    // The keep logs and holds its copy, and then the store refuses, once, to clear the choice's entry.
    const vault = (w.wallet as unknown as { core: { vault: { remove(name: string): Promise<void> } } }).core.vault;
    const remove = vault.remove.bind(vault);
    vault.remove = async (name: string) => {
      if (!name.startsWith("w.wd.")) return remove(name);
      vault.remove = remove;
      throw new Error("the store refused the write");
    };
    expect(await w.wallet.receive.keep(sent.decision.pending).then(() => null, (e: unknown) => (e as Error).message)).toBe("the store refused the write");
    expect((await w.wallet.records.list()).some((e) => e.local.boundKey === key)).toBe(true);
    await w.wallet.receive.discard(sent.decision.pending);
    expect(await keyIdsOf(w.wallet)).toContain(key);
  });

  test("a keep whose line the log refuses (here the log already names the copy's key under another party) holds nothing and leaves the choice open, and a discard after it removes the key, which no held copy is bound to (TM-29y, ADR-0049 §2)", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const key = sent.decision.pending.copyKeys[0]!;
    await logOf(w.wallet).append({ kind: "presentation", atUnix: w.now(), verifier: "did:web:someone-else.practice.invalid", relationship: key, ask: null, credentials: [], disclosed: [], attachedRecordIds: [], linkedByHolder: false });
    expect(isWalletError(await w.wallet.receive.keep(sent.decision.pending).catch((e) => e), "VAULT_CORRUPT")).toBe(true);
    expect((await w.wallet.records.list()).some((e) => e.local.boundKey === key)).toBe(false);
    await w.wallet.receive.discard(sent.decision.pending);
    expect(await keyIdsOf(w.wallet)).not.toContain(key);
  });

  test("a keep choice that ended in this run (its 30 days) is closed: discard refuses it as keep does, and nothing more is removed", async () => {
    const w = await guestWorld();
    const desk = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    const t0 = w.clock.t;
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    w.clock.t = t0 + 30 * DAY;
    expect((await w.wallet.receive.resume()).map((r) => (r.status === "ended" ? r.reason : r.status))).toEqual(["not-chosen"]);
    const keys = await keyIdsOf(w.wallet);
    for (const act of ["discard", "keep"] as const) {
      const err = await (act === "keep" ? w.wallet.receive.keep(sent.decision.pending) : w.wallet.receive.discard(sent.decision.pending)).then(() => null, (e: unknown) => e);
      expect({ act, refused: isWalletError(err, "CHOICE_ENDED") }).toEqual({ act, refused: true });
    }
    expect(await keyIdsOf(w.wallet)).toEqual(keys);
  });
});
