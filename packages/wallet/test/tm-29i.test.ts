/**
 * TM-29i — a decision's copy reaches the wallet by OpenID4VCI, bound to a key the wallet proves there, one key for
 * one copy (ADR-0044, adopted as recommended by the founder's ruling of 2026-12-22). The answer at a door carries
 * OpenID4VP's own `vp_token` and `state` and nothing of ours; the desk's reply carries an offer; the wallet redeems it
 * for that door's one copy, with a key made for it after the token endpoint answers. Every test here is one of the
 * ADR's §5, named by its number, and was seen failing on the tree before its code (or says it is a guard that held).
 */

import { describe, expect, test } from "bun:test";
import { verifyTrustList, type EncryptedKeyBackup } from "@kashscript/attest/holder";
import { DECISION_VCT, readDecision, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { keyEncodings } from "../src/core";
import { decryptKeyBackup } from "../src/crypto/jwe";
import type { KeyEntry } from "../src/keys";
import { readings } from "../src/transport";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0, type Handler } from "../src/headless";
import { json } from "../src/headless/practice/network";
import { DEFAULT_COPY, fill, type Wallet } from "../src/index";
import { acceptAndHold, hostBooking } from "./helpers";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

/** Every key the wallet holds — read from its core, as the other door tests read it. */
const keysOf = (wallet: Wallet): Promise<readonly KeyEntry[]> => (wallet as unknown as { core: { keys: { list(): Promise<readonly KeyEntry[]> } } }).core.keys.list();
const decisionsOf = async (wallet: Wallet) => (await wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);

/** A desk's handler with its answers to one path rewritten on their way back to the wallet. */
const rewriting = (handler: Handler, path: string, rewrite: (body: Record<string, unknown>, status: number) => Record<string, unknown>): Handler => async (req) => {
  const res = await handler(req);
  if (req.method !== "POST" || new URL(req.url).pathname !== path) return res;
  return json(res.status, rewrite(JSON.parse(res.text) as Record<string, unknown>, res.status));
};

/** A door that reads, as a yes, a review right its own desk granted: where a decision copy could be offered again. */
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

/**
 * A guest who accepted a host's delivered booking, and review desks whose rule names the listing a review is of
 * (`kash.rule@1.5.0`). Each desk recognises the host's book for its work records (TM-29h, finding 4), so the packet's
 * derivation resolves the listing. The guest's pinned list names each desk for its decisions.
 */
async function world(opts: { readonly hardwareSigning?: boolean; readonly batchSize?: number } = {}) {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });

  /**
   * A review desk at `origin`. With `person`, its rule sends every packet to a person (`automaticYes: false`); with
   * `deferredLifetimeSec`, a decision waiting on that person can be collected for that long (else the desk's 30 days).
   */
  const desk = async (origin: string, name: string, person = false, deferredLifetimeSec?: number): Promise<{ readonly desk: PracticeDesk; readonly rule: ReadRule }> => {
    const d = await PracticeDesk.create({ origin, name, now, ...(deferredLifetimeSec !== undefined ? { deferredLifetimeSec } : {}) });
    d.trustLists = [hosts];
    const base = bookingReviewAboutRule({ author: d.did }, { dates: DATES });
    const rule = await d.publish(person ? { ...base, id: `${d.did}/rule/booking-review-listing-person`, outcome: { ...base.outcome, automaticYes: false } } : base);
    net.mount(d.origin, d.handler);
    return { desk: d, rule };
  };

  const guest = await createHeadlessWallet({
    practice: true,
    seed: "tm-29i",
    now,
    transport: net.transport,
    pinnedPublishers: [publisher.did],
    ...(opts.hardwareSigning === true ? { hardwareSigning: true } : {}),
    ...(opts.batchSize !== undefined ? { batchSize: opts.batchSize } : {}),
  });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  const { keyId: guestKey } = await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  /** The guest's list: these desks, each for its decisions — so a copy from one is kept without asking. */
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  const listing = `${booking.host.did}/listing/practice-room`;
  return { clock, now, net, publisher, booking, listing, guestKey, guest, wallet: guest.wallet, desk, listDesks };
}

describe("TM-29i (13) · the practice desk decides under a rule that names its record", () => {
  test("its one copy is issued beside the packet's derivation, names the listing in the asking door's copy, and binds the key proved for it", async () => {
    const w = await world({ batchSize: 1 });
    const { desk, rule } = await w.desk("https://reviews.practice.invalid", "A practice reviews desk");
    await w.listDesks(desk);
    // The reply's offer is taken out on its way back, so that only this test redeems it — through `receive`, as a place's offer.
    let offer: unknown;
    w.net.mount(desk.origin, async (req) => {
      const res = await desk.handler(req);
      if (req.method !== "POST" || new URL(req.url).pathname !== "/door") return res;
      const body = JSON.parse(res.text) as Record<string, unknown>;
      offer = body.decision_offer;
      delete body.decision_offer;
      return json(res.status, body);
    });
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect((sent.answer as { route: string }).route).toBe("automatic-yes");
    expect(typeof offer).toBe("string");

    await w.wallet.proof.set(desk.origin, "on", desk.name);
    const got = await w.wallet.receive.accept(await w.wallet.receive.open(offer as string));
    expect(got.status).toBe("stored");
    const copies = (await w.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    expect(copies.length).toBe(1);
    const read = await readDecision(copies[0]!.artifact.value as string, { nowSec: w.now(), rule });
    expect(read?.ok).toBe(true);
    expect(read?.decision.outcome).toBe("yes");
    // The asking door's copy names the listing the packet's evidence resolved (TM-29h (6)) …
    expect(read?.decision.about).toEqual({ id: w.listing });
    // … and binds the key the wallet proved for it, never one the packet showed (TM-29h (5)).
    expect(read?.holder).toBe(copies[0]!.local.boundKey);
    expect(desk.received[0]!.holderKeys).toEqual([w.guestKey]);
    expect(desk.received[0]!.holderKeys).not.toContain(read?.holder);
  });
});

const REVIEWS = "https://reviews.practice.invalid";
const OTHER_REVIEWS = "https://other-reviews.practice.invalid";

describe("TM-29i · at a door whose rule names its record, the yes keeps that door's one decision copy", () => {
  test("(1) a yes stores one decision copy, bound to a key made for it — said in the door's view before sending, the per-place switch untouched", async () => {
    const w = await world();
    const { desk, rule } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const view = await w.wallet.doors.open(await desk.request());
    expect(view.decisionComesBack.length).toBeGreaterThan(20);
    const before = await keysOf(w.wallet);

    const sent = await w.wallet.doors.send(view);
    expect(sent.status).toBe("sent");
    const copies = await decisionsOf(w.wallet);
    expect(copies.length).toBe(1);
    const copy = copies[0]!;
    expect(sent.decision).toEqual({ status: "stored", slots: [copy.slot] });
    // Made for it: the one key the send added, a copy key, the one the copy binds.
    const made = (await keysOf(w.wallet)).filter((k) => !before.some((b) => b.keyId === k.keyId));
    expect(made.map((k) => k.keyId)).toEqual([copy.local.boundKey!]);
    expect(made[0]!.purpose).toBe("copy");
    const read = await readDecision(copy.artifact.value as string, { nowSec: w.now(), rule });
    expect(read?.ok).toBe(true);
    expect(read?.holder).toBe(copy.local.boundKey);
    expect(read?.decision.about).toEqual({ id: w.listing });
    // The copy is that door's alone, and the holder's own log says so — which is what keeps it so after a move.
    expect(copy.local.assignedVerifier).toBe(desk.clientId);
    const logged = (await w.wallet.log.list()).filter((e) => e.kind === "presentation" && e.relationship === copy.local.boundKey);
    expect(logged.map((e) => (e.kind === "presentation" ? e.verifier : null))).toEqual([desk.clientId]);
    // Q3: the yes at the door covered keeping this one copy; the switch for the desk's place was not asked or set.
    expect(await w.wallet.proof.get(desk.origin)).toBe("unset");
  });

  test("(2) that key is none the packet showed — not the desk's holder keys, not any key in the vp_token — and the only one proved to the desk", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    const copy = (await decisionsOf(w.wallet))[0]!;
    const key = (await keysOf(w.wallet)).find((k) => k.keyId === copy.local.boundKey)!;
    expect(desk.received[0]!.holderKeys).not.toContain(key.keyId);
    expect(key.keyId).not.toBe(w.guestKey);
    const answer = w.guest.inspect.traffic().find((r) => r.url === `${desk.origin}/door`)!;
    const shown = readings(answer);
    for (const enc of keyEncodings(key.keyId, key.publicKey)) expect({ enc, inThePacket: shown.includes(enc) }).toEqual({ enc, inThePacket: false });
    expect(desk.provedKeys).toEqual([key.keyId]);
  });

  test("(3) in the chip where there is one: the copy's key is P-256, with custody hardware", async () => {
    const w = await world({ hardwareSigning: true });
    const { desk, rule } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    const key = (await keysOf(w.wallet)).find((k) => k.keyId === copy.local.boundKey)!;
    expect({ alg: key.alg, custody: key.custody, purpose: key.purpose }).toEqual({ alg: "ES256", custody: "hardware", purpose: "copy" });
    const read = await readDecision(copy.artifact.value as string, { nowSec: w.now(), rule });
    expect(read?.ok).toBe(true);
    expect(read?.holder).toBe(key.keyId);
  });

  test("(4) two decisions at two doors get two keys, and neither copy is ever offered to the other door", async () => {
    const w = await world();
    const a = await w.desk(REVIEWS, "A practice reviews desk");
    const b = await w.desk(OTHER_REVIEWS, "Another practice reviews desk");
    await w.listDesks(a.desk, b.desk);
    for (const d of [a, b]) expect((await w.wallet.doors.send(await w.wallet.doors.open(await d.desk.request()))).decision.status).toBe("stored");
    const copies = await decisionsOf(w.wallet);
    expect(copies.length).toBe(2);
    const copyA = copies.find((c) => c.manifest.issuer === a.desk.did)!;
    const copyB = copies.find((c) => c.manifest.issuer === b.desk.did)!;
    expect(copyA.local.boundKey).not.toBe(copyB.local.boundKey);
    expect([copyA.local.assignedVerifier, copyB.local.assignedVerifier]).toEqual([a.desk.clientId, b.desk.clientId]);
    expect(a.desk.provedKeys).toEqual([copyA.local.boundKey!]);
    expect(b.desk.provedKeys).toEqual([copyB.local.boundKey!]);
    // Each door then asks for a review right it granted, as a yes: its checklist is offered its own copy, never the other's.
    for (const [d, mine, theirs] of [
      [a, copyA, copyB],
      [b, copyB, copyA],
    ] as const) {
      await d.desk.publish(readsAGrant(d.desk.did));
      const view = await w.wallet.doors.open(await d.desk.request());
      const offered = view.checklist.rows.flatMap((r) => r.receipts);
      expect(offered).toContain(mine.slot);
      expect(offered).not.toContain(theirs.slot);
    }
  });

  test("(5, first half) one key, one copy: a reply binding a second credential to the key is refused, and leaves no key behind", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    // Between the desk and the wallet, the credential endpoint's answer carries its one copy twice: two credentials, one key.
    w.net.mount(desk.origin, rewriting(desk.handler, "/credential", (body) => ({ ...body, credentials: [...(body.credentials as unknown[]), ...(body.credentials as unknown[])] })));
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    // The answer arrived; only the copy was refused.
    expect(sent.status).toBe("sent");
    expect(sent.decision).toMatchObject({ status: "refused", code: "RECORD_REFUSED" });
    expect(await decisionsOf(w.wallet)).toEqual([]);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
  });

  test("(6) an offer from an origin other than the door's response_uri is refused unopened, and no key is made — by value or by reference", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    // A genuine place elsewhere, which would hand over a record to anyone holding its offer.
    const elsewhere = await PracticeIssuer.create({ origin: "https://elsewhere.practice.invalid", name: "Another place", now: w.now });
    w.net.mount(elsewhere.origin, elsewhere.handler);
    await w.listDesks(desk);
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    for (const offer of [elsewhere.offer(["practice-yes"]), `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(`${elsewhere.origin}/offers/1`)}`]) {
      w.net.mount(desk.origin, rewriting(desk.handler, "/door", (body) => ({ ...body, decision_offer: offer })));
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      expect(sent.status).toBe("sent");
      expect(sent.decision).toMatchObject({ status: "refused", code: "OFFER_ORIGIN" });
    }
    expect(w.guest.inspect.traffic().some((r) => new URL(r.url).origin === elsewhere.origin)).toBe(false);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
    expect(await w.wallet.records.list()).toHaveLength(1);
  });

  test("(9) the door's post carries vp_token and state and nothing else, and the copy's redemption only OpenID4VCI's own fields", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const traffic = w.guest.inspect.traffic();
    const answer = traffic.find((r) => r.url === `${desk.origin}/door`)!;
    expect([...new URLSearchParams(answer.body!).keys()].sort()).toEqual(["state", "vp_token"]);
    const token = traffic.find((r) => r.url === `${desk.origin}/token`)!;
    expect([...new URLSearchParams(token.body!).keys()].sort()).toEqual(["grant_type", "pre-authorized_code"]);
    const credential = traffic.find((r) => r.url === `${desk.origin}/credential`)!;
    const body = JSON.parse(credential.body!) as { proofs: { jwt: string[] } };
    expect(Object.keys(body).sort()).toEqual(["credential_configuration_id", "proofs"]);
    expect(Object.keys(body.proofs)).toEqual(["jwt"]);
    expect(body.proofs.jwt).toHaveLength(1);
    expect(traffic.some((r) => readings(r).includes("decision_key"))).toBe(false);
  });

  test("(10, a guard that held) a no at such a door sends nothing, writes nothing and makes no key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const view = await w.wallet.doors.open(await desk.request());
    const stored = w.guest.inspect.snapshot();
    const sentBefore = w.guest.inspect.traffic().length;
    const keys = (await keysOf(w.wallet)).map((k) => k.keyId);
    w.wallet.doors.no(view);
    expect(w.guest.inspect.snapshot()).toBe(stored);
    expect(w.guest.inspect.traffic().length).toBe(sentBefore);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(keys);
    expect(desk.received.length).toBe(0);
  });

  test("(11) a door whose reply carries no offer is sent as today, with decision none, and no key is made", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    w.net.mount(desk.origin, rewriting(desk.handler, "/door", ({ decision_offer: _offer, ...rest }) => rest));
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toEqual({ status: "none" });
    expect((sent.answer as { route: string }).route).toBe("automatic-yes");
    expect(await decisionsOf(w.wallet)).toEqual([]);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
    expect((await w.wallet.log.list()).some((e) => e.kind === "presentation" && e.verifier === desk.clientId)).toBe(true);
  });

  test("(a guard) the desk checks the key's proof: a proof whose signature does not check gets no copy, and its key is removed", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    // On its way to the desk, the proof's signature is changed by one character.
    w.net.mount(desk.origin, async (req) => {
      if (req.method !== "POST" || new URL(req.url).pathname !== "/credential") return desk.handler(req);
      const body = JSON.parse(req.body!) as { proofs: { jwt: string[] } };
      const [h, p, s] = body.proofs.jwt[0]!.split(".");
      const flipped = `${s!.slice(0, 10)}${s![10] === "A" ? "B" : "A"}${s!.slice(11)}`;
      return desk.handler({ ...req, body: JSON.stringify({ ...body, proofs: { jwt: [`${h}.${p}.${flipped}`] } }) });
    });
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "ISSUER_REFUSED" });
    expect(desk.provedKeys).toEqual([]);
    expect(await decisionsOf(w.wallet)).toEqual([]);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
  });

  test("a copy from a desk no pinned list names waits for the guest's choice: kept, it is that door's in the log; discarded, its key goes", async () => {
    for (const choice of ["keep", "discard"] as const) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      const before = (await keysOf(w.wallet)).map((k) => k.keyId);
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a choice, got ${sent.decision.status}`);
      expect(sent.decision.pending.unlistedIssuers).toEqual([desk.did]);
      expect(await decisionsOf(w.wallet)).toEqual([]);
      if (choice === "keep") {
        expect((await w.wallet.receive.keep(sent.decision.pending)).status).toBe("stored");
        const copy = (await decisionsOf(w.wallet))[0]!;
        expect(copy.local.assignedVerifier).toBe(desk.clientId);
        expect((await w.wallet.log.list()).some((e) => e.kind === "presentation" && e.relationship === copy.local.boundKey && e.verifier === desk.clientId)).toBe(true);
      } else {
        await w.wallet.receive.discard(sent.decision.pending);
        expect(await decisionsOf(w.wallet)).toEqual([]);
        expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
      }
    }
  });
});

/** Whether any stored byte, as written, holds `text` — the store holds only sealed blobs and their random names. */
const inTheStore = (blobs: ReadonlyMap<string, Uint8Array>, text: string): boolean => [...blobs.values()].some((b) => Buffer.from(b).includes(Buffer.from(text)));

describe("TM-29i · a person's decision comes later, from the deferred endpoint, bound to the key first proved", () => {
  test("(7) a person's decision waits: the 202 is kept sealed, asked again no sooner than its interval, and the copy comes bound to the key first proved", async () => {
    const w = await world();
    const { desk, rule } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect((sent.answer as { route: string }).route).toBe("to-a-person");
    if (sent.decision.status !== "waiting") throw new Error(`a person decides: expected waiting, got ${sent.decision.status}`);
    expect(sent.decision.counterparty).toBe(desk.origin);
    const firstWait = sent.decision.notBeforeUnix;
    const interval = firstWait - w.now();
    expect(interval).toBeGreaterThan(0);
    expect(await decisionsOf(w.wallet)).toEqual([]);
    // One key was proved, and it stays for its copy.
    expect(desk.provedKeys).toHaveLength(1);
    const key = desk.provedKeys[0]!;
    expect((await keysOf(w.wallet)).some((k) => k.keyId === key)).toBe(true);
    expect([...w.guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."))).toHaveLength(1);

    // Before its interval, resume sends nothing.
    const quiet = w.guest.inspect.traffic().length;
    w.clock.t += interval - 1;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "waiting", counterparty: desk.origin, notBeforeUnix: firstWait }]);
    expect(w.guest.inspect.traffic().length).toBe(quiet);

    // At its interval it asks once; no one has decided, so it waits another interval.
    w.clock.t += 1;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "waiting", counterparty: desk.origin, notBeforeUnix: w.now() + interval }]);
    const asked = w.guest.inspect.traffic().slice(quiet);
    expect(asked.map((r) => r.url)).toEqual([`${desk.origin}/deferred`]);
    // The 202 was kept sealed: neither its transaction nor the access token is in any stored byte as written.
    const { transaction_id } = JSON.parse(asked[0]!.body!) as { transaction_id: string };
    const token = asked[0]!.headers.authorization!.replace(/^Bearer /, "");
    expect(transaction_id.length).toBeGreaterThan(8);
    expect(inTheStore(w.guest.inspect.blobs(), transaction_id)).toBe(false);
    expect(inTheStore(w.guest.inspect.blobs(), token)).toBe(false);

    // A person decides: yes. Collected after the interval, bound to the key first proved, and that door's.
    await desk.decide(0, "yes");
    w.clock.t += interval;
    const done = await w.wallet.receive.resume();
    expect(done.map((r) => r.status)).toEqual(["stored"]);
    const copies = await decisionsOf(w.wallet);
    expect(copies).toHaveLength(1);
    const copy = copies[0]!;
    expect(copy.local.boundKey).toBe(key);
    expect(copy.local.assignedVerifier).toBe(desk.clientId);
    const read = await readDecision(copy.artifact.value as string, { nowSec: w.now(), rule });
    expect(read?.ok).toBe(true);
    expect(read?.holder).toBe(key);
    expect({ outcome: read?.decision.outcome, automatic: read?.decision.automatic, about: read?.decision.about }).toEqual({ outcome: "yes", automatic: false, about: { id: w.listing } });
    expect(desk.provedKeys).toEqual([key]);
    // Nothing waits any more, and nothing of the wait is left in the store.
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect([...w.guest.inspect.blobs().keys()].some((n) => n.startsWith("w.wd."))).toBe(false);
  });

  test("(8) a waiting decision that ends without a copy removes its key", async () => {
    const w = await world();
    // A desk whose waiting decisions lapse after a week: inside the wallet's own 30 days since TM-29w (ADR-0047 §3), so
    // it is the desk that ends this one.
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true, 7 * DAY);
    await w.listDesks(desk);
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    expect((await keysOf(w.wallet)).length).toBe(before.length + 1);
    // No one decides, and the desk's transaction lapses: it can no longer issue the copy, and says so. Since TM-29w
    // (ADR-0047 §3) an end carries why it ended and the words that say so.
    w.clock.t += 8 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([
      { status: "ended", counterparty: desk.origin, reason: "desk-ended", words: fill(DEFAULT_COPY.doorDecisionEnded, { name: new URL(desk.origin).host }) },
    ]);
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
    expect(await decisionsOf(w.wallet)).toEqual([]);
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect([...w.guest.inspect.blobs().keys()].some((n) => n.startsWith("w.wd."))).toBe(false);
  });

  test("(8, its other side) a desk that is only busy, slow or down has not ended the wait: the key and the entry stay, and the copy still comes", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "waiting") throw new Error(`a person decides: expected waiting, got ${sent.decision.status}`);
    const keys = (await keysOf(w.wallet)).map((k) => k.keyId);
    // Too many requests, a request timeout, too early, a server error: none says the transaction ended (OpenID4VCI 1.0 §9.3).
    for (const status of [429, 408, 425, 503]) {
      w.net.mount(desk.origin, async (req) => (new URL(req.url).pathname === "/deferred" ? json(status, { error: "try_again_later" }) : desk.handler(req)));
      w.clock.t += DAY;
      expect({ status, results: await w.wallet.receive.resume() }).toEqual({ status, results: [{ status: "waiting", counterparty: desk.origin, notBeforeUnix: sent.decision.notBeforeUnix }] });
    }
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(keys);
    w.net.mount(desk.origin, desk.handler);
    await desk.decide(0, "yes");
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect((await decisionsOf(w.wallet))[0]!.local.boundKey).toBe(desk.provedKeys[0]!);
  });

  test("(5, second half) a deferred copy bound to another key than the one proved for it is refused, and leaves no key behind", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    // Each transaction's access token, as seen on the wire; the first collection is then answered with the other
    // transaction's copy — a copy the desk made for the other key.
    const tokens = new Map<string, string>();
    let swapped = false;
    w.net.mount(desk.origin, async (req) => {
      const path = new URL(req.url).pathname;
      if (req.method === "POST" && path === "/credential") {
        const res = await desk.handler(req);
        if (res.status === 202) tokens.set((JSON.parse(res.text) as { transaction_id: string }).transaction_id, req.headers.authorization!);
        return res;
      }
      if (req.method === "POST" && path === "/deferred" && !swapped) {
        swapped = true;
        const asked = (JSON.parse(req.body!) as { transaction_id: string }).transaction_id;
        const [other, authorization] = [...tokens].find(([t]) => t !== asked)!;
        return desk.handler({ ...req, headers: { ...req.headers, authorization }, body: JSON.stringify({ transaction_id: other }) });
      }
      return desk.handler(req);
    });
    const before = (await keysOf(w.wallet)).map((k) => k.keyId);
    for (let i = 0; i < 2; i++) expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    expect(tokens.size).toBe(2);
    await desk.decide(0, "yes");
    await desk.decide(1, "yes");
    w.clock.t += DAY;
    const results = await w.wallet.receive.resume();
    // The one handed the other key's copy refuses it; the other's own copy was taken, so its transaction has ended.
    expect(results.map((r) => r.status).sort()).toEqual(["ended", "refused"]);
    expect(results.find((r) => r.status === "refused")).toMatchObject({ code: "RECORD_REFUSED" });
    expect((await keysOf(w.wallet)).map((k) => k.keyId)).toEqual(before);
    expect(await decisionsOf(w.wallet)).toEqual([]);
  });
});

describe("TM-29i (12) · an export carries the copy, never a chip key, and counts a waiting decision without carrying it", () => {
  for (const hardwareSigning of [true, false]) {
    test(`(12) ${hardwareSigning ? "with a secure chip" : "with sealed software keys"}: the copy leaves as a record, its key only as a software key in the backup asked for; a waiting decision is counted, and neither it nor its key leaves`, async () => {
      const w = await world({ hardwareSigning });
      const a = await w.desk(REVIEWS, "A practice reviews desk");
      const b = await w.desk(OTHER_REVIEWS, "Another practice reviews desk", true);
      await w.listDesks(a.desk, b.desk);
      // The waiting decision's transaction and access token, as seen on the wire.
      const wire: { transactionId?: string; token?: string } = {};
      w.net.mount(b.desk.origin, async (req) => {
        const res = await b.desk.handler(req);
        if (req.method === "POST" && new URL(req.url).pathname === "/credential" && res.status === 202) {
          wire.transactionId = (JSON.parse(res.text) as { transaction_id: string }).transaction_id;
          wire.token = req.headers.authorization!.replace(/^Bearer /, "");
        }
        return res;
      });
      expect((await w.wallet.doors.send(await w.wallet.doors.open(await a.desk.request()))).decision.status).toBe("stored");
      expect((await w.wallet.doors.send(await w.wallet.doors.open(await b.desk.request()))).decision.status).toBe("waiting");
      const copy = (await decisionsOf(w.wallet))[0]!;
      const copyKey = (await keysOf(w.wallet)).find((k) => k.keyId === copy.local.boundKey)!;
      expect(copyKey.custody).toBe(hardwareSigning ? "hardware" : "sealed-software");
      const waitingKey = b.desk.provedKeys[0]!;
      expect(typeof wire.transactionId).toBe("string");
      expect(typeof wire.token).toBe("string");

      const passphrase = "a practice passphrase";
      const out = await w.wallet.exportAll({ passphrase });
      // The copy leaves like any record; the waiting decision is counted, and nothing of it leaves.
      expect(out.text.includes(copy.artifact.value as string)).toBe(true);
      expect(out.waitingDecisions).toBe(1);
      for (const secret of [wire.transactionId!, wire.token!, `${b.desk.origin}/deferred`]) expect({ secret, inTheExport: out.text.includes(secret) }).toEqual({ secret, inTheExport: false });
      // Keys leave only as sealed software keys, in the backup the holder asked for: the copy's when it is one, never
      // a chip key (counted instead), and never the waiting decision's, which binds nothing without its transaction.
      const backup = await decryptKeyBackup((JSON.parse(out.text) as { encryptedKeyBackup: EncryptedKeyBackup }).encryptedKeyBackup, passphrase);
      const backedUp = backup.keys.map((k) => k.keyid);
      expect(backedUp.includes(copyKey.keyId)).toBe(!hardwareSigning);
      expect(backedUp).not.toContain(waitingKey);
      if (hardwareSigning) expect(out.keysInChip).toBe((await keysOf(w.wallet)).filter((k) => k.custody === "hardware").length);

      // On a new phone the copy is still that door's; with a chip key it is kept unbound (succession, not copying);
      // and nothing waits there.
      const moved = await createHeadlessWallet({ practice: true, seed: "tm-29i-moved", now: w.now, transport: w.net.transport, pinnedPublishers: [w.publisher.did] });
      await moved.wallet.importAll(out.text, { passphrase });
      const there = await decisionsOf(moved.wallet);
      expect(there).toHaveLength(1);
      expect(there[0]!.artifact.value).toBe(copy.artifact.value);
      expect(there[0]!.local.assignedVerifier).toBe(a.desk.clientId);
      expect(there[0]!.local.boundKey).toBe(hardwareSigning ? null : copyKey.keyId);
      expect((await keysOf(moved.wallet)).some((k) => k.keyId === waitingKey)).toBe(false);
      expect(await moved.wallet.receive.resume()).toEqual([]);
    });
  }
});
