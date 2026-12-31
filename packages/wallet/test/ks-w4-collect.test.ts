/**
 * KS-W4: a wallet that accepted a booking collects that booking's receipt, with the key it accepted with, where the
 * issuer's own signed metadata shows that the address is that host's. Against the stand-in of the engine's hand-over
 * (`ks-w4-host.ts`), with the one half the engine does not have yet.
 */

import { beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { signJws } from "@kashscript/attest/sd-jwt";
import { deriveDidKey, generateKeyPair, parseDidKey } from "@kashscript/identity-core";
import { PracticeIssuer } from "../src/headless/practice/issuer";
import { PREFIX } from "../src/vault";
import { aPhone, coreOf, DAY, party, recordOf, refusal, stay, T0, type Party, type Phone } from "./ks-w2-host";
import { acceptedHere, Address, bookedAs, collect, keyFor, showsItself, web, type Issuer } from "./ks-w4-host";

setDefaultTimeout(120_000);

const ORIGIN = "https://api.book.example";
const ELSEWHERE = "https://garden-guesthouse.example";
let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A phone, and the host's issuer at an address that shows itself to be the host's. */
async function aScene(opts: Parameters<typeof aPhone>[0]): Promise<{ readonly p: Phone; readonly guesthouse: Issuer }> {
  const address = new Address(ORIGIN);
  const guesthouse = showsItself(address.issuer("garden-guesthouse", host));
  const p = await aPhone(opts);
  p.net.answer = web(address);
  return { p, guesthouse };
}

describe("an address that shows itself to be the host's", () => {
  for (const [keys, chip] of [["keys in software", false], ["keys in a phone's chip", true]] as const) {
    test(`the wallet collects the booking it accepted, and proves with the key it accepted with: ${keys}`, async () => {
      const { p, guesthouse } = await aScene({ seed: `collect, ${keys}`, chip });
      const done = await acceptedHere(p, host, record);
      const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
      expect([got.status, guesthouse.saw]).toEqual(["stored", [done.countersignerDid]]);
      expect(done.countersignerDid === (await keyFor(p, host.did))).toBe(true);
    });
  }

  test("so it does where the wallet knows the host by its other spelling, or by the sessions it signs at this address", async () => {
    const other = deriveDidKey(parseDidKey(host.did));
    for (const [name, known] of [["its did:key", other], ["its sessions here", ORIGIN]] as const) {
      const { p, guesthouse } = await aScene({ seed: `known by ${name}` });
      const place = await p.wallet.proof.set(known, "on");
      if (known === ORIGIN) await coreOf(p.wallet).relationships.learnTheirDid(place, host.did);
      const done = await acceptedHere(p, host, record);
      expect([name, done.countersignerDid === (await keyFor(p, known))]).toEqual([name, true]);
      const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
      expect([name, got.status, guesthouse.saw]).toEqual([name, "stored", [done.countersignerDid]]);
    }
  });

  test("of two places that name the host, one in each spelling, the one named as the wallet names a key is taken, to accept and to collect, whichever it met first", async () => {
    const { p, guesthouse } = await aScene({ seed: "both spellings" });
    await p.wallet.proof.set(deriveDidKey(parseDidKey(host.did)), "on");
    p.clock.t += 1;
    await p.wallet.proof.set(host.did, "on");
    const done = await acceptedHere(p, host, record);
    expect(done.countersignerDid === (await keyFor(p, host.did))).toBe(true);
    const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect([got.status, guesthouse.saw]).toEqual(["stored", [done.countersignerDid]]);
  });

  test("a host the wallet knows by its sessions at another address alone is proved to with the key for this one: a place's key is for that place, whoever signs its sessions (a limit: that booking is refused, as before)", async () => {
    const { p, guesthouse } = await aScene({ seed: "known elsewhere" });
    await coreOf(p.wallet).relationships.learnTheirDid(await p.wallet.proof.set(ELSEWHERE, "on"), host.did);
    const done = await acceptedHere(p, host, record);
    expect(done.countersignerDid === (await keyFor(p, ELSEWHERE))).toBe(true);
    const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect([got.status, guesthouse.saw]).toEqual(["ISSUER_REFUSED", [(await keyFor(p, ORIGIN))!]]);
  });

  test("what it hands over stands under the host, by the name the person gave it, on the key that proved; so does the question whether to keep it", async () => {
    const { p, guesthouse } = await aScene({ seed: "filed" });
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
    await p.wallet.proof.set(ORIGIN, "on");
    const asked = await p.wallet.receive.accept(await p.wallet.receive.open(guesthouse.offer({ to: null, credentials: [record] })));
    if (asked.status !== "needs-keep-choice") throw new Error(asked.status);
    expect(asked.pending.counterparty).toBe(host.did);
    const got = await p.wallet.receive.keep(asked.pending);
    if (got.status !== "stored") throw new Error(got.status);
    const key = (await keyFor(p, host.did))!;
    const held = await p.wallet.records.get(got.slots[0]!);
    expect([guesthouse.saw, held?.local.counterparty, held?.local.boundKey, held?.manifest.relationship]).toEqual([[key], host.did, key, key]);
  });

  test("a host the person has no place of is proved to with the key for the address, as before, and no place is made for it", async () => {
    const { p, guesthouse } = await aScene({ seed: "no place" });
    const got = await collect(p, guesthouse.offer({ to: null, credentials: [record] }));
    expect([got.status, guesthouse.saw]).toEqual(["stored", [(await keyFor(p, ORIGIN))!]]);
    expect((await p.wallet.relationships.list()).map((r) => r.counterparty)).toEqual([ORIGIN]);
  });
});

describe("the copies a door may read, at an address that shows itself to be the host's", () => {
  test("are each proved with a fresh key, as anywhere, and the thank-you handed over with them with the host's; all of it stands under the host, on its way too", async () => {
    const p = await aPhone({ seed: "copies" });
    const onTheirWay = new Set<string>();
    const key = await generateKeyPair();
    const desk = await PracticeIssuer.create({ origin: ORIGIN, name: "A practice records desk", now: () => p.clock.t, key });
    p.net.answer = async (req) => {
      for (const { value } of await coreOf(p.wallet).vault.all<{ readonly counterparty: string }>(PREFIX.handoff)) onTheirWay.add(value.counterparty);
      const plain = await desk.handler(req);
      if (req.headers.accept !== "application/jwt") return plain;
      const claims = { ...(JSON.parse(plain.text) as Record<string, unknown>), sub: ORIGIN, iat: T0, exp: T0 + DAY };
      return { status: 200, text: await signJws({ typ: "openidvci-issuer-metadata+jwt", kid: desk.did }, claims, key) };
    };
    await p.wallet.proof.set(desk.did, "on", "The records desk");
    const got = await collect(p, desk.offer(["practice-yes", "practice-thank-you"]));
    const [copies, last] = [desk.seenKeys.slice(0, -1), desk.seenKeys.at(-1)];
    expect([got.status, copies.length, new Set(desk.seenKeys).size, last === (await keyFor(p, desk.did)), await keyFor(p, ORIGIN)]).toEqual(["stored", 5, 6, true, null]);
    const held = await p.wallet.records.list();
    expect([new Set(held.map((e) => e.local.boundKey)), new Set(held.map((e) => e.local.counterparty)), onTheirWay]).toEqual([new Set(desk.seenKeys), new Set([desk.did]), new Set([desk.did])]);
  });
});

describe("before the offer's code is spent", () => {
  test("the address comes first: records with it are off, or not answered for, and nothing at all is sent to it, whatever the person said of the host", async () => {
    const { p, guesthouse } = await aScene({ seed: "the address first" });
    await p.wallet.proof.set(host.did, "on");
    const link = guesthouse.offer({ to: null, credentials: [record] });
    const view = await p.wallet.receive.open(link);
    expect([await p.wallet.receive.accept(view), p.sent]).toEqual([{ status: "needs-choice", counterparty: ORIGIN }, []]);
    await p.wallet.proof.set(ORIGIN, "off");
    expect([await p.wallet.receive.accept(view), p.sent, guesthouse.saw]).toEqual([{ status: "off" }, [], []]);
    await p.wallet.proof.set(ORIGIN, "on");
    expect([(await collect(p, link)).status, guesthouse.saw]).toEqual(["stored", [(await keyFor(p, host.did))!]]);
  });

  test("records with that host are off: nothing more is sent, and the answer names the host; turned on, the same offer goes through", async () => {
    const { p, guesthouse } = await aScene({ seed: "off" });
    const done = await acceptedHere(p, host, record);
    const link = guesthouse.offerOf(bookedAs(done.body));
    await p.wallet.proof.set(ORIGIN, "on");
    await p.wallet.proof.set(host.did, "off");
    const view = await p.wallet.receive.open(link);
    const before = p.stored();
    expect(await p.wallet.receive.accept(view)).toEqual({ status: "off", counterparty: host.did });
    expect([guesthouse.saw, p.sent.filter((r) => r.method !== "GET"), p.stored() === before]).toEqual([[], [], true]);
    await p.wallet.proof.set(host.did, "on");
    expect([(await collect(p, link)).status, guesthouse.saw]).toEqual(["stored", [done.countersignerDid]]);
  });

  test("a host the person has not answered for on this phone, as after a recovery, is asked about by its own name; then the same offer goes through", async () => {
    const { p, guesthouse } = await aScene({ seed: "not answered" });
    await coreOf(p.wallet).relationships.ensure(host.did, "The garden guesthouse");
    await p.wallet.proof.set(ORIGIN, "on");
    const link = guesthouse.offer({ to: null, credentials: [record] });
    const view = await p.wallet.receive.open(link);
    expect(await p.wallet.receive.accept(view)).toEqual({ status: "needs-choice", counterparty: host.did });
    expect([guesthouse.saw, p.sent.filter((r) => r.method !== "GET"), await keyFor(p, host.did)]).toEqual([[], [], null]);
    await p.wallet.proof.set(host.did, "on");
    expect((await collect(p, link)).status).toBe("stored");
    expect(guesthouse.saw).toEqual([(await keyFor(p, host.did))!]);
  });

  test("a store that holds the host's place twice, as an older version could leave it: the choice that counts is the one the person's switch shows and sets", async () => {
    const { p, guesthouse } = await aScene({ seed: "a place twice" });
    await p.wallet.proof.set(ORIGIN, "on");
    await p.wallet.proof.set(host.did, "on");
    const { relationships, vault } = coreOf(p.wallet);
    const older = (await relationships.find(host.did))!;
    const found = "0".repeat(32);
    await vault.put(PREFIX.relationship + found, { ...older, slot: found, createdAtUnix: older.createdAtUnix + 5 });

    await p.wallet.proof.set(host.did, "off");
    expect([await p.wallet.proof.get(host.did), (await relationships.inOrder()).filter((r) => r.counterparty === host.did).map((r) => r.proof)]).toEqual(["off", ["on", "off"]]);
    const link = guesthouse.offer({ to: null, credentials: [record] });
    expect(await p.wallet.receive.accept(await p.wallet.receive.open(link), { keepUnlisted: true })).toEqual({ status: "off", counterparty: host.did });
    expect([guesthouse.saw, p.sent.filter((r) => r.method !== "GET")]).toEqual([[], []]);

    // And the other way about: an older *off* that no switch shows is nobody's answer.
    await p.wallet.proof.set(host.did, "on");
    await vault.put(PREFIX.relationship + older.slot, { ...older, proof: "off" });
    expect((await p.wallet.receive.accept(await p.wallet.receive.open(link), { keepUnlisted: true })).status).toBe("stored");
    expect(guesthouse.saw).toEqual([(await keyFor(p, host.did))!]);
  });

  test("an issuer that is not well, or an answer that is lost, never chooses the key: it is refused, and the same offer goes through later, with the key that accepted", async () => {
    const { p, guesthouse } = await aScene({ seed: "not well" });
    const done = await acceptedHere(p, host, record);
    const link = guesthouse.offerOf(bookedAs(done.body));
    await p.wallet.proof.set(ORIGIN, "on");
    const view = await p.wallet.receive.open(link);
    const well = guesthouse.shows!;
    const cases: readonly (readonly [string, NonNullable<Issuer["shows"]>, string])[] = [
      ["waited for too long, by a server or a gateway before it", () => ({ status: 408, text: "" }), "ISSUER_REFUSED"],
      ["asked too early", () => ({ status: 425, text: "" }), "ISSUER_REFUSED"],
      ["asked too often", () => ({ status: 429, text: "" }), "ISSUER_REFUSED"],
      ["a fault of its own", () => ({ status: 500, text: "" }), "ISSUER_REFUSED"],
      ["away for a while", () => ({ status: 503, text: "" }), "ISSUER_REFUSED"],
      ["a good statement under a fault", async () => ({ ...(await well()), status: 500 }), "ISSUER_REFUSED"],
      ["lost", () => Promise.reject(new Error("the connection was lost")), "SEND_FAILED"],
      ["lost, as a transport of an app's own may say it", () => ({ status: 0, text: "" }), "ISSUER_REFUSED"],
    ];
    for (const [name, shows, word] of cases) {
      guesthouse.shows = shows;
      expect([name, await refusal(() => p.wallet.receive.accept(view)), guesthouse.saw]).toEqual([name, word, []]);
    }
    expect(p.sent.filter((r) => r.method !== "GET")).toEqual([]);
    guesthouse.shows = well;
    expect([(await collect(p, link)).status, guesthouse.saw]).toEqual(["stored", [done.countersignerDid]]);
  });
});

describe("what is bound to another key of theirs", () => {
  test("a limit: once an issuer shows itself, what it has for the key for its address is refused, the offer spent; where bookings have an issuer of their own, and that one alone shows itself, both go through", async () => {
    const address = new Address(ORIGIN);
    const one = address.issuer("garden-guesthouse", host);
    const p = await aPhone({ seed: "works there, and stayed there" });
    p.net.answer = web(address);
    const work = (n: number): Promise<DsseEnvelope> => recordOf(host, stay({ receiptId: `01JDPRACT1CEKSW400000WORK${n}` }));
    // As a worker, the host knows them by the key for its address. As a guest, by the one they accepted with.
    expect((await collect(p, one.offer({ to: null, credentials: [await work(1)] }))).status).toBe("stored");
    const worker = one.saw[0]!;
    const guest = await acceptedHere(p, host, record);

    showsItself(one);
    expect((await collect(p, one.offer({ to: worker, credentials: [await work(2)] }))).status).toBe("ISSUER_REFUSED");
    expect(one.saw).toEqual([worker, guest.countersignerDid]);

    one.shows = null;
    const bookings = showsItself(address.issuer("garden-guesthouse-bookings", host));
    expect((await collect(p, bookings.offerOf(bookedAs(guest.body)))).status).toBe("stored");
    expect((await collect(p, one.offer({ to: worker, credentials: [await work(3)] }))).status).toBe("stored");
    expect([bookings.saw, one.saw]).toEqual([[guest.countersignerDid], [worker, guest.countersignerDid, worker]]);
  });

  test("a limit: a host's place that the person's helpers brought back has a successor's key, so a booking accepted with the one before it is refused at its offer", async () => {
    const { p, guesthouse } = await aScene({ seed: "brought back" });
    const done = await acceptedHere(p, host, record);
    const { relationships, keys } = coreOf(p.wallet);
    const { keyId: successor } = await keys.create("relationship");
    await relationships.adoptKey((await relationships.find(host.did))!, successor);
    const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect([got.status, guesthouse.saw]).toEqual(["ISSUER_REFUSED", [successor]]);
  });
});

describe("two hosts at one address", () => {
  /** What the other host delivered: a record of its own, since one record is signed once. */
  const coffee = (by: Party): Promise<DsseEnvelope> => recordOf(by, stay({ receiptId: "01JDPRACT1CEKSW400000COFFE", org: "sample-cafe" }));

  test("each that shows itself sees the key its own booking was accepted with, and never the other's; one the person has no place of sees the address's, and neither of theirs", async () => {
    const [cafeHost, thirdHost] = [await party(), await party()];
    const address = new Address(ORIGIN);
    const p = await aPhone({ seed: "two hosts" });
    p.net.answer = web(address);
    const hosts = [["garden-guesthouse", host], ["corner-cafe", cafeHost]] as const;
    const booked = await Promise.all(hosts.map(async ([name, by]) => ({ issuer: showsItself(address.issuer(name, by)), of: by === host ? record : await coffee(by) })));
    const accepts = [];
    for (const [i, { of }] of booked.entries()) accepts.push(await acceptedHere(p, hosts[i]![1], of));
    const third = showsItself(address.issuer("a-third", thirdHost));

    // By turns, so that what one answered is never taken for the other.
    for (let round = 0; round < 2; round++) {
      for (const [i, { issuer }] of booked.entries()) expect((await collect(p, issuer.offerOf(bookedAs(accepts[i]!.body)))).status).toBe("stored");
      expect((await collect(p, third.offer({ to: null, credentials: [await recordOf(thirdHost)] }))).status).toBe("stored");
    }
    const [mine, theirs] = accepts.map((a) => a.countersignerDid) as [string, string];
    expect(booked.map(({ issuer }) => issuer.saw)).toEqual([[mine, mine], [theirs, theirs]]);
    expect(third.saw).toEqual([(await keyFor(p, ORIGIN))!, (await keyFor(p, ORIGIN))!]);
    expect(new Set([mine, theirs, ...third.saw]).size).toBe(3);
  });

  test("the choice about one is not the choice about the other: with one off, the other's booking is collected", async () => {
    const cafeHost = await party();
    const address = new Address(ORIGIN);
    const [guesthouse, cafe] = [showsItself(address.issuer("garden-guesthouse", host)), showsItself(address.issuer("corner-cafe", cafeHost))];
    const p = await aPhone({ seed: "two hosts, one off" });
    p.net.answer = web(address);
    const [here, there] = [await acceptedHere(p, host, record), await acceptedHere(p, cafeHost, await coffee(cafeHost))];
    await p.wallet.proof.set(host.did, "off");
    expect([(await collect(p, guesthouse.offerOf(bookedAs(here.body)))).status, (await collect(p, cafe.offerOf(bookedAs(there.body)))).status]).toEqual(["off", "stored"]);
    expect([guesthouse.saw, cafe.saw]).toEqual([[], [there.countersignerDid]]);
  });
});
