/**
 * TM-29r (ADR-0046): a door's request is signed, and a door's copy goes only where the signature says.
 *
 * A door signs its request as an OpenID4VP request object under `decentralized_identifier:` with its own `did:key`;
 * the wallet derives the key on the device, asks no one who the door is (d28), and reads only the signed claims. A copy
 * kept as a door's — its decision, the copies it was shown — is held under the door's full client identifier, so it is
 * offered only to a request that door signed, and the answer goes only to the `response_uri` its signature covers. In
 * the time between, an unsigned request is answered as before, less every copy kept as a door's.
 *
 * A `FOUNDER'S:` test is skipped: what it asks for needs the founder's ruling (ADR-0046 §7), and it fails unskipped.
 */

import { describe, expect, test } from "bun:test";
import { verifyTrustList } from "@kashscript/attest/holder";
import { bytesToBase64Url } from "@kashscript/attest/ed25519";
import { decodeJws, issueSdJwt, jwkOf, signJws } from "@kashscript/attest/sd-jwt";
import { deriveDid, deriveDidKey, generateKeyPair, toDidKey } from "@kashscript/identity-core";
import { DECISION_VCT, DID_CLIENT_PREFIX, readRule, REQUEST_OBJECT_TYP, ruleRequest, SELF_ISSUED_AUDIENCE, signRule, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, cpdRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { DEFAULT_COPY } from "../src/copy";
import { isWalletError } from "../src/errors";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { HttpRequest } from "../src/platform";
import type { DoorView, Wallet } from "../src/index";
import { acceptAndHold, hostBooking } from "./helpers";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const dateOf = (t: number): string => iso(t).slice(0, 10);
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

const REVIEWS = "https://reviews.practice.invalid";
/** Another origin: anyone who writes a request naming the door. */
const ELSEWHERE = "https://elsewhere.practice.invalid";
const WORD = { ownWord: { declaration: { declared: true } } } as const;

const decisionsOf = async (wallet: Wallet) => (await wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
const offered = (view: DoorView): readonly string[] => view.checklist.rows.flatMap((r) => r.receipts);
const issuerJwtOf = (value: unknown): string => (value as string).split("~")[0]!;

/** Whatever reaches `origin`, kept; each answered 200 with nothing. */
function listen(net: PracticeNetwork, origin: string): HttpRequest[] {
  const got: HttpRequest[] = [];
  net.mount(origin, async (req) => {
    got.push(req);
    return json(200, {});
  });
  return got;
}

/** A request object as anyone could sign one: `rule`'s request to `responseUri`, naming `did` as its door, signed by `signer`. */
async function forged(rule: ReadRule, signer: { readonly privateKey: Uint8Array; readonly publicKey: Uint8Array }, opts: { readonly did: string; readonly responseUri: string }) {
  const base = ruleRequest(rule, { nonce: "a-forger-nonce-0123456789", responseUri: opts.responseUri, state: "a-forger-state" });
  const client_id = `${DID_CLIENT_PREFIX}${opts.did}`;
  const claims = { aud: SELF_ISSUED_AUDIENCE, iat: PRACTICE_T0, ...base, client_id, client_metadata: { vp_formats_supported: { "kash-artifact": {}, "dc+sd-jwt": {} } } };
  const kid = opts.did.startsWith("did:key:") ? `${opts.did}#${opts.did.slice("did:key:".length)}` : `${opts.did}#key-1`;
  return { client_id, request: await signJws({ typ: REQUEST_OBJECT_TYP, kid }, claims, signer) };
}

/** The guest of TM-29i's tests, with a reviews desk whose rule names the listing. */
async function reviews() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });
  const desk = await PracticeDesk.create({ origin: REVIEWS, name: "A practice reviews desk", now });
  desk.trustLists = [hosts];
  const rule = await desk.publish(bookingReviewAboutRule({ author: desk.did }, { dates: DATES }));
  net.mount(desk.origin, desk.handler);
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29r-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  await guest.wallet.trust.add(await publisher.list([{ did: desk.did, label: desk.name, dsts: [DECISION_VCT] }]));
  const traffic = () => guest.inspect.traffic().length;
  return { clock, now, net, desk, rule, guest, wallet: guest.wallet, traffic };
}

/** A person holding CPD records in copies, and a professional body's door (KS-Q1's world). */
async function cpd() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const provider = await PracticeIssuer.create({
    origin: "https://cpd.practice.invalid",
    name: "A practice CPD provider",
    now,
    extra: {
      "cpd-record": {
        vct: PRACTICE_VCT.cpdRecord,
        issue: async ({ holder, now: t, context, signer }) =>
          issueSdJwt({
            header: { kid: signer.did },
            claims: { iss: signer.did, iat: t - (t % DAY), exp: t + 365 * DAY, vct: PRACTICE_VCT.cpdRecord, cnf: { jwk: jwkOf(holder) }, practice: true },
            sdProperties: { ...(context as Record<string, unknown>) },
            decoys: 2,
            signer,
          }),
      },
    },
  });
  const desk = await PracticeDesk.create({ origin: "https://body.practice.invalid", name: "A practice professional body", now });
  for (const h of [provider, desk]) net.mount(h.origin, h.handler);
  const list = await publisher.list([
    { did: provider.did, label: provider.name, dsts: [PRACTICE_VCT.cpdRecord] },
    { did: desk.did, label: desk.name, dsts: [DECISION_VCT] },
  ]);
  const report = await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: now() });
  desk.trustLists = [report];
  const rule = await desk.publish(cpdRule({ body: desk.did, providerList: `${publisher.did}#${report.listId}` }, { dates: DATES }));
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29r-cpd-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(provider.origin, "on", provider.name);
  let n = 0;
  const receive = async (hours: number, structured: boolean, daysAgo: number) => {
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(provider.offer(["cpd-record"], { recordId: `cpd-${++n}`, hours, structured, completedOn: dateOf(PRACTICE_T0 - daysAgo * DAY) })));
    if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  };
  await receive(80, true, 100);
  await receive(60, true, 200);
  return { clock, net, desk, rule, person, wallet: person.wallet, traffic: () => person.inspect.traffic().length };
}

/** A door that reads, as a yes, a decision its own desk made (TM-29i's read): where a decision copy could be shown again. */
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

describe("TM-29r · a door that signs", () => {
  test("the practice desk's request is signed; its door is its full client identifier, every binding names it, and its copy is kept under it; opening it sends nothing", async () => {
    const w = await reviews();
    const req = await w.desk.request();
    const before = w.traffic();
    const view = await w.wallet.doors.open(req);
    expect(w.traffic()).toBe(before);
    expect({ door: view.door, signed: view.signed, requestObject: view.requestObject, notSigned: view.notSigned }).toEqual({ door: w.desk.clientId, signed: true, requestObject: req.request, notSigned: null });
    expect(w.desk.clientId).toBe(`${DID_CLIENT_PREFIX}${toDidKey(w.desk.did)}`);

    const sent = await w.wallet.doors.send(view);
    expect({ door: sent.door, decision: sent.decision.status }).toEqual({ door: w.desk.clientId, decision: "stored" });
    expect(w.desk.received[0]!.check.problems).toEqual([]);
    // Every binding in the packet names the full client identifier (OpenID4VP §14.8, B.3.6).
    const post = w.guest.inspect.traffic().find((r) => r.method === "POST" && r.url === `${REVIEWS}/door`)!;
    const vp = JSON.parse(new URLSearchParams(post.body!).get("vp_token")!) as Record<string, unknown>;
    const items = Object.values(vp).flatMap((v) => (Array.isArray(v) ? v : [v]));
    const auds = items.map((it) => decodeJws(typeof it === "string" ? it.split("~").at(-1)! : (it as { kb: string }).kb)!.payload.aud);
    expect(auds.length).toBeGreaterThan(0);
    expect(new Set(auds)).toEqual(new Set([w.desk.clientId]));
    const copy = (await decisionsOf(w.wallet))[0]!;
    expect(copy.local.assignedVerifier).toBe(w.desk.clientId);
    expect((await w.wallet.log.list()).filter((e) => e.kind === "presentation").every((e) => e.kind === "presentation" && e.verifier === w.desk.clientId)).toBe(true);
  });
});

describe("TM-29r · refusal 1: a request signed by a key that is not the door's", () => {
  test("in the signer's own name, carrying the door's rule, or in the door's name: refused unopened, the door's copy never offered, nothing sent", async () => {
    const w = await reviews();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()))).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    const grants = await w.desk.publish(readsAGrant(w.desk.did));
    // Control: the door's own signed request is offered its copy.
    expect(offered(await w.wallet.doors.open(await w.desk.request()))).toContain(copy.slot);

    const got = listen(w.net, ELSEWHERE);
    const stranger = await generateKeyPair();
    const theirs = deriveDidKey({ type: "Ed25519", publicKey: stranger.publicKey });
    const doorDid = w.desk.clientId.slice(DID_CLIENT_PREFIX.length);
    const before = w.traffic();
    for (const [how, input, words] of [
      ["in its own name", await forged(grants, stranger, { did: theirs, responseUri: `${ELSEWHERE}/door` }), "not the door's"],
      ["in the door's name", await forged(grants, stranger, { did: doorDid, responseUri: `${ELSEWHERE}/door` }), "signature does not hold"],
    ] as const) {
      const err = await w.wallet.doors.open(input).catch((e) => e);
      // The person is told in plain words (the error's message); what failed is in its detail, for developers.
      expect({ how, refused: isWalletError(err, "DOOR_REFUSED"), detail: String((err as { detail?: unknown }).detail).includes(words) }).toEqual({ how, refused: true, detail: true });
    }
    expect({ sent: w.traffic() - before, there: got.length }).toEqual({ sent: 0, there: 0 });
  });
});

describe("TM-29r · refusal 2: an answer goes nowhere but the response_uri the door signed", () => {
  test("a request the door signed, shown with another response_uri beside it, as an object or a link: the answer and the decision's offer go only to the door", async () => {
    const w = await reviews();
    const got = listen(w.net, ELSEWHERE);
    const a = await w.desk.request();
    const b = await w.desk.request();
    const inputs = [
      { ...a, response_uri: `${ELSEWHERE}/door`, state: "beside", response_mode: "direct_post" },
      `openid4vp://?client_id=${encodeURIComponent(b.client_id)}&request=${b.request}&response_uri=${encodeURIComponent(`${ELSEWHERE}/door`)}`,
    ];
    for (const input of inputs) {
      const view = await w.wallet.doors.open(input);
      expect(view.request.response_uri).toBe(`${REVIEWS}/door`);
      expect((await w.wallet.doors.send(view)).decision.status).toBe("stored");
    }
    expect({ there: got.length, door: w.desk.received.length }).toEqual({ there: 0, door: 2 });
  });

  test("a request object whose response_uri was changed after the door signed it is refused unopened, and nothing is sent", async () => {
    const w = await reviews();
    const got = listen(w.net, ELSEWHERE);
    const req = await w.desk.request();
    const [header, payload, signature] = req.request.split(".") as [string, string, string];
    const claims = decodeJws(req.request)!.payload;
    const moved = bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ ...claims, response_uri: `${ELSEWHERE}/door` })));
    expect(moved).not.toBe(payload);
    const before = w.traffic();
    const err = await w.wallet.doors.open({ ...req, request: `${header}.${moved}.${signature}` }).catch((e) => e);
    expect(isWalletError(err, "DOOR_REFUSED")).toBe(true);
    expect({ sent: w.traffic() - before, there: got.length, door: w.desk.received.length }).toEqual({ sent: 0, there: 0, door: 0 });
  });

  test("a view changed after it was opened is refused at the yes, and nothing is sent: its response_uri, its door, its request object, or its rule", async () => {
    const w = await reviews();
    const got = listen(w.net, ELSEWHERE);
    const view = await w.wallet.doors.open(await w.desk.request());
    const other = await w.wallet.doors.open(await w.desk.request());
    const grants = await w.desk.publish(readsAGrant(w.desk.did));
    const changed: readonly (readonly [string, DoorView])[] = [
      ["its response_uri", { ...view, request: { ...view.request, response_uri: `${ELSEWHERE}/door` } }],
      ["its door", { ...view, door: w.desk.did }],
      ["no request object", { ...view, requestObject: null }],
      ["another request object from the same door", { ...view, requestObject: other.requestObject }],
      ["another rule", { ...view, rule: grants }],
    ];
    const before = w.traffic();
    for (const [how, v] of changed) {
      const err = await w.wallet.doors.send(v).catch((e) => e);
      expect({ how, refused: isWalletError(err, "DOOR_REFUSED") }).toEqual({ how, refused: true });
    }
    expect({ sent: w.traffic() - before, there: got.length, door: w.desk.received.length }).toEqual({ sent: 0, there: 0, door: 0 });
  });
});

describe("TM-29r · refusal 3: an unsigned request is never offered a copy kept as a door's", () => {
  test("the door's decision, kept under its signed identifier, is offered to its signed request and never to an unsigned one; under the prefix, unsigned is refused unopened", async () => {
    const w = await reviews();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()))).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    await w.desk.publish(readsAGrant(w.desk.did));
    expect(offered(await w.wallet.doors.open(await w.desk.request()))).toContain(copy.slot);
    const unsigned = await w.wallet.doors.open(w.desk.unsignedRequest());
    expect({ signed: unsigned.signed, offered: offered(unsigned).includes(copy.slot), ready: unsigned.checklist.ready }).toEqual({ signed: false, offered: false, ready: false });
    const before = w.traffic();
    const err = await w.wallet.doors.open({ ...w.desk.unsignedRequest(), client_id: w.desk.clientId }).catch((e) => e);
    expect(isWalletError(err, "DOOR_REFUSED")).toBe(true);
    expect(w.traffic()).toBe(before);
  });

  test("the copies a door was shown and its decision are never offered to an unsigned request naming it from elsewhere, and none of them goes there on a yes", async () => {
    const w = await cpd();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()), WORD)).decision.status).toBe("stored");
    const kept = (await w.wallet.records.list()).filter((e) => e.local.assignedVerifier === w.desk.clientId);
    expect(new Set(kept.map((e) => e.manifest.type.tag))).toEqual(new Set([PRACTICE_VCT.cpdRecord, DECISION_VCT]));

    const got = listen(w.net, ELSEWHERE);
    const view = await w.wallet.doors.open(ruleRequest(w.rule, { nonce: "an-impersonators-nonce-0123456789", responseUri: `${ELSEWHERE}/door`, state: "an-impersonators-state" }));
    expect({ door: view.door, signed: view.signed }).toEqual({ door: w.desk.did, signed: false });
    expect(offered(view).filter((slot) => kept.some((e) => e.slot === slot))).toEqual([]);
    // Fresh copies answer it, as an unsigned request is answered in the time between; nothing kept as the door's goes.
    await w.wallet.doors.send(view, WORD);
    expect(got.length).toBe(1);
    const there = got.map((r) => r.body ?? "").join("\n");
    expect(kept.filter((e) => there.includes(issuerJwtOf(e.artifact.value))).map((e) => e.manifest.type.tag)).toEqual([]);
  });
});

describe("TM-29r · the time between: an unsigned request is answered as before, less every copy kept as a door's", () => {
  test("the desk's own unsigned requests are answered with fresh copies only, the view says it is unsigned first, and three answers share no holder key", async () => {
    const w = await cpd();
    const first = await w.wallet.doors.open(w.desk.unsignedRequest());
    expect({ door: first.door, signed: first.signed, requestObject: first.requestObject, notSigned: first.notSigned }).toEqual({ door: w.desk.did, signed: false, requestObject: null, notSigned: DEFAULT_COPY.doorNotSigned });
    expect((await w.wallet.doors.send(first, WORD)).decision.status).toBe("stored");
    const bare = async () => (await w.wallet.records.list()).filter((e) => e.local.assignedVerifier === w.desk.did).map((e) => e.slot);
    const shownOnce = await bare();
    expect(shownOnce.length).toBeGreaterThan(1);

    const second = await w.wallet.doors.open(w.desk.unsignedRequest());
    expect(offered(second).filter((s) => shownOnce.includes(s))).toEqual([]);
    await w.wallet.doors.send(second, WORD);
    const shownTwice = await bare();

    const signed = await w.wallet.doors.open(await w.desk.request());
    expect(offered(signed).filter((s) => shownTwice.includes(s))).toEqual([]);
    await w.wallet.doors.send(signed, WORD);

    // One copy can answer two criteria, so a key is counted once per answer; across the three answers none repeats.
    const keys = w.desk.received.map((r) => [...new Set(r.holderKeys)]);
    expect(keys.length).toBe(3);
    const all = keys.flat();
    expect(new Set(all).size).toBe(all.length);
  });

  test("a decision handed back to an unsigned request is kept, and offered to no door after: not to its unsigned request, not to its signed one", async () => {
    const w = await reviews();
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(w.desk.unsignedRequest()));
    expect(sent.decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    expect(copy.local.assignedVerifier).toBe(w.desk.did);
    await w.desk.publish(readsAGrant(w.desk.did));
    for (const input of [w.desk.unsignedRequest(), await w.desk.request()]) {
      const view = await w.wallet.doors.open(input);
      expect({ signed: view.signed, offered: offered(view).includes(copy.slot) }).toEqual({ signed: view.signed, offered: false });
    }
  });
});

describe("TM-29r · the wallet asks no server who a door is (d28)", () => {
  test("opening a signed request, an unsigned one, and a did:web door's sends nothing at all", async () => {
    const w = await reviews();
    const key = await generateKeyPair();
    const before = w.traffic();
    await w.wallet.doors.open(await w.desk.request());
    await w.wallet.doors.open(w.desk.unsignedRequest());
    const err = await w.wallet.doors.open(await forged(w.rule, key, { did: "did:web:reviews.practice.invalid", responseUri: `${REVIEWS}/door` })).catch((e) => e);
    expect(isWalletError(err, "DOOR_REFUSED")).toBe(true);
    expect(w.traffic()).toBe(before);
  });
});

describe("TM-29r · the founder's (ADR-0046 §7)", () => {
  test.skip("FOUNDER'S: a door named by did:web is read — its DID document fetched from the door's own address at the yes, never at open (Q1). Built: did:key only; a did:web door is refused, with nothing fetched", async () => {
    registerPracticeTypes();
    const w = await reviews();
    const key = await generateKeyPair();
    const author = deriveDid(key.publicKey);
    const rule = await readRule(await signRule(bookingReviewAboutRule({ author }, { dates: DATES }), { keyid: author, ...key }));
    const web = "did:web:web-door.practice.invalid";
    w.net.mount("https://web-door.practice.invalid", async () => json(200, { id: web, verificationMethod: [{ id: `${web}#key-1`, type: "JsonWebKey2020", controller: web, publicKeyJwk: jwkOf(key.publicKey) }] }));
    const before = w.traffic();
    const view = await w.wallet.doors.open(await forged(rule, key, { did: web, responseUri: "https://web-door.practice.invalid/door" }));
    expect({ door: view.door, signed: view.signed, fetchedAtOpen: w.traffic() - before }).toEqual({ door: `${DID_CLIENT_PREFIX}${web}`, signed: true, fetchedAtOpen: 0 });
  });

  test.skip("FOUNDER'S: a door's request by reference is read — fetched from the door's own address (Q2). Built: by value only; a request_uri is refused, with nothing fetched", async () => {
    const w = await reviews();
    const req = await w.desk.request();
    w.net.mount(REVIEWS, async (r) => (r.method === "GET" && new URL(r.url).pathname === "/request/1" ? { status: 200, text: req.request } : w.desk.handler(r)));
    const view = await w.wallet.doors.open({ client_id: req.client_id, request_uri: `${REVIEWS}/request/1` });
    expect({ door: view.door, signed: view.signed }).toEqual({ door: w.desk.clientId, signed: true });
  });
});
