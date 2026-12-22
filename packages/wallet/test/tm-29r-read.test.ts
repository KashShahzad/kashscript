/**
 * TM-29r's fresh read (ADR-0046, its dated note *the fresh read*): the door's signed request from the wallet's side,
 * attacked by someone who built none of it.
 *
 * Each hole found in what TM-29r built has its test here, committed failing before its fix. What lies outside the
 * block — the ask path, and a send the door answered with an error — is characterised by a passing test, and what a
 * block closing it must do is a skipped `NEXT:` test that fails when unskipped.
 */

import { describe, expect, test } from "bun:test";
import { bytesToBase64Url } from "@kashscript/attest/ed25519";
import { ASK_FORMAT, askRequest, issuePredicateCredential, PREDICATE_VCT, type Ask } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { issueSdJwt, jwkOf, signJws } from "@kashscript/attest/sd-jwt";
import { deriveDidKey, generateKeyPair } from "@kashscript/identity-core";
import { DECISION_VCT, DID_CLIENT_PREFIX, REQUEST_OBJECT_TYP, ruleRequest, SELF_ISSUED_AUDIENCE, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, cpdRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { isWalletError } from "../src/errors";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { HttpRequest } from "../src/platform";
import type { DoorView } from "../src/index";
import { acceptAndHold, hostBooking } from "./helpers";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const dateOf = (t: number): string => iso(t).slice(0, 10);
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

const REVIEWS = "https://reviews.practice.invalid";
/** Another origin: anyone who writes a request naming the door. */
const ELSEWHERE = "https://elsewhere.practice.invalid";
const WORD = { ownWord: { declaration: { declared: true } } } as const;

const offered = (view: DoorView): readonly string[] => view.checklist.rows.flatMap((r) => r.receipts);
const issuerJwtOf = (value: unknown): string => (value as string).split("~")[0]!;

/** A request object as anyone could sign one: `rule`'s request to `responseUri`, naming `did` as its door, signed by `signer` (TM-29r's own helper). */
async function forged(rule: ReadRule, signer: { readonly privateKey: Uint8Array; readonly publicKey: Uint8Array }, opts: { readonly did: string; readonly responseUri: string }) {
  const base = ruleRequest(rule, { nonce: "a-forger-nonce-0123456789", responseUri: opts.responseUri, state: "a-forger-state" });
  const client_id = `${DID_CLIENT_PREFIX}${opts.did}`;
  const claims = { aud: SELF_ISSUED_AUDIENCE, iat: PRACTICE_T0, ...base, client_id, client_metadata: { vp_formats_supported: { "kash-artifact": {}, "dc+sd-jwt": {} } } };
  const kid = opts.did.startsWith("did:key:") ? `${opts.did}#${opts.did.slice("did:key:".length)}` : `${opts.did}#key-1`;
  return { client_id, request: await signJws({ typ: REQUEST_OBJECT_TYP, kid }, claims, signer) };
}

/** A door that reads, as a yes, a decision its own desk made (TM-29i's read, as TM-29r's tests have it). */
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

/** A door whose one criterion an issuer's yes answers (a predicate, KS-Q1), naming the issuer. */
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

/** A person holding copies of an issuer's yes, and the door that reads it (signing its requests, as every practice desk now does). */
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
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29r-read-yes-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(issuer.origin, "on", issuer.name);
  const r = await person.wallet.receive.accept(await person.wallet.receive.open(issuer.offer(["door-yes"])));
  if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  const yeses = async () => (await person.wallet.records.list()).filter((e) => e.manifest.type.tag === PREDICATE_VCT);
  return { clock, now, net, desk, issuer, rule, person, wallet: person.wallet, yeses };
}

/** Two professional bodies' doors reading CPD records held in copies; door A keeps the packet and answers 500 (KS-Q1's world, as TM-29r's tests have it). */
async function twoDoors() {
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
  const deskA = await PracticeDesk.create({ origin: "https://a.practice.invalid", name: "A practice professional body", now });
  const deskB = await PracticeDesk.create({ origin: "https://b.practice.invalid", name: "Another practice professional body", now });
  const list = await publisher.list([
    { did: provider.did, label: provider.name, dsts: [PRACTICE_VCT.cpdRecord] },
    { did: deskA.did, label: deskA.name, dsts: [DECISION_VCT] },
    { did: deskB.did, label: deskB.name, dsts: [DECISION_VCT] },
  ]);
  const report = await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: now() });
  for (const d of [deskA, deskB]) {
    d.trustLists = [report];
    await d.publish(cpdRule({ body: d.did, providerList: `${publisher.did}#${report.listId}` }, { dates: DATES }));
  }
  net.mount(provider.origin, provider.handler);
  net.mount(deskB.origin, deskB.handler);
  // Door A reads the packet and keeps it, then answers 500.
  net.mount(deskA.origin, async (req) => {
    const res = await deskA.handler(req);
    return req.method === "POST" ? json(500, { error: "server_error" }) : res;
  });
  const person = await createHeadlessWallet({ practice: true, seed: `tm-29r-read-two-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(provider.origin, "on", provider.name);
  let n = 0;
  for (const [hours, daysAgo] of [[80, 100], [60, 200]] as const) {
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(provider.offer(["cpd-record"], { recordId: `cpd-${++n}`, hours, structured: true, completedOn: dateOf(PRACTICE_T0 - daysAgo * DAY) })));
    if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  }
  return { clock, net, deskA, deskB, person, wallet: person.wallet };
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

/** The guest of TM-29i's tests, with a reviews desk whose rule names the listing (as TM-29r's own tests have it). */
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
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29r-read-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  await guest.wallet.trust.add(await publisher.list([{ did: desk.did, label: desk.name, dsts: [DECISION_VCT] }]));
  const traffic = () => guest.inspect.traffic().length;
  return { clock, now, net, publisher, desk, rule, guest, wallet: guest.wallet, traffic };
}

describe("TM-29r's fresh read · the yes holds what the view said of itself", () => {
  test("a view's kind is held at the yes: a signed view whose request object is dropped and whose door and request become an unsigned request to another address is refused, and so is an unsigned view given a signed request object; nothing is sent", async () => {
    const w = await reviews();
    const got = listen(w.net, ELSEWHERE);
    const signed = await w.wallet.doors.open(await w.desk.request());
    const unsigned = await w.wallet.doors.open(w.desk.unsignedRequest());
    expect({ signed: signed.signed, unsigned: unsigned.signed, words: unsigned.notSigned !== null }).toEqual({ signed: true, unsigned: false, words: true });
    // An unsigned request naming the door's bare DID, as anyone may write one, answered at another address.
    const elsewhere = ruleRequest(w.rule, { nonce: "an-elsewhere-nonce-0123456789", responseUri: `${ELSEWHERE}/door`, state: "elsewhere" });
    const changed: readonly (readonly [string, DoorView])[] = [
      ["said signed, sent unsigned elsewhere", { ...signed, requestObject: null, door: elsewhere.client_id, request: elsewhere }],
      ["said unsigned, sent signed", { ...unsigned, requestObject: signed.requestObject, door: signed.door, request: signed.request }],
    ];
    const before = w.traffic();
    for (const [how, v] of changed) {
      const err = await w.wallet.doors.send(v).catch((e) => e);
      expect({ how, refused: isWalletError(err, "DOOR_REFUSED") }).toEqual({ how, refused: true });
    }
    expect({ sent: w.traffic() - before, there: got.length, door: w.desk.received.length }).toEqual({ sent: 0, there: 0, door: 0 });
  });

  test("doors.open given null, undefined, a number or a string that is no request refuses in the person's words (DOOR_REFUSED), as before TM-29r; only a promise of a request is a developer's TypeError", async () => {
    const w = await reviews();
    for (const input of [null, undefined, 42, "not a request"]) {
      const err = await w.wallet.doors.open(input as unknown as object).catch((e) => e);
      expect({ input, refused: isWalletError(err, "DOOR_REFUSED") }).toEqual({ input, refused: true });
    }
    const err = await w.wallet.doors.open(w.desk.request() as unknown as object).catch((e) => e);
    expect(err).toBeInstanceOf(TypeError);
  });
});

describe("TM-29r's fresh read · G and H, held", () => {
  test("G: opening the door's signed request and its unsigned one, five requests that are refused, and saying no to both, stores no byte and sends nothing (d28, d49)", async () => {
    const w = await reviews();
    const before = w.guest.inspect.snapshot();
    const traffic = w.traffic();
    const signed = await w.wallet.doors.open(await w.desk.request());
    const unsigned = await w.wallet.doors.open(w.desk.unsignedRequest());
    const stranger = await generateKeyPair();
    const doorDid = w.desk.clientId.slice(DID_CLIENT_PREFIX.length);
    const req = await w.desk.request();
    const refused: readonly unknown[] = [
      await forged(w.rule, stranger, { did: doorDid, responseUri: `${ELSEWHERE}/door` }),
      await forged(w.rule, stranger, { did: deriveDidKey({ type: "Ed25519", publicKey: stranger.publicKey }), responseUri: `${ELSEWHERE}/door` }),
      await forged(w.rule, stranger, { did: "did:web:reviews.practice.invalid", responseUri: `${REVIEWS}/door` }),
      { ...w.desk.unsignedRequest(), client_id: w.desk.clientId },
      { client_id: req.client_id, request_uri: `${REVIEWS}/request/1` },
    ];
    for (const input of refused) expect(isWalletError(await w.wallet.doors.open(input as object).catch((e) => e), "DOOR_REFUSED")).toBe(true);
    w.wallet.doors.no(signed);
    w.wallet.doors.no(unsigned);
    expect({ stored: w.guest.inspect.snapshot() === before, sent: w.traffic() - traffic, door: w.desk.received.length }).toEqual({ stored: true, sent: 0, door: 0 });
  });

  test("H: after an export and an import, the door's decision is still kept under its full client identifier, rebuilt from the holder's own log: offered to its signed request, never to its unsigned one", async () => {
    const w = await reviews();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()))).decision.status).toBe("stored");
    const { text } = await w.wallet.exportAll({ passphrase: "a practice passphrase" });
    const moved = await createHeadlessWallet({ practice: true, seed: `tm-29r-read-moved-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [w.publisher.did] });
    await moved.wallet.importAll(text, { passphrase: "a practice passphrase" });
    const decisions = (await moved.wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
    expect(decisions.map((e) => e.local.assignedVerifier)).toEqual([w.desk.clientId]);
    expect((await moved.wallet.log.list()).filter((e) => e.kind === "presentation").every((e) => e.kind === "presentation" && e.verifier === w.desk.clientId)).toBe(true);
    await w.desk.publish(readsAGrant(w.desk.did));
    expect(offered(await moved.wallet.doors.open(await w.desk.request()))).toContain(decisions[0]!.slot);
    expect(offered(await moved.wallet.doors.open(w.desk.unsignedRequest()))).not.toContain(decisions[0]!.slot);
  });
});

describe("TM-29r's fresh read · K, the ask path (present.ts), which TM-29r did not change and this read does not fix", () => {
  test("K, characterised: an unsigned ask naming the signed door's full identifier, or the bare DID the door's unsigned request was answered under, from another address, is offered the copy kept as that door's, and the yes sends it there", async () => {
    const w = await yesDoor();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.desk.request()))).status).toBe("sent");
    expect((await w.wallet.doors.send(await w.wallet.doors.open(w.desk.unsignedRequest()))).status).toBe("sent");
    const yeses = await w.yeses();
    const keptSigned = yeses.find((e) => e.local.assignedVerifier === w.desk.clientId);
    const keptBare = yeses.find((e) => e.local.assignedVerifier === w.desk.did);
    expect({ signed: keptSigned !== undefined, bare: keptBare !== undefined }).toEqual({ signed: true, bare: true });
    const got = listen(w.net, ELSEWHERE);
    let n = 0;
    for (const [name, kept] of [[w.desk.clientId, keptSigned!], [w.desk.did, keptBare!]] as const) {
      const view = await w.wallet.present.open(await askRequest(anAsk(name, w.now()), { nonce: `an-elsewhere-ask-nonce-${++n}-0123456789`, responseUri: `${ELSEWHERE}/response` }));
      expect({ name, chosen: view.chosen.n1 }).toEqual({ name, chosen: kept.slot });
      await w.wallet.present.yes(view);
      // The very copy the door holds — its holder key with it — reached the other address.
      expect({ name, there: got.at(-1)!.body!.includes(issuerJwtOf(kept.artifact.value)) }).toEqual({ name, there: true });
    }
    expect(got.length).toBe(2);
  });

  test("K, characterised: an unsigned ask naming the door's full identifier takes a fresh copy first, kept under that identifier, and the door's own signed request is then offered that copy: the door and the other address hold one holder key", async () => {
    const w = await yesDoor();
    const got = listen(w.net, ELSEWHERE);
    const view = await w.wallet.present.open(await askRequest(anAsk(w.desk.clientId, w.now()), { nonce: "an-elsewhere-ask-nonce-0123456789", responseUri: `${ELSEWHERE}/response` }));
    const taken = view.chosen.n1!;
    await w.wallet.present.yes(view);
    const copy = (await w.wallet.records.get(taken))!;
    expect(copy.local.assignedVerifier).toBe(w.desk.clientId);
    const door = await w.wallet.doors.open(await w.desk.request());
    expect(offered(door)).toContain(taken);
    expect((await w.wallet.doors.send(door)).status).toBe("sent");
    const atDoor = w.person.inspect.traffic().find((r) => r.method === "POST" && r.url === `${w.desk.origin}/door`)!.body!;
    expect({ there: got[0]!.body!.includes(issuerJwtOf(copy.artifact.value)), door: atDoor.includes(issuerJwtOf(copy.artifact.value)) }).toEqual({ there: true, door: true });
  });

  test.skip("NEXT: the ask path keeps a door's copies for that door alone - an unsigned request under decentralized_identifier: is refused unread (OpenID4VP 5.9.3: it MUST be signed), a request object is read only when typed oauth-authz-req+jwt (5), and an unsigned ask is offered no copy kept as anyone's, only fresh ones (ADR-0046 5, applied to present.ts)", async () => {
    const w = await yesDoor();
    expect((await w.wallet.doors.send(await w.wallet.doors.open(w.desk.unsignedRequest()))).status).toBe("sent");
    const keptBare = (await w.yeses()).find((e) => e.local.assignedVerifier === w.desk.did)!;
    const underPrefix = await askRequest(anAsk(w.desk.clientId, w.now()), { nonce: "an-elsewhere-ask-nonce-0123456789", responseUri: `${ELSEWHERE}/response` });
    const byBareDid = await askRequest(anAsk(w.desk.did, w.now()), { nonce: "another-elsewhere-ask-nonce-0123456789", responseUri: `${ELSEWHERE}/response` });
    // An ask as a request object with alg none and no typ, its client_id the same outside and in.
    const b64u = (v: unknown) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(v)));
    const untyped = { client_id: w.desk.did, request: `${b64u({ alg: "none" })}.${b64u(byBareDid)}.` };
    // Each part on its own line, so the diff shows which a block has closed: today all three read "ask", "ask" and false.
    expect({
      prefix: (await w.wallet.present.read(underPrefix)).kind,
      typ: (await w.wallet.present.read(untyped)).kind,
      fresh: (await w.wallet.present.open(byBareDid)).chosen.n1 !== keptBare.slot,
    }).toEqual({ prefix: "untrusted", typ: "untrusted", fresh: true });
  });
});

describe("TM-29r's fresh read · D, a send the door answered with an error (older than TM-29r)", () => {
  test("D, characterised: a door that reads the packet and answers 500 leaves the copies it was sent unassigned and unlogged, so the next door is offered them and receives the same holder keys (d62(d)3 does not hold)", async () => {
    const w = await twoDoors();
    const err = await w.wallet.doors.send(await w.wallet.doors.open(await w.deskA.request()), WORD).catch((e) => e);
    expect(isWalletError(err, "SEND_FAILED")).toBe(true);
    expect(w.deskA.received.length).toBe(1);
    expect((await w.wallet.records.list()).filter((e) => e.local.assignedVerifier !== null).length).toBe(0);
    expect((await w.wallet.log.list()).filter((e) => e.kind === "presentation").length).toBe(0);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await w.deskB.request()), WORD)).status).toBe("sent");
    const a = new Set(w.deskA.received[0]!.holderKeys);
    expect(w.deskB.received[0]!.holderKeys.some((k) => a.has(k))).toBe(true);
  });

  test.skip("NEXT: a copy that has left the device is the door's it went to, whatever the door answers - after a send the door answered 500, or that never came back, the copies are kept and logged as that door's, and the next door is offered none of them (d62(d)3; doors.ts and present.ts assign only after a 2xx today)", async () => {
    const w = await twoDoors();
    await w.wallet.doors.send(await w.wallet.doors.open(await w.deskA.request()), WORD).catch(() => undefined);
    await w.wallet.doors.send(await w.wallet.doors.open(await w.deskB.request()), WORD);
    const a = new Set(w.deskA.received[0]!.holderKeys);
    expect(w.deskB.received[0]!.holderKeys.some((k) => a.has(k))).toBe(false);
  });
});
