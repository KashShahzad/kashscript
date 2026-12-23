/**
 * TM-29i, the fresh read: an adversarial read of the wallet's half of ADR-0044 by a session that did not build it.
 * Each test here is an attack on a rule the build must keep. A test that guards a rule the code already kept was seen
 * failing with that rule's check switched off by hand; a test that found a hole was committed failing, before its fix.
 * A `FOUNDER'S:` test is skipped: closing what it shows needs a decision that is the founder's, and it fails unskipped.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, sep } from "node:path";
import { verifyTrustList, type EncryptedKeyBackup } from "@kashscript/attest/holder";
import { decodeJws, didOfJwk, jwkOf, keyOfJwk, signJws } from "@kashscript/attest/sd-jwt";
import { deriveDid, generateKeyPair, parseDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { DECISION_VCT, issueDecision, readDecision, ruleRequest, type DecisionBody, type PacketCheck, type ReadRule } from "@kashscript/predicate";
import { bookingReviewAboutRule, bookingReviewRule, registerPracticeTypes, WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { decryptKeyBackup } from "../src/crypto/jwe";
import { isWalletError, WalletError } from "../src/errors";
import type { KeyEntry } from "../src/keys";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PracticeVerifier, PRACTICE_T0, type Handler } from "../src/headless";
import { json } from "../src/headless/practice/network";
import type { HttpRequest, HttpResponse } from "../src/platform";
import { fetchTransport } from "../src/transport";
import { DEFAULT_COPY, fill, type Wallet } from "../src/index";
import { acceptAndHold, hostBooking } from "./helpers";

// One test here ran at 4640 ms on a machine busy with another suite (2026-12-23), within a second of Bun's 5-second
// default. So every test in this file has 30 seconds: a test that hangs still fails (TM-29x, ADR-0048 §5).
setDefaultTimeout(30_000);

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const DATES = { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) };

const REVIEWS = "https://reviews.practice.invalid";
/** Another origin: a third party the door's desk, or whoever wrote its metadata, would send the wallet to. */
const ELSEWHERE = "https://elsewhere.practice.invalid";

const keysOf = (wallet: Wallet): Promise<readonly KeyEntry[]> => (wallet as unknown as { core: { keys: { list(): Promise<readonly KeyEntry[]> } } }).core.keys.list();
const keyIdsOf = async (wallet: Wallet): Promise<readonly string[]> => (await keysOf(wallet)).map((k) => k.keyId);
const decisionsOf = async (wallet: Wallet) => (await wallet.records.list()).filter((e) => e.manifest.type.tag === DECISION_VCT);
const originOf = (r: HttpRequest): string => new URL(r.url).origin;

/** The guest of TM-29i's own tests, with a review desk whose rule names the listing (`kash.rule@1.5.0`). */
async function world() {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const booking = await hostBooking(PRACTICE_T0);
  const hosts = await verifyTrustList(await publisher.list([{ did: booking.host.did, label: "A practice host", dsts: [WORK_RECORD_TYPE] }]), { pinnedPublishers: [publisher.did], nowSec: now() });
  const desk = async (origin: string, name: string, person = false): Promise<{ readonly desk: PracticeDesk; readonly rule: ReadRule }> => {
    const d = await PracticeDesk.create({ origin, name, now });
    d.trustLists = [hosts];
    const base = bookingReviewAboutRule({ author: d.did }, { dates: DATES });
    const rule = await d.publish(person ? { ...base, id: `${d.did}/rule/booking-review-listing-person`, outcome: { ...base.outcome, automaticYes: false } } : base);
    net.mount(d.origin, d.handler);
    return { desk: d, rule };
  };
  const guest = await createHeadlessWallet({ practice: true, seed: `tm-29i-read-${Math.random()}`, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await guest.wallet.proof.set(booking.host.did, "on", "A practice host");
  const { keyId: guestKey } = await acceptAndHold(guest.wallet, booking, PRACTICE_T0 - 4 * DAY + 600);
  const listDesks = async (...ds: readonly PracticeDesk[]) => {
    await guest.wallet.trust.add(await publisher.list(ds.map((d) => ({ did: d.did, label: d.name, dsts: [DECISION_VCT] }))));
  };
  /** Every name in the store that holds a waiting decision. */
  const waiting = () => [...guest.inspect.blobs().keys()].filter((n) => n.startsWith("w.wd."));
  /** Every request the wallet sent to `origin`. */
  const sentTo = (origin: string) => guest.inspect.traffic().filter((r) => originOf(r) === origin);
  return { clock, now, net, publisher, booking, guestKey, guest, wallet: guest.wallet, desk, listDesks, waiting, sentTo };
}

/** The desk's handler, with one of its two metadata documents rewritten on its way to the wallet. */
const metadata = (handler: Handler, doc: "openid-credential-issuer" | "oauth-authorization-server", rewrite: (m: Record<string, unknown>) => Record<string, unknown>): Handler => async (req) => {
  const res = await handler(req);
  if (req.method !== "GET" || new URL(req.url).pathname !== `/.well-known/${doc}`) return res;
  return json(res.status, rewrite(JSON.parse(res.text) as Record<string, unknown>));
};

/**
 * A third party that relays whatever reaches it to the desk, so that a wallet which let a request go there would still
 * get its copy, with nothing on the person's side to show that the pre-authorized code, the access token or the key's
 * proof went through someone else. Its authorization-server document names itself, as one would.
 */
const relay = (desk: PracticeDesk): Handler => async (req) => {
  const res = await desk.handler({ ...req, url: req.url.replace(ELSEWHERE, desk.origin) });
  if (req.method === "GET" && new URL(req.url).pathname === "/.well-known/oauth-authorization-server") {
    return json(res.status, { ...(JSON.parse(res.text) as Record<string, unknown>), issuer: ELSEWHERE });
  }
  return res;
};

describe("TM-29i, the read · every endpoint the copy is collected from is on the door's own origin", () => {
  const cases: readonly { readonly endpoint: string; readonly doc: "openid-credential-issuer" | "oauth-authorization-server"; readonly rewrite: (m: Record<string, unknown>) => Record<string, unknown> }[] = [
    { endpoint: "the token endpoint (the pre-authorized code)", doc: "oauth-authorization-server", rewrite: (m) => ({ ...m, token_endpoint: `${ELSEWHERE}/token` }) },
    { endpoint: "the nonce endpoint", doc: "openid-credential-issuer", rewrite: (m) => ({ ...m, nonce_endpoint: `${ELSEWHERE}/nonce` }) },
    { endpoint: "the credential endpoint (the access token and the key's proof)", doc: "openid-credential-issuer", rewrite: (m) => ({ ...m, credential_endpoint: `${ELSEWHERE}/credential` }) },
    { endpoint: "the authorization server the issuer's metadata names", doc: "openid-credential-issuer", rewrite: (m) => ({ ...m, authorization_servers: [ELSEWHERE] }) },
  ];
  for (const c of cases) {
    test(`${c.endpoint} on another origin: refused before anything goes there, and no key is left`, async () => {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      await w.listDesks(desk);
      w.net.mount(desk.origin, metadata(desk.handler, c.doc, c.rewrite));
      w.net.mount(ELSEWHERE, relay(desk));
      const before = await keyIdsOf(w.wallet);
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      expect(sent.status).toBe("sent");
      expect(sent.decision).toMatchObject({ status: "refused", code: "OFFER_ORIGIN" });
      expect(w.sentTo(ELSEWHERE)).toEqual([]);
      expect(await keyIdsOf(w.wallet)).toEqual(before);
      expect(await decisionsOf(w.wallet)).toEqual([]);
      expect(w.waiting()).toEqual([]);
    });
  }

  test("the deferred endpoint on another origin, named only when a person's decision waits: refused, its key removed, and nothing is ever asked there", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    w.net.mount(desk.origin, metadata(desk.handler, "openid-credential-issuer", (m) => ({ ...m, deferred_credential_endpoint: `${ELSEWHERE}/deferred` })));
    w.net.mount(ELSEWHERE, relay(desk));
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "OFFER_ORIGIN" });
    expect(await keyIdsOf(w.wallet)).toEqual(before);
    expect(w.waiting()).toEqual([]);
    // A person decides, and the app resumes later: there is nothing to collect, and nothing goes elsewhere.
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect(w.sentTo(ELSEWHERE)).toEqual([]);
    expect(await decisionsOf(w.wallet)).toEqual([]);
  });

  test("issuer metadata that names another issuer than the offer's is not used: nothing further is sent, and no key is made", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    w.net.mount(desk.origin, metadata(desk.handler, "openid-credential-issuer", (m) => ({ ...m, credential_issuer: ELSEWHERE })));
    w.net.mount(ELSEWHERE, relay(desk));
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "OFFER_ORIGIN" });
    expect(w.guest.inspect.traffic().map((r) => new URL(r.url).pathname)).toEqual(["/door", "/.well-known/openid-credential-issuer"]);
    expect(await keyIdsOf(w.wallet)).toEqual(before);
  });

  test("authorization-server metadata that names another issuer than the one asked is not used (RFC 8414 §3.3): no code is sent, and no key is made", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    w.net.mount(desk.origin, metadata(desk.handler, "oauth-authorization-server", (m) => ({ ...m, issuer: ELSEWHERE })));
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "OFFER_ORIGIN" });
    expect(w.guest.inspect.traffic().some((r) => new URL(r.url).pathname === "/token")).toBe(false);
    expect(await keyIdsOf(w.wallet)).toEqual(before);
  });

  test("an origin is compared as an origin: another port, http, a third party behind userinfo or a trailing dot is refused; the same origin written in capitals or with its default port is the door's", async () => {
    for (const [token, door] of [
      ["https://reviews.practice.invalid:8443/token", false],
      ["http://reviews.practice.invalid/token", false],
      [`https://reviews.practice.invalid@elsewhere.practice.invalid/token`, false],
      ["https://reviews.practice.invalid./token", false],
      ["https://REVIEWS.practice.invalid/token", true],
      ["https://reviews.practice.invalid:443/token", true],
    ] as const) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      await w.listDesks(desk);
      w.net.mount(desk.origin, metadata(desk.handler, "oauth-authorization-server", (m) => ({ ...m, token_endpoint: token })));
      w.net.mount(ELSEWHERE, relay(desk));
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      if (door) {
        expect({ token, decision: sent.decision.status }).toEqual({ token, decision: "stored" });
      } else {
        expect({ token, decision: sent.decision }).toMatchObject({ token, decision: { status: "refused", code: "OFFER_ORIGIN" } });
        expect({ token, sent: w.guest.inspect.traffic().filter((r) => originOf(r) !== desk.origin).map((r) => r.url) }).toEqual({ token, sent: [] });
      }
    }
  });
});

describe("TM-29i, the read · a key that goes twice", () => {
  test("resume called twice at once (an app's timer and its return to the foreground) keeps one copy, bound to the key first proved, and that key stays", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const proved = desk.provedKeys[0]!;
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    await Promise.all([w.wallet.receive.resume(), w.wallet.receive.resume()]);
    const copies = await decisionsOf(w.wallet);
    // One key binds one copy (Q4), and the copy can still be shown with it: its key was not removed under it.
    expect(copies.map((c) => c.local.boundKey)).toEqual([proved]);
    expect(await keyIdsOf(w.wallet)).toContain(proved);
    expect(w.waiting()).toEqual([]);
    expect(desk.provedKeys).toEqual([proved]);
  });

  test("resume called twice at once, at a desk that ends the transaction when it hands the copy over: the other call's 'ended' never removes the key under the copy", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const proved = desk.provedKeys[0]!;
    // The desk hands the copy to the first collection of a transaction; any later one is told the transaction has ended (§9.3).
    const collected = new Set<string>();
    w.net.mount(desk.origin, async (req) => {
      if (req.method !== "POST" || new URL(req.url).pathname !== "/deferred") return desk.handler(req);
      const id = (JSON.parse(req.body!) as { transaction_id: string }).transaction_id;
      if (collected.has(id)) return json(400, { error: "invalid_transaction_id" });
      collected.add(id);
      return desk.handler(req);
    });
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    await Promise.all([w.wallet.receive.resume(), w.wallet.receive.resume()]);
    const copies = await decisionsOf(w.wallet);
    expect(copies.map((c) => c.local.boundKey)).toEqual([proved]);
    expect(await keyIdsOf(w.wallet)).toContain(proved);
    expect(w.waiting()).toEqual([]);
  });

  /** The vault of a wallet, reached as the store's own names are: for a test that stops the app between two writes. */
  const vaultOf = (wallet: Wallet) => (wallet as unknown as { core: { vault: { remove(name: string): Promise<void> } } }).core.vault;

  test("a failure after the copy is kept, before its wait is cleared, never removes the key under the copy", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const proved = desk.provedKeys[0]!;
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    const vault = vaultOf(w.wallet);
    const remove = vault.remove.bind(vault);
    let failOnce = true;
    vault.remove = async (name: string) => {
      if (failOnce && name.startsWith("w.wd.")) {
        failOnce = false;
        throw new Error("the store refused one write");
      }
      return remove(name);
    };
    await w.wallet.receive.resume();
    const copies = await decisionsOf(w.wallet);
    expect(copies.map((c) => c.local.boundKey)).toEqual([proved]);
    expect(await keyIdsOf(w.wallet)).toContain(proved);
  });

  test("an app stopped after the copy is kept, before its wait is cleared: the next resume asks nothing, clears the wait, and the key stays with its copy", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const proved = desk.provedKeys[0]!;
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    // The app stops between keeping the copy and clearing its wait: the clearing never happens.
    const vault = vaultOf(w.wallet);
    const remove = vault.remove.bind(vault);
    let stopOnce = true;
    vault.remove = async (name: string) => {
      if (stopOnce && name.startsWith("w.wd.")) {
        stopOnce = false;
        return;
      }
      return remove(name);
    };
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect(w.waiting()).toHaveLength(1);
    // Opened again later: the desk handed its copy over and ended the transaction, so asking would be told it has ended.
    w.clock.t += DAY;
    const quiet = w.sentTo(desk.origin).length;
    await w.wallet.receive.resume();
    expect(w.sentTo(desk.origin).length).toBe(quiet);
    expect(w.waiting()).toEqual([]);
    expect((await decisionsOf(w.wallet)).map((c) => c.local.boundKey)).toEqual([proved]);
    expect(await keyIdsOf(w.wallet)).toContain(proved);
  });

  test("an export made in that window, before anything resumes, carries the kept copy's key in the backup asked for, and counts nothing as waiting", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const proved = desk.provedKeys[0]!;
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    const vault = vaultOf(w.wallet);
    const remove = vault.remove.bind(vault);
    let stopOnce = true;
    vault.remove = async (name: string) => {
      if (stopOnce && name.startsWith("w.wd.")) {
        stopOnce = false;
        return;
      }
      return remove(name);
    };
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect(w.waiting()).toHaveLength(1);
    // Opened again, and the person exports before the app resumes anything.
    const passphrase = "a practice passphrase";
    const out = await w.wallet.exportAll({ passphrase });
    expect(out.waitingDecisions).toBe(0);
    const backup = await decryptKeyBackup((JSON.parse(out.text) as { encryptedKeyBackup: EncryptedKeyBackup }).encryptedKeyBackup, passphrase);
    expect(backup.keys.map((k) => k.keyid)).toContain(proved);
    // On a new phone the copy is still bound to its key, so it can still be shown as the person's own.
    const moved = await createHeadlessWallet({ practice: true, seed: `tm-29i-read-moved-${Math.random()}`, now: w.now, transport: w.net.transport, pinnedPublishers: [w.publisher.did] });
    await moved.wallet.importAll(out.text, { passphrase });
    expect((await decisionsOf(moved.wallet)).map((c) => c.local.boundKey)).toEqual([proved]);
  });
});

/** The desk's handler, with its answer to one method and path replaced (the desk still sees the request). */
const onPath = (handler: Handler, method: "GET" | "POST", path: string, answer: (res: HttpResponse, req: HttpRequest) => HttpResponse | Promise<HttpResponse>): Handler => async (req) => {
  if (req.method !== method || new URL(req.url).pathname !== path) return handler(req);
  return answer(await handler(req), req);
};
const bodyOf = (res: HttpResponse): Record<string, unknown> => JSON.parse(res.text) as Record<string, unknown>;
const pathsOf = (rs: readonly HttpRequest[]): readonly string[] => rs.map((r) => `${r.method} ${new URL(r.url).pathname}`);

/** A door that reads, as a yes, a decision its own desk made: where a decision copy could be shown again. */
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

describe("TM-29i, the read · every refusal leaves nothing behind: no key, no wait, no copy, and no second try", () => {
  const faults: readonly { readonly name: string; readonly method: "GET" | "POST"; readonly path: string; readonly person?: boolean; readonly answer: (res: HttpResponse) => HttpResponse | Promise<HttpResponse> }[] = [
    { name: "the issuer's metadata answers 500", method: "GET", path: "/.well-known/openid-credential-issuer", answer: () => json(500, {}) },
    { name: "the authorization server's metadata answers 404", method: "GET", path: "/.well-known/oauth-authorization-server", answer: () => json(404, {}) },
    { name: "the authorization server would need a client id", method: "GET", path: "/.well-known/oauth-authorization-server", answer: (res) => json(200, { ...bodyOf(res), "pre-authorized_grant_anonymous_access_supported": false }) },
    { name: "the token endpoint refuses the code", method: "POST", path: "/token", answer: () => json(400, { error: "invalid_grant" }) },
    // A nonce endpoint that answers 408, 429 or 5xx is a wait since TM-29y (ADR-0049 §6), as the credential endpoint's
    // is: its tests are in tm-29y.test.ts. Any other answer from it is still a refusal.
    { name: "the nonce endpoint refuses the request", method: "POST", path: "/nonce", answer: () => json(400, { error: "invalid_request" }) },
    // A credential endpoint that answers 408, 429 or 5xx is a wait since TM-29w (ADR-0047 §5): its own block below.
    { name: "the connection drops at the credential endpoint", method: "POST", path: "/credential", answer: () => Promise.reject(new Error("connection reset")) },
    { name: "the credential endpoint refuses the proof", method: "POST", path: "/credential", answer: () => json(400, { error: "invalid_proof" }) },
    { name: "the credential endpoint hands over no credential", method: "POST", path: "/credential", answer: () => json(200, { credentials: [] }) },
    { name: "the credential endpoint's credentials hide under __proto__", method: "POST", path: "/credential", answer: (res) => ({ status: 200, text: `{"__proto__":${res.text}}` }) },
    { name: "the copy's retention has already passed", method: "POST", path: "/credential", answer: (res) => json(200, { ...bodyOf(res), kash_retention_until: PRACTICE_T0 - DAY }) },
    { name: "a 202 with no interval", method: "POST", path: "/credential", person: true, answer: (res) => json(202, { transaction_id: bodyOf(res).transaction_id }) },
    { name: "a 202 with an interval of 0", method: "POST", path: "/credential", person: true, answer: (res) => json(202, { ...bodyOf(res), interval: 0 }) },
    { name: "a 202 with a negative interval", method: "POST", path: "/credential", person: true, answer: (res) => json(202, { ...bodyOf(res), interval: -60 }) },
    { name: "a 202 with an interval that is not a number", method: "POST", path: "/credential", person: true, answer: (res) => json(202, { ...bodyOf(res), interval: "60" }) },
    { name: "a 202 with no transaction", method: "POST", path: "/credential", person: true, answer: () => json(202, { interval: 60 }) },
    { name: "a 202 with an empty transaction", method: "POST", path: "/credential", person: true, answer: () => json(202, { transaction_id: "", interval: 60 }) },
    { name: "a 202 from a desk whose metadata names no deferred endpoint", method: "GET", path: "/.well-known/openid-credential-issuer", person: true, answer: (res) => json(200, { ...bodyOf(res), deferred_credential_endpoint: undefined }) },
  ];
  for (const f of faults) {
    test(`${f.name}: the answer stands, the copy is refused, and nothing of it is left`, async () => {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk", f.person === true);
      await w.listDesks(desk);
      w.net.mount(desk.origin, onPath(desk.handler, f.method, f.path, f.answer));
      const before = await keyIdsOf(w.wallet);
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      expect(sent.status).toBe("sent");
      expect(sent.decision.status).toBe("refused");
      expect(await keyIdsOf(w.wallet)).toEqual(before);
      expect(w.waiting()).toEqual([]);
      expect(await decisionsOf(w.wallet)).toEqual([]);
      // Never a second proof, and never a retry with the key that was made: one credential request at most.
      expect(pathsOf(w.sentTo(desk.origin)).filter((p) => p === "POST /credential").length).toBeLessThanOrEqual(1);
    });
  }

  test("the copy's key is made only once the token is live: while the code is on its way, no key has been made for it", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const before = await keyIdsOf(w.wallet);
    let atToken = null as readonly string[] | null;
    let atNonce = null as readonly string[] | null;
    w.net.mount(desk.origin, async (req) => {
      const path = new URL(req.url).pathname;
      if (req.method === "POST" && path === "/token") atToken = await keyIdsOf(w.wallet);
      if (req.method === "POST" && path === "/nonce") atNonce = await keyIdsOf(w.wallet);
      return desk.handler(req);
    });
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    expect([...(atToken ?? [])].sort()).toEqual([...before].sort());
    expect([...(atNonce ?? [])].sort()).toEqual([...before, copy.local.boundKey!].sort());
  });
});

describe("TM-29i, the read · what leaves the wallet", () => {
  test("before the yes nothing; on it the answer, then the issuer's two documents, the token, a nonce and one credential request — each on the door's origin, each with only its own fields, and a proof that names only the copy's key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const view = await w.wallet.doors.open(await desk.request());
    expect(w.guest.inspect.traffic()).toEqual([]);
    expect((await w.wallet.doors.send(view)).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    const traffic = w.guest.inspect.traffic();
    expect(pathsOf(traffic)).toEqual([
      "POST /door",
      "GET /.well-known/openid-credential-issuer",
      "GET /.well-known/oauth-authorization-server",
      "POST /token",
      "POST /nonce",
      "POST /credential",
    ]);
    expect(traffic.every((r) => originOf(r) === desk.origin)).toBe(true);
    expect(traffic.map((r) => Object.keys(r.headers).sort())).toEqual([["content-type"], ["accept"], ["accept"], ["content-type"], [], ["authorization", "content-type"]]);
    expect(traffic[4]!.body).toBeNull();
    const proof = decodeJws((JSON.parse(traffic[5]!.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!)!;
    // No client id, no key of the wallet's own beside the copy's, no attestation, no certificate, no device.
    // TM-29w: the copy's key is named by its public jwk (OpenID4VCI 1.0 F.1), never by a did:kash kid.
    expect(Object.keys(proof.header).sort()).toEqual(["alg", "jwk", "typ"]);
    expect(Object.keys(proof.header.jwk as object).sort()).toEqual(["crv", "kty", "x"]);
    expect(didOfJwk(proof.header.jwk)).toBe(copy.local.boundKey);
    expect(proof.header.typ).toBe("openid4vci-proof+jwt");
    expect(Object.keys(proof.payload).sort()).toEqual(["aud", "iat", "nonce"]);
    expect(proof.payload.aud).toBe(desk.origin);
  });

  test("a copy the wallet refuses sends the desk exactly what a copy it keeps does, and nothing after", async () => {
    const kept = await world();
    const a = await kept.desk(REVIEWS, "A practice reviews desk");
    await kept.listDesks(a.desk);
    expect((await kept.wallet.doors.send(await kept.wallet.doors.open(await a.desk.request()))).decision.status).toBe("stored");
    const refused = await world();
    const b = await refused.desk(REVIEWS, "A practice reviews desk");
    await refused.listDesks(b.desk);
    refused.net.mount(b.desk.origin, onPath(b.desk.handler, "POST", "/credential", (res) => json(200, { credentials: [...(bodyOf(res).credentials as unknown[]), ...(bodyOf(res).credentials as unknown[])] })));
    expect((await refused.wallet.doors.send(await refused.wallet.doors.open(await b.desk.request()))).decision.status).toBe("refused");
    expect(pathsOf(refused.guest.inspect.traffic())).toEqual(pathsOf(kept.guest.inspect.traffic()));
    refused.clock.t += 30 * DAY;
    kept.clock.t += 30 * DAY;
    await refused.wallet.receive.resume();
    await kept.wallet.receive.resume();
    expect(pathsOf(refused.guest.inspect.traffic())).toEqual(pathsOf(kept.guest.inspect.traffic()));
  });

  test("a waiting decision is asked with its transaction and its access token alone, and neither is in the holder's log, in what resume returns, or in what send returned", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    let issued: { transaction_id: string; token: string } | null = null;
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/credential", (res, req) => {
      issued = { transaction_id: bodyOf(res).transaction_id as string, token: req.headers.authorization!.replace(/^Bearer /, "") };
      return res;
    }));
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision.status).toBe("waiting");
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    const results = await w.wallet.receive.resume();
    expect(results.map((r) => r.status)).toEqual(["stored"]);
    const asked = w.sentTo(desk.origin).filter((r) => new URL(r.url).pathname === "/deferred");
    expect(asked).toHaveLength(1);
    expect(JSON.parse(asked[0]!.body!)).toEqual({ transaction_id: issued!.transaction_id });
    expect(asked[0]!.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${issued!.token}` });
    for (const secret of [issued!.transaction_id, issued!.token]) {
      for (const [where, text] of [
        ["log", JSON.stringify(await w.wallet.log.list())],
        ["resume", JSON.stringify(results)],
        ["send", JSON.stringify(sent.decision)],
      ] as const) {
        expect({ where, holds: text.includes(secret) }).toEqual({ where, holds: false });
      }
    }
  });
});

describe("TM-29i, the read · what the wallet keeps", () => {
  test("a copy another organisation's desk made, under its own rule and about its own packet, bound to the very key proved here, is refused: the copy must read as this door's decision", async () => {
    const w = await world();
    const a = await w.desk(REVIEWS, "A practice reviews desk");
    const b = await w.desk("https://other-reviews.practice.invalid", "Another practice reviews desk");
    await w.listDesks(a.desk, b.desk);
    // The guest answers B; B's offer is taken out on its way back, so B keeps its decision and the guest holds none.
    w.net.mount(b.desk.origin, onPath(b.desk.handler, "POST", "/door", (res) => json(res.status, { ...bodyOf(res), decision_offer: undefined })));
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await b.desk.request()))).decision.status).toBe("none");
    const ticket = (b.desk as unknown as { tickets: { check: PacketCheck; rule: ReadRule; body: DecisionBody }[] }).tickets[0]!;
    const keyB = (b.desk as unknown as { key: KashKeyPair }).key;
    // At A, the credential endpoint hands back B's decision, signed by B, bound to the key the wallet has just proved to A.
    w.net.mount(a.desk.origin, onPath(a.desk.handler, "POST", "/credential", async (_res, req) => {
      const proof = (JSON.parse(req.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!;
      // The key the proof names: by its jwk since TM-29w, by its did:kash kid before.
      const header = decodeJws(proof)!.header;
      const holder = header.jwk !== undefined ? keyOfJwk(header.jwk)! : parseDidKey(header.kid as string);
      const credential = await issueDecision({
        body: ticket.body,
        rule: ticket.rule,
        issuer: { did: b.desk.did, privateKey: keyB.privateKey, publicKey: keyB.publicKey },
        holderPublicKey: holder,
        iatUnix: w.now(),
        expUnix: w.now() + 365 * DAY,
        packetAbout: ticket.check.about,
        forAskingDoor: true,
      });
      return json(200, { credentials: [{ credential }] });
    }));
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await a.desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "RECORD_REFUSED" });
    expect(await keyIdsOf(w.wallet)).toEqual(before);
    expect(await decisionsOf(w.wallet)).toEqual([]);
  });

  test("the copy this desk made for an earlier answer, handed back again for a new one, is refused at once: it is bound to another key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const first = (await decisionsOf(w.wallet))[0]!;
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/credential", () => json(200, { credentials: [{ credential: first.artifact.value }] })));
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toMatchObject({ status: "refused", code: "RECORD_REFUSED" });
    expect(await keyIdsOf(w.wallet)).toEqual(before);
    expect((await decisionsOf(w.wallet)).map((c) => [c.slot, c.local.boundKey])).toEqual([[first.slot, first.local.boundKey]]);
  });

  test("a person's no comes back as the person's own receipt (d84(a)), that door's alone, and is never read as a grant", async () => {
    const w = await world();
    const { desk, rule } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    await desk.decide(0, "no");
    w.clock.t += DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    const copy = (await decisionsOf(w.wallet))[0]!;
    const read = await readDecision(copy.artifact.value as string, { nowSec: w.now(), rule });
    expect({ ok: read?.ok, outcome: read?.decision.outcome, about: read?.decision.about }).toEqual({ ok: true, outcome: "no", about: undefined });
    expect(copy.local.assignedVerifier).toBe(desk.clientId);
    await desk.publish(readsAGrant(desk.did));
    const view = await w.wallet.doors.open(await desk.request());
    expect(view.checklist.rows.flatMap((r) => r.receipts)).not.toContain(copy.slot);
  });
});

describe("TM-29i, the read · the per-place switch, and nothing else arriving unasked", () => {
  test("with records switched off for the desk's place, the yes at its door still keeps that door's one copy (Q3), and the switch stays off", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    await w.wallet.proof.set(desk.origin, "off");
    await w.wallet.proof.set(desk.did, "off");
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    expect(await decisionsOf(w.wallet)).toHaveLength(1);
    expect([await w.wallet.proof.get(desk.origin), await w.wallet.proof.get(desk.did)]).toEqual(["off", "off"]);
  });

  test("an offer on the door's own origin for anything but its one decision is refused before any code is sent, and no key is made", async () => {
    for (const ids of [["practice-yes"], ["practice-visit"], ["decision", "practice-yes"]]) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      await w.listDesks(desk);
      const offer = { credential_issuer: desk.origin, credential_configuration_ids: ids, grants: { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "a-practice-code" } } };
      w.net.mount(desk.origin, onPath(desk.handler, "POST", "/door", (res) => json(res.status, { ...bodyOf(res), decision_offer: offer })));
      const before = await keyIdsOf(w.wallet);
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      expect({ ids, decision: sent.decision }).toMatchObject({ ids, decision: { status: "refused", code: "OFFER_INVALID" } });
      expect(pathsOf(w.sentTo(desk.origin)).filter((p) => p === "POST /token")).toEqual([]);
      expect(await keyIdsOf(w.wallet)).toEqual(before);
      expect(await w.wallet.records.list()).toHaveLength(1);
    }
  });
});

describe("TM-29i, the read · presenting the copy later", () => {
  test("an ask (OpenID4VP) never shows a door's decision copy: only copies of a yes answer an ask", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    const verifier = await PracticeVerifier.create({ origin: "https://verifier.practice.invalid", name: "A practice verifier", now: w.now });
    w.net.mount(verifier.origin, verifier.handler);
    const view = await w.wallet.present.open(await verifier.request(verifier.ask("ask:practice-any-yes")));
    expect(view.answerable).toBe(false);
    expect(Object.values(view.chosen)).not.toContain(copy.slot);
  });
});

describe("TM-29i, the read · the package", () => {
  test("the real transport follows no redirect, and sends no cookie or referrer: a redirect could carry a request, its token or a key's proof to another origin", async () => {
    let init: RequestInit | undefined;
    const transport = fetchTransport((async (_url: unknown, i?: RequestInit) => {
      init = i;
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch);
    await transport({ url: "https://reviews.practice.invalid/credential", method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect({ redirect: init?.redirect, credentials: init?.credentials, referrerPolicy: init?.referrerPolicy, cache: init?.cache }).toEqual({ redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });
  });

  test("nothing outside the headless mode reaches the practice desk, issuer or network", () => {
    const src = join(import.meta.dir, "..", "src");
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts")) files.push(p);
      }
    };
    walk(src);
    for (const f of files.filter((p) => !p.includes(`${sep}headless${sep}`))) {
      const code = readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      expect({ file: f, headless: /(from|import)\s*\(?\s*["'][^"']*headless[^"']*["']/.test(code) }).toEqual({ file: f, headless: false });
    }
  });
});

/**
 * What the read could show but not close: each closes only on a decision that is the founder's. Each is skipped, and
 * was seen failing unskipped on the tree it was written against.
 */
describe("TM-29i, the read · the founder's", () => {
  test("a waiting decision ends 30 days after it began, the founder's number of 2026-12-22, whatever the desk does: one that answers 202 for ever, names an interval of years, or names as its transaction the very key proved to it no longer keeps a sealed access token and a proved key in the wallet for good (TM-29w, ADR-0047 §3; skipped as FOUNDER'S until then)", async () => {
    for (const how of ["a 202 for ever", "an interval of years", "a transaction named as the proved key"] as const) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
      await w.listDesks(desk);
      w.net.mount(desk.origin, async (req) => {
        const path = new URL(req.url).pathname;
        if (req.method === "POST" && path === "/deferred") return json(202, { interval: 60 });
        const res = await desk.handler(req);
        if (req.method !== "POST" || path !== "/credential" || res.status !== 202) return res;
        if (how === "an interval of years") return json(202, { ...bodyOf(res), interval: 1e12 });
        if (how === "a transaction named as the proved key") {
          // The guard refuses to send any of the wallet's own names, so this transaction is never asked for again. The
          // proof names its key by jwk since TM-29w (ADR-0047 §6): the desk names it as the wallet does, by its did.
          const named = didOfJwk(decodeJws((JSON.parse(req.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!)!.header.jwk);
          return json(202, { ...bodyOf(res), transaction_id: named });
        }
        return res;
      });
      expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
      const proved = desk.provedKeys[0]!;
      // Nobody at the desk ever decides. The app is opened once a month, for three years.
      for (let month = 0; month < 36; month++) {
        w.clock.t += 30 * DAY;
        await w.wallet.receive.resume();
      }
      expect({ how, waiting: w.waiting().length, keyKept: (await keyIdsOf(w.wallet)).includes(proved) }).toEqual({ how, waiting: 0, keyKept: false });
    }
  });

  test("a key made for a copy that never came is cleared when the app is next opened and resumes, whether it stopped while the credential request was out or before an unlisted desk's copy was kept or discarded: an entry naming the key's slot is stored before the key is made, and only a key an entry names is ever cleared, never by a sweep (TM-29w, ADR-0047 §4; skipped as FOUNDER'S until then)", async () => {
    for (const how of ["stopped while the credential request is out", "an unlisted desk's copy, never kept or discarded"] as const) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      if (how === "stopped while the credential request is out") {
        await w.listDesks(desk);
        // The credential request goes out, and the app is stopped before its answer arrives.
        let reached!: () => void;
        const out = new Promise<void>((r) => {
          reached = r;
        });
        w.net.mount(desk.origin, onPath(desk.handler, "POST", "/credential", () => {
          reached();
          return new Promise<HttpResponse>(() => undefined);
        }));
        const before = await keyIdsOf(w.wallet);
        void desk.request().then((r) => w.wallet.doors.open(r)).then((view) => w.wallet.doors.send(view));
        await out;
        // Opened again a day later (TM-29w: a reopen, as the words say), and resumed.
        const again = await w.guest.reopen();
        w.net.mount(desk.origin, desk.handler);
        w.clock.t += DAY;
        const results = await again.receive.resume();
        expect({ how, left: (await keyIdsOf(again)).filter((k) => !before.includes(k)).length, waiting: w.waiting().length }).toEqual({ how, left: 0, waiting: 0 });
        expect(results).toMatchObject([{ status: "ended", reason: "not-arrived", counterparty: desk.origin }]);
      } else {
        const before = await keyIdsOf(w.wallet);
        expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("needs-keep-choice");
        // The choice lives only in the app's memory; the app is closed before it is made (TM-29w: a reopen).
        const again = await w.guest.reopen();
        w.clock.t += DAY;
        const results = await again.receive.resume();
        expect({ how, left: (await keyIdsOf(again)).filter((k) => !before.includes(k)).length, waiting: w.waiting().length }).toEqual({ how, left: 0, waiting: 0 });
        expect(results).toMatchObject([{ status: "ended", reason: "not-chosen", counterparty: desk.origin }]);
      }
    }
  });

  test("a door's request from another origin that names the deciding organisation as its client_id is never offered that door's copy, and nothing goes there: the door signs its requests, its copy is kept under its signed client identifier, and an unsigned request is offered no copy kept as a door's (TM-29r, ADR-0046; skipped as FOUNDER'S until then)", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const copy = (await decisionsOf(w.wallet))[0]!;
    // The desk publishes a rule that reads its own grants. The rule is public: someone elsewhere asks with it, naming the desk.
    const grants = await desk.publish(readsAGrant(desk.did));
    const got: HttpRequest[] = [];
    w.net.mount(ELSEWHERE, async (req) => {
      got.push(req);
      return json(200, {});
    });
    let offered = false;
    try {
      const view = await w.wallet.doors.open(ruleRequest(grants, { nonce: "an-impersonators-nonce-0123456789", responseUri: `${ELSEWHERE}/door`, state: "an-impersonators-state" }));
      offered = view.checklist.rows.flatMap((r) => r.receipts).includes(copy.slot);
      // The view names the desk's organisation, as its own door would: the person says yes.
      if (offered) await w.wallet.doors.send(view);
    } catch (e) {
      if (!(e instanceof WalletError)) throw e;
    }
    const issuerJwt = (copy.artifact.value as string).split("~")[0]!;
    expect({ offered, reached: got.length, copyThere: got.some((r) => (r.body ?? "").includes(issuerJwt)) }).toEqual({ offered: false, reached: 0, copyThere: false });
  });

  test("a credential endpoint that is only down, busy or slow at the moment of the yes (408, 429, 5xx) is a wait of its own, a credential request rather than a transaction: the token and the key are kept, and the copy is asked for again a minute later (TM-29w, ADR-0047 §5; skipped as FOUNDER'S until then)", async () => {
    for (const status of [503, 429, 408]) {
      const w = await world();
      const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
      await w.listDesks(desk);
      let down = true;
      w.net.mount(desk.origin, async (req) => {
        if (down && req.method === "POST" && new URL(req.url).pathname === "/credential") return json(status, {});
        return desk.handler(req);
      });
      const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
      // The desk is back a minute later, and the app resumes.
      down = false;
      w.clock.t += 60;
      await w.wallet.receive.resume();
      expect({ status, first: sent.decision.status, copies: (await decisionsOf(w.wallet)).length }).toEqual({ status, first: "waiting", copies: 1 });
    }
  });

  test("the copy's key proof names its key by jwk, which OpenID4VCI 1.0 F.1 allows and a stranger's issuer reads without a lookup, never by a did:kash kid it cannot resolve: the header is typ, alg and the public key alone, and the copy is bound to that key (TM-29w, ADR-0047 §6; skipped as FOUNDER'S until then)", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const credential = w.sentTo(desk.origin).find((r) => new URL(r.url).pathname === "/credential")!;
    const header = decodeJws((JSON.parse(credential.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!)!.header;
    expect(header.jwk !== undefined || /^did:(key|jwk):/.test(String(header.kid))).toBe(true);
    // F.1: kid MUST NOT be present if jwk is. The jwk is the public key alone (RFC 7515 4.1.3; RFC 8037 2: no "d").
    expect({ kid: header.kid, keys: Object.keys(header).sort(), jwk: Object.keys(header.jwk as object).sort() }).toEqual({ kid: undefined, keys: ["alg", "jwk", "typ"], jwk: ["crv", "kty", "x"] });
    expect(didOfJwk(header.jwk)).toBe((await decisionsOf(w.wallet))[0]!.local.boundKey);
  });
});

/** The names the vault is asked to write, in order: to see what is stored before what. */
const writesOf = (wallet: Wallet): string[] => {
  const vault = (wallet as unknown as { core: { vault: { put(name: string, v: unknown): Promise<void>; putBytes(name: string, b: Uint8Array): Promise<void> } } }).core.vault;
  const names: string[] = [];
  const put = vault.put.bind(vault);
  const putBytes = vault.putBytes.bind(vault);
  vault.put = async (name, v) => {
    names.push(name);
    return put(name, v);
  };
  vault.putBytes = async (name, b) => {
    names.push(name);
    return putBytes(name, b);
  };
  return names;
};

describe("TM-29w · a copy's key is named before it is made (ADR-0047 §4)", () => {
  test("the entry naming the key's slot is written before anything of the key, and only once the token is live: none while the code is on its way", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    let atToken = -1;
    w.net.mount(desk.origin, async (req) => {
      if (req.method === "POST" && new URL(req.url).pathname === "/token") atToken = w.waiting().length;
      return desk.handler(req);
    });
    const names = writesOf(w.wallet);
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("stored");
    const slot = names.find((n) => n.startsWith("w.wd."))!.slice("w.wd.".length);
    const first = (prefix: string) => names.indexOf(`${prefix}${slot}`);
    expect({ atToken, entryFirst: first("w.wd.") < first("w.ks.") && first("w.wd.") < first("w.k."), keyThere: first("w.k.") >= 0 }).toEqual({ atToken: 0, entryFirst: true, keyThere: true });
    // Kept: the entry is gone, and the key it named binds the copy.
    expect(w.waiting()).toEqual([]);
    expect((await keysOf(w.wallet)).find((k) => k.slot === slot)?.keyId).toBe((await decisionsOf(w.wallet))[0]!.local.boundKey!);
  });

  test("within one run, a resume while the credential request is out leaves its entry and its key alone, and the copy that then arrives is kept on that key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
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
    const sending = desk.request().then((r) => w.wallet.doors.open(r)).then((view) => w.wallet.doors.send(view));
    await out;
    // The app's timer fires while the yes is still being sent: nothing is taken from it.
    w.clock.t += DAY;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect(w.waiting()).toHaveLength(1);
    release();
    expect((await sending).decision.status).toBe("stored");
    expect(w.waiting()).toEqual([]);
    const copy = (await decisionsOf(w.wallet))[0]!;
    expect(await keyIdsOf(w.wallet)).toContain(copy.local.boundKey!);
  });

  test("within one run, a resume leaves an unlisted desk's open keep choice alone; keeping it then keeps the copy on its key and clears its entry", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    // The person is still looking at the choice when the app resumes.
    w.clock.t += DAY;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect(w.waiting()).toHaveLength(1);
    expect((await w.wallet.receive.keep(sent.decision.pending)).status).toBe("stored");
    expect(w.waiting()).toEqual([]);
    const copy = (await decisionsOf(w.wallet))[0]!;
    expect(await keyIdsOf(w.wallet)).toContain(copy.local.boundKey!);
  });

  test("discarding an open keep choice clears its entry with its key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    const before = await keyIdsOf(w.wallet);
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    await w.wallet.receive.discard(sent.decision.pending);
    expect({ waiting: w.waiting(), keys: await keyIdsOf(w.wallet), decisions: (await decisionsOf(w.wallet)).length }).toEqual({ waiting: [], keys: before, decisions: 0 });
  });

  test("a keep choice the app lost when it closed cannot be kept afterwards: nothing is kept on a key that is gone", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    const again = await w.guest.reopen();
    expect((await again.receive.resume()).map((r) => r.status)).toEqual(["ended"]);
    const records = (await again.records.list()).length;
    // An app that kept the choice somewhere and offers it again after the reopen.
    const err = await again.receive.keep(sent.decision.pending).catch((e) => e);
    expect(isWalletError(err, "CHOICE_ENDED")).toBe(true);
    expect({ records: (await again.records.list()).length, decisions: (await decisionsOf(again)).length }).toEqual({ records, decisions: 0 });
  });

  test("only a key an entry names is ever cleared: every key the wallet held before the yes, its own-word and relationship keys among them, is still held after a reopen and a resume clear a lost request", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    // A key bound to nothing kept, made by the person's own word at another door (doors.ts makes one per viewer).
    const own = await (w.wallet as unknown as { core: { keys: { create(p: "copy"): Promise<KeyEntry> } } }).core.keys.create("copy");
    let reached!: () => void;
    const out = new Promise<void>((r) => {
      reached = r;
    });
    w.net.mount(desk.origin, onPath(desk.handler, "POST", "/credential", () => {
      reached();
      return new Promise<HttpResponse>(() => undefined);
    }));
    const before = await keyIdsOf(w.wallet);
    void desk.request().then((r) => w.wallet.doors.open(r)).then((view) => w.wallet.doors.send(view));
    await out;
    const again = await w.guest.reopen();
    await again.receive.resume();
    expect(await keyIdsOf(again)).toEqual(before);
    expect(before).toContain(own.keyId);
  });
});

describe("TM-29w · the practice desk reads a key proof as the engine's desk must (ADR-0047 §6)", () => {
  test("a proof whose key is named by jwk alone, or by a did:kash kid alone, is read, and either way the proved key is named by its did:kash; one that names its key twice (kid and jwk), or whose jwk carries a private member, is refused (OpenID4VCI 1.0 F.1; RFC 8037 §2)", async () => {
    const now = () => PRACTICE_T0;
    const issuer = await PracticeIssuer.create({ origin: "https://issuer.practice.invalid", name: "A practice issuer", now });
    const key = await generateKeyPair();
    const did = deriveDid(key.publicKey);
    const status = async (header: Record<string, unknown>): Promise<number> => {
      const offer = JSON.parse(new URL(issuer.offer(["practice-yes"])).searchParams.get("credential_offer")!) as { grants: Record<string, { "pre-authorized_code": string }> };
      const code = Object.values(offer.grants)[0]!["pre-authorized_code"];
      const form = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code", "pre-authorized_code": code }).toString();
      const token = JSON.parse((await issuer.handler({ url: `${issuer.origin}/token`, method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form })).text) as { access_token: string };
      const nonce = JSON.parse((await issuer.handler({ url: `${issuer.origin}/nonce`, method: "POST", headers: {}, body: null })).text) as { c_nonce: string };
      const proof = await signJws({ typ: "openid4vci-proof+jwt", ...header }, { aud: issuer.origin, iat: now(), nonce: nonce.c_nonce }, key);
      const body = JSON.stringify({ credential_configuration_id: "practice-yes", proofs: { jwt: [proof] } });
      return (await issuer.handler({ url: `${issuer.origin}/credential`, method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token.access_token}` }, body })).status;
    };
    expect({
      jwk: await status({ jwk: jwkOf(key.publicKey) }),
      kid: await status({ kid: did }),
      both: await status({ kid: did, jwk: jwkOf(key.publicKey) }),
      // A placeholder for a private member: the desk refuses any "d", whatever it holds.
      privateMember: await status({ jwk: { ...jwkOf(key.publicKey), d: "AAAA" } }),
    }).toEqual({ jwk: 200, kid: 200, both: 400, privateMember: 400 });
    expect(issuer.seenKeys).toEqual([did, did]);
  });
});

/** The desk, its credential endpoint answering the next of `answers` (without reading the request) until they run out. */
const busyAt = (desk: PracticeDesk, answers: number[]): Handler => async (req) => {
  if (req.method === "POST" && new URL(req.url).pathname === "/credential" && answers.length > 0) return json(answers.shift()!, {});
  return desk.handler(req);
};
const credentialRequests = (w: Awaited<ReturnType<typeof world>>, origin: string) =>
  w.sentTo(origin)
    .filter((r) => r.method === "POST" && new URL(r.url).pathname === "/credential")
    .map((r) => {
      const body = JSON.parse(r.body!) as { proofs: { jwt: string[] } };
      return { token: r.headers.authorization, fields: Object.keys(body).sort(), proof: decodeJws(body.proofs.jwt[0]!)! };
    });

describe("TM-29w · a credential endpoint only down, busy or slow at the yes is a wait of its own (ADR-0047 §5)", () => {
  test("asked again no sooner than a minute apart, each time with a fresh nonce and a fresh proof by the same key, under the same access token and with nothing else; kept on that key once the desk answers", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    w.net.mount(desk.origin, busyAt(desk, [503, 500]));
    const t0 = w.clock.t;
    const from = w.guest.inspect.traffic().length;
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    expect(sent.decision).toEqual({ status: "waiting", counterparty: desk.origin, notBeforeUnix: t0 + 60 });
    // Too soon: nothing is asked.
    w.clock.t += 59;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "waiting", counterparty: desk.origin, notBeforeUnix: t0 + 60 }]);
    expect(credentialRequests(w, desk.origin)).toHaveLength(1);
    // A minute on, asked again; still down, so a minute more.
    w.clock.t += 1;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "waiting", counterparty: desk.origin, notBeforeUnix: t0 + 120 }]);
    w.clock.t += 60;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    const asked = credentialRequests(w, desk.origin);
    expect({
      requests: asked.length,
      keys: new Set(asked.map((a) => didOfJwk(a.proof.header.jwk))).size,
      tokens: new Set(asked.map((a) => a.token)).size,
      nonces: new Set(asked.map((a) => a.proof.payload.nonce)).size,
      fields: [...new Set(asked.map((a) => a.fields.join(",")))],
    }).toEqual({ requests: 3, keys: 1, tokens: 1, nonces: 3, fields: ["credential_configuration_id,proofs"] });
    // Each ask again is a nonce and then the credential request, on the door's origin, and nothing else.
    expect(pathsOf(w.sentTo(desk.origin)).slice(-4)).toEqual(["POST /nonce", "POST /credential", "POST /nonce", "POST /credential"]);
    expect(w.guest.inspect.traffic().slice(from).filter((r) => originOf(r) !== desk.origin)).toEqual([]);
    expect((await decisionsOf(w.wallet))[0]!.local.boundKey).toBe(didOfJwk(asked[0]!.proof.header.jwk));
    expect(w.waiting()).toEqual([]);
  });

  test("an ask again the desk refuses ends the wait at once: the key, the token and the entry go, the person is told in words, and nothing is asked again", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const before = await keyIdsOf(w.wallet);
    w.net.mount(desk.origin, busyAt(desk, [503, 400]));
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    expect(await keyIdsOf(w.wallet)).toHaveLength(before.length + 1);
    w.clock.t += 60;
    expect(await w.wallet.receive.resume()).toEqual([
      { status: "ended", counterparty: desk.origin, reason: "desk-ended", words: fill(DEFAULT_COPY.doorDecisionEnded, { name: new URL(desk.origin).host }) },
    ]);
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting(), decisions: (await decisionsOf(w.wallet)).length }).toEqual({ keys: before, waiting: [], decisions: 0 });
    const asked = w.sentTo(desk.origin).length;
    w.clock.t += DAY;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect(w.sentTo(desk.origin)).toHaveLength(asked);
  });

  test("an ask again answered 202 becomes a transaction, collected at the deferred endpoint once a person decides, on the same key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    w.net.mount(desk.origin, busyAt(desk, [503]));
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    w.clock.t += 60;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
    expect(pathsOf(w.sentTo(desk.origin)).filter((p) => p === "POST /deferred")).toHaveLength(1);
    expect((await decisionsOf(w.wallet))[0]!.local.boundKey).toBe(didOfJwk(credentialRequests(w, desk.origin)[0]!.proof.header.jwk));
  });

  test("the desk unreachable at an ask again: it waits on, unchanged, and is asked once it can be", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const busy = busyAt(desk, [503]);
    let drop = false;
    w.net.mount(desk.origin, async (req) => (drop && req.method === "POST" ? Promise.reject(new Error("connection reset")) : busy(req)));
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    drop = true;
    w.clock.t += 60;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "waiting", counterparty: desk.origin, notBeforeUnix: t0 + 60 }]);
    drop = false;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["stored"]);
  });

  test("a credential request waiting is counted by an export, and neither its access token nor its key leaves in it", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    w.net.mount(desk.origin, busyAt(desk, [503]));
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    const [asked] = credentialRequests(w, desk.origin);
    const passphrase = "a practice passphrase";
    const out = await w.wallet.exportAll({ passphrase });
    expect(out.waitingDecisions).toBe(1);
    expect(out.text.includes(asked!.token!.replace(/^Bearer /, ""))).toBe(false);
    const backup = await decryptKeyBackup((JSON.parse(out.text) as { encryptedKeyBackup: EncryptedKeyBackup }).encryptedKeyBackup, passphrase);
    expect(backup.keys.map((k) => k.keyid)).not.toContain(didOfJwk(asked!.proof.header.jwk));
  });
});

/** The sealed store of a wallet, reached as its own code reaches it: to write an entry as an older version stored it. */
const storeOf = (wallet: Wallet) => (wallet as unknown as { core: { vault: { get(name: string): Promise<unknown>; put(name: string, v: unknown): Promise<void> } } }).core.vault;
/** The words for a wait the wallet ended itself: the place's name and the number of days, whatever an app's copy says. */
const noAnswer = (origin: string) => expect.stringMatching(new RegExp(`${new URL(origin).host.replace(/\./g, "\\.")}.*\\b30 days\\b`));

describe("TM-29w · a wait ends 30 days after it began, the founder's number (ADR-0047 §3)", () => {
  test("a transaction is asked up to its 30th day; at 30 days it ends before anything is asked, its key and its token go, the words say the door did not answer within 30 days, and a decision made after is never collected", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    const before = await keyIdsOf(w.wallet);
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    w.clock.t = t0 + 30 * DAY - 1;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    const asked = w.sentTo(desk.origin).length;
    w.clock.t = t0 + 30 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "no-answer", words: noAnswer(desk.origin) }]);
    expect(w.sentTo(desk.origin)).toHaveLength(asked);
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting() }).toEqual({ keys: before, waiting: [] });
    await desk.decide(0, "yes");
    w.clock.t += DAY;
    expect(await w.wallet.receive.resume()).toEqual([]);
    expect(w.sentTo(desk.origin)).toHaveLength(asked);
  });

  test("a credential request that stays busy is asked again up to its 30th day, and at 30 days it ends before anything is asked", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const before = await keyIdsOf(w.wallet);
    w.net.mount(desk.origin, busyAt(desk, Array.from({ length: 10 }, () => 503)));
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    w.clock.t = t0 + 30 * DAY - 1;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    expect(credentialRequests(w, desk.origin)).toHaveLength(2);
    const asked = w.sentTo(desk.origin).length;
    w.clock.t = t0 + 30 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "no-answer", words: noAnswer(desk.origin) }]);
    expect(w.sentTo(desk.origin)).toHaveLength(asked);
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting() }).toEqual({ keys: before, waiting: [] });
  });

  test("a credential request that became a transaction still ends 30 days after the yes, not 30 days after the 202", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    w.net.mount(desk.origin, busyAt(desk, [503]));
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    w.clock.t = t0 + 60;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    expect(pathsOf(w.sentTo(desk.origin)).filter((p) => p === "POST /credential")).toHaveLength(2);
    w.clock.t = t0 + 30 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "no-answer", words: noAnswer(desk.origin) }]);
    expect(w.waiting()).toEqual([]);
  });

  test("a credential request still out after 30 days, in the same run, ends too, and a copy that comes after it ended is not kept: nothing is bound to a key that is gone", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    await w.listDesks(desk);
    const before = await keyIdsOf(w.wallet);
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
    const t0 = w.clock.t;
    const sending = desk.request().then((r) => w.wallet.doors.open(r)).then((view) => w.wallet.doors.send(view));
    await out;
    w.clock.t = t0 + 30 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "no-answer", words: noAnswer(desk.origin) }]);
    release();
    expect((await sending).decision).toMatchObject({ status: "refused" });
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting(), decisions: (await decisionsOf(w.wallet)).length }).toEqual({ keys: before, waiting: [], decisions: 0 });
  });

  test("a keep choice left open for 30 days, in the same run, ends too: its key goes, and it can no longer be kept", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk");
    const before = await keyIdsOf(w.wallet);
    const t0 = w.clock.t;
    const sent = await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()));
    if (sent.decision.status !== "needs-keep-choice") throw new Error(`expected a keep choice, got ${sent.decision.status}`);
    w.clock.t = t0 + 30 * DAY - 1;
    expect(await w.wallet.receive.resume()).toEqual([]);
    w.clock.t = t0 + 30 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "not-chosen", words: expect.any(String) }]);
    const err = await w.wallet.receive.keep(sent.decision.pending).catch((e) => e);
    expect(isWalletError(err, "CHOICE_ENDED")).toBe(true);
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting(), decisions: (await decisionsOf(w.wallet)).length }).toEqual({ keys: before, waiting: [], decisions: 0 });
  });

  test("a version-1 entry, as wallet 0.1.0-alpha.12 and .13 stored it, is read as a transaction begun when it is first read, kept from then as version 2, and ends 30 days after that read", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    // The desk never decides, and never ends the transaction itself.
    w.net.mount(desk.origin, async (req) => (req.method === "POST" && new URL(req.url).pathname === "/deferred" ? json(202, { interval: 60 }) : desk.handler(req)));
    const before = await keyIdsOf(w.wallet);
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    // Written back as alpha.13 wrote it: no version, no kind, no start and no slot, the key by its name.
    const store = storeOf(w.wallet);
    const [name] = w.waiting();
    const { v: _v, kind: _kind, begunAtUnix: _begun, keySlot, ...rest } = (await store.get(name!)) as Record<string, unknown>;
    const keyId = (await keysOf(w.wallet)).find((k) => k.slot === keySlot)!.keyId;
    await store.put(name!, { ...rest, keyId });
    w.clock.t = t0 + 10 * DAY;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    expect(await store.get(name!)).toMatchObject({ v: 2, kind: "transaction", begunAtUnix: t0 + 10 * DAY, keySlot });
    w.clock.t = t0 + 40 * DAY - 1;
    expect((await w.wallet.receive.resume()).map((r) => r.status)).toEqual(["waiting"]);
    w.clock.t = t0 + 40 * DAY;
    expect(await w.wallet.receive.resume()).toEqual([{ status: "ended", counterparty: desk.origin, reason: "no-answer", words: noAnswer(desk.origin) }]);
    expect({ keys: await keyIdsOf(w.wallet), waiting: w.waiting() }).toEqual({ keys: before, waiting: [] });
  });

  test("an export counts only a credential request or a transaction within its 30 days as waiting, never an open keep choice, and carries no entry's key", async () => {
    const w = await world();
    const { desk } = await w.desk(REVIEWS, "A practice reviews desk", true);
    await w.listDesks(desk);
    const other = await w.desk("https://other.practice.invalid", "Another practice desk");
    const t0 = w.clock.t;
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await desk.request()))).decision.status).toBe("waiting");
    expect((await w.wallet.doors.send(await w.wallet.doors.open(await other.desk.request()))).decision.status).toBe("needs-keep-choice");
    const passphrase = "a practice passphrase";
    const within = await w.wallet.exportAll({ passphrase });
    w.clock.t = t0 + 30 * DAY;
    const lapsed = await w.wallet.exportAll({ passphrase });
    const entryKeys = [desk.provedKeys[0]!, other.desk.provedKeys[0]!];
    const backedUp = async (text: string) => (await decryptKeyBackup((JSON.parse(text) as { encryptedKeyBackup: EncryptedKeyBackup }).encryptedKeyBackup, passphrase)).keys.map((k) => k.keyid);
    expect({
      within: within.waitingDecisions,
      lapsed: lapsed.waitingDecisions,
      keysInBackups: [...(await backedUp(within.text)), ...(await backedUp(lapsed.text))].filter((k) => entryKeys.includes(k)),
    }).toEqual({ within: 1, lapsed: 0, keysInBackups: [] });
  });
});
