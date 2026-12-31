/**
 * KS-W4: at an address the wallet has not been shown to be a host's, no key of that host is proved, whatever the offer or
 * the issuer's metadata says; and what counts as shown, each part of it alone. Against the stand-in of the engine's
 * hand-over (`ks-w4-host.ts`).
 */

import { beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { deriveDidKey, parseDidKey } from "@kashscript/identity-core";
import { base64UrlToBytes, bytesToBase64Url, utf8, utf8Decode } from "../src/crypto/bytes";
import { aPhone, coreOf, DAY, party, recordOf, refusal, T0, type Party, type Phone } from "./ks-w2-host";
import { acceptedHere, Address, keyFor, showsItself, signedMetadata, web, type Issuer } from "./ks-w4-host";

setDefaultTimeout(120_000);

const ORIGIN = "https://api.book.example";
const STRANGE = "https://api.b00k.example";
let host: Party;
let stranger: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  [host, stranger] = [await party(), await party()];
  record = await recordOf(host);
});

/** A phone that accepted a booking of the host's, the host's own issuer, and one a stranger runs under the same name at an address like it. */
async function aScene(seed: string, by: Party = host): Promise<{ readonly p: Phone; readonly guesthouse: Issuer; readonly copy: Issuer; readonly forHost: string }> {
  const [address, elsewhere] = [new Address(ORIGIN), new Address(STRANGE)];
  const p = await aPhone({ seed });
  p.net.answer = web(address, elsewhere);
  const done = await acceptedHere(p, by, by === host ? record : await recordOf(by));
  for (const origin of [ORIGIN, STRANGE]) await p.wallet.proof.set(origin, "on");
  return { p, guesthouse: showsItself(address.issuer("garden-guesthouse", by)), copy: elsewhere.issuer("garden-guesthouse", stranger), forHost: done.countersignerDid };
}

/** The key proved for a new offer of this issuer's, which goes to whoever proves one. */
async function provedAt(p: Phone, of: Issuer, link = of.offer({ to: null, credentials: [record] })): Promise<string> {
  expect((await p.wallet.receive.accept(await p.wallet.receive.open(link), { keepUnlisted: true })).status).toBe("stored");
  return of.saw.at(-1)!;
}

describe("an address not shown to be the host's sees no key of the host's", () => {
  test("whatever the stranger who runs it says", async () => {
    const { p, guesthouse, copy, forHost } = await aScene("a stranger");
    const says = async (text: () => Promise<string> | string): Promise<string> => {
      copy.shows = async () => ({ status: 200, text: await text() });
      return provedAt(p, copy);
    };
    const forStranger = await provedAt(p, copy); // it says nothing
    expect([forStranger === (await keyFor(p, STRANGE)), forStranger === forHost]).toEqual([true, false]);

    // The host's true statement about its own issuer, served again here; one the stranger signs in the host's name; the stranger's own.
    expect(await says(() => signedMetadata(guesthouse))).toBe(forStranger);
    expect(await says(() => signedMetadata(copy, stranger, { header: { kid: host.did }, claims: { iss: host.did } }))).toBe(forStranger);
    expect(await says(() => signedMetadata(copy, stranger, { claims: { iss: host.did } }))).toBe(forStranger);
    expect(await says(() => signedMetadata(copy))).toBe(forStranger);

    // No signature: the host by its name, and even the person's own key by its name, wherever a sender may write.
    copy.shows = null;
    const names = { host: host.did, iss: host.did, sub: host.did, kid: forHost, holder: forHost, counterparty: host.did };
    const plain = copy.metadata();
    copy.metadata = () => ({ ...plain, ...names, display: [{ name: host.did }] });
    const link = new URL(copy.offer({ to: null, credentials: [record] }));
    link.searchParams.set("credential_offer", JSON.stringify({ ...(JSON.parse(link.searchParams.get("credential_offer")!) as object), ...names }));
    expect(await provedAt(p, copy, link.href)).toBe(forStranger);

    expect([copy.saw.includes(forHost), await provedAt(p, guesthouse)]).toEqual([false, forHost]);
  });

  test("nor is plain metadata used that names another issuer than the offer does, the host's own among them: no key is proved, and the code is not spent", async () => {
    const { p, guesthouse, copy } = await aScene("another issuer's metadata");
    const plain = copy.metadata();
    for (const named of [guesthouse.url, `${copy.url}/`, STRANGE, undefined]) {
      copy.metadata = () => ({ ...plain, credential_issuer: named });
      const view = await p.wallet.receive.open(copy.offer({ to: null, credentials: [record] }));
      const word = await refusal(() => p.wallet.receive.accept(view, { keepUnlisted: true }));
      expect([named, word, copy.saw, p.sent.filter((r) => r.method !== "GET")]).toEqual([named, "OFFER_ORIGIN", [], []]);
    }
  });

  test("nor does a place an app wrote into the view: the address is the offer's own issuer's, or the view is refused with nothing sent", async () => {
    const { p, copy, forHost } = await aScene("another place in the view");
    const view = await p.wallet.receive.open(copy.offer({ to: null, credentials: [record] }));
    const before = p.sent.length;
    const word = await refusal(() => p.wallet.receive.accept({ ...view, counterparty: host.did }, { keepUnlisted: true }));
    expect([word, copy.saw.includes(forHost), p.sent.length - before]).toEqual(["OFFER_ORIGIN", false, 0]);
  });

  test("nor does a view that changes while the call runs, or that says another place the next time it is read", async () => {
    const { p, copy, forHost } = await aScene("a view that changes");
    const opened = (): ReturnType<typeof p.wallet.receive.open> => p.wallet.receive.open(copy.offer({ to: null, credentials: [record] }));

    // One object an app shares between two offers: it names the host while the wallet waits for this address to answer.
    const online = p.net.answer;
    const shared = { ...(await opened()) };
    p.net.answer = (req) => {
      Object.assign(shared, { counterparty: host.did });
      return online(req);
    };
    const got = await p.wallet.receive.accept(shared, { keepUnlisted: true });
    expect([got.status, copy.saw.includes(forHost), copy.saw.at(-1) === (await keyFor(p, STRANGE))]).toEqual(["stored", false, true]);
    p.net.answer = online;

    // An address the person turned off, and a view that names the host, whose place is on, the first time it is read.
    const view = await opened();
    await p.wallet.proof.set(STRANGE, "off");
    let reads = 0;
    const turning = {
      ...view,
      get counterparty(): string {
        return ++reads === 1 ? host.did : STRANGE;
      },
    };
    const [sent, seen] = [p.sent.length, copy.saw.length];
    const word = await refusal(() => p.wallet.receive.accept(turning, { keepUnlisted: true }));
    expect([word, p.sent.length - sent, copy.saw.length - seen]).toEqual(["OFFER_ORIGIN", 0, 0]);
  });
});

test("such an address is asked the same by everybody, in the same order, whether the person has a place of a host or of none, and with nothing said of who asks", async () => {
  const at = `${STRANGE}/api/issuance/garden-guesthouse`;
  const [metadata, server] = ["openid-credential-issuer", "oauth-authorization-server"].map((name) => `${STRANGE}/.well-known/${name}/api/issuance/garden-guesthouse`);
  const asked = (url: string | undefined, accept: string): unknown => ({ url, method: "GET", headers: { accept }, body: null });
  for (const choice of [null, "on", "off"] as const) {
    const elsewhere = new Address(STRANGE);
    const p = await aPhone({ seed: `heard from, ${choice}` });
    p.net.answer = web(elsewhere);
    if (choice !== null) await p.wallet.proof.set(host.did, choice);
    await p.wallet.proof.set(STRANGE, "on");
    const saw = await provedAt(p, showsItself(elsewhere.issuer("garden-guesthouse", stranger)));
    expect<unknown>([choice, saw === (await keyFor(p, STRANGE)), p.sent.slice(0, 3)]).toEqual([choice, true, [asked(metadata, "application/json"), asked(server, "application/json"), asked(metadata, "application/jwt")]]);
    expect([choice, p.sent.slice(3).map((r) => [r.method, r.url, Object.keys(r.headers).sort()])]).toEqual([
      choice,
      [
        ["POST", `${at}/token`, ["content-type"]],
        ["POST", `${at}/nonce`, []],
        ["POST", `${at}/credential`, ["authorization", "content-type"]],
      ],
    ]);
  }
});

/* ── what counts as shown ──────────────────────────────────────────────── */

type Over = Parameters<typeof signedMetadata>[2];

/** A compact JWS with one of its first two parts written again, under the signature it had. */
function rewritten(jws: string, part: 0 | 1, over: Readonly<Record<string, unknown>>): string {
  const parts = jws.split(".");
  parts[part] = bytesToBase64Url(utf8(JSON.stringify({ ...(JSON.parse(utf8Decode(base64UrlToBytes(parts[part]!))!) as object), ...over })));
  return parts.join(".");
}

describe("what counts as shown", () => {
  test("a statement that is whole, however an issuer may write one", async () => {
    const { p, guesthouse, forHost } = await aScene("shown");
    const other = deriveDidKey(parseDidKey(host.did));
    const shown: readonly (readonly [string, Over])[] = [
      ["as an issuer writes it", {}],
      ["the key by its other spelling", { header: { kid: other } }],
      ["the key with a word beside its name", { header: { kid: `${host.did}#key-1` } }],
      ["no iss", { claims: { iss: undefined } }],
      ["iss in the other spelling", { claims: { iss: other } }],
      ["made as far ahead as two clocks may differ", { claims: { iat: T0 + 300 } }],
      ["ending in a second", { claims: { exp: T0 + 1 } }],
      ["for 31 days", { claims: { iat: T0 - 60, exp: T0 - 60 + 31 * DAY } }],
      ["good from this second", { claims: { nbf: T0 } }],
      ["with members nobody here asks for", { header: { x5c: ["AAAA"], cty: "json" }, claims: { aud: "anyone", display: [{ name: "A guesthouse" }] } }],
    ];
    for (const [name, over] of shown) {
      showsItself(guesthouse, host, over);
      expect([name, (await provedAt(p, guesthouse)) === forHost]).toEqual([name, true]);
    }
    guesthouse.shows = async () => ({ status: 200, text: `${await signedMetadata(guesthouse)}\r\n` });
    expect((await provedAt(p, guesthouse)) === forHost).toBe(true);
  });

  test("and by a host whose key is P-256", async () => {
    const { p, guesthouse, forHost } = await aScene("shown, P-256", await party("ES256"));
    expect(await provedAt(p, guesthouse)).toBe(forHost);
  });

  test("nothing short of it: with any one part wrong, or not there, the key for the address proves, as it did", async () => {
    const { p, guesthouse, forHost } = await aScene("not whole");
    const forAddress = await provedAt(p, showsItself(guesthouse, stranger));
    expect(forAddress === (await keyFor(p, ORIGIN))).toBe(true);
    const cafe = `${ORIGIN}/api/issuance/corner-cafe`;
    const broken: readonly (readonly [string, Over])[] = [
      ["no typ", { header: { typ: undefined } }],
      ["typ: any token", { header: { typ: "JWT" } }],
      ["typ: a key's proof at a hand-over", { header: { typ: "openid4vci-proof+jwt" } }],
      ["typ: a credential", { header: { typ: "dc+sd-jwt" } }],
      ["typ: in other letters", { header: { typ: "OpenIDVCI-Issuer-Metadata+JWT" } }],
      ["typ: as a media type", { header: { typ: "application/openidvci-issuer-metadata+jwt" } }],
      ["crit: something the wallet must know", { header: { crit: ["exp"] } }],
      ["crit: empty", { header: { crit: [] } }],
      ["no kid", { header: { kid: undefined } }],
      ["kid: no text", { header: { kid: 7 } }],
      ["kid: a name that is no key", { header: { kid: "did:web:garden-guesthouse.example" } }],
      ["kid: another's key", { header: { kid: stranger.did } }],
      ["no sub", { claims: { sub: undefined } }],
      ["sub: another host at this address", { claims: { sub: cafe } }],
      ["sub: the address alone", { claims: { sub: ORIGIN } }],
      ["sub: with a slash more", { claims: { sub: `${guesthouse.url}/` } }],
      ["no credential_issuer", { claims: { credential_issuer: undefined } }],
      ["credential_issuer: another host at this address", { claims: { credential_issuer: cafe } }],
      ["no credential_endpoint", { claims: { credential_endpoint: undefined } }],
      ["credential_endpoint: another host's at this address", { claims: { credential_endpoint: `${cafe}/credential` } }],
      ["iss: another's key", { claims: { iss: stranger.did } }],
      ["iss: a name that is no key", { claims: { iss: guesthouse.url } }],
      ["iss: null", { claims: { iss: null } }],
      ["no iat", { claims: { iat: undefined } }],
      ["iat: a text", { claims: { iat: String(T0) } }],
      ["iat: further ahead than two clocks may differ", { claims: { iat: T0 + 301 } }],
      ["no exp", { claims: { exp: undefined } }],
      ["exp: a text", { claims: { exp: String(T0 + DAY) } }],
      ["exp: this very second", { claims: { exp: T0 } }],
      ["exp: a second more than 31 days from iat", { claims: { iat: T0 - 60, exp: T0 - 59 + 31 * DAY } }],
      ["nbf: not yet", { claims: { nbf: T0 + 1 } }],
    ];
    for (const [name, over] of broken) {
      showsItself(guesthouse, host, over);
      expect([name, (await provedAt(p, guesthouse)) === forAddress]).toEqual([name, true]);
    }

    const whole = await signedMetadata(guesthouse);
    const long = await signedMetadata(guesthouse, host, { claims: { note: "n".repeat(1_048_576) } });
    const answers: readonly (readonly [string, number, string])[] = [
      ["its end moved after it was signed", 200, rewritten(whole, 1, { exp: T0 + 2 * DAY })],
      ["another kid after it was signed", 200, rewritten(await signedMetadata(guesthouse, stranger), 0, { kid: host.did })],
      ["alg: none", 200, rewritten(whole, 0, { alg: "none" })],
      ["alg: none, and no signature", 200, `${rewritten(whole, 0, { alg: "none" }).split(".").slice(0, 2).join(".")}.`],
      ["alg: a shared secret's", 200, rewritten(whole, 0, { alg: "HS256" })],
      ["alg: another key's", 200, rewritten(whole, 0, { alg: "ES256" })],
      ["longer than is read", 200, long],
      ["two of them", 200, `${whole}\n${whole}`],
      ["inside JSON", 200, JSON.stringify(whole)],
      ["the plain metadata", 200, JSON.stringify(guesthouse.metadata())],
      ["nothing", 200, ""],
      ["whole, and answered 201", 201, whole],
      ["whole, and answered 400", 400, whole],
      ["not found", 404, whole],
      ["not to be had in this form", 406, ""],
    ];
    for (const [name, status, text] of answers) {
      guesthouse.shows = () => ({ status, text });
      expect([name, (await provedAt(p, guesthouse)) === forAddress]).toEqual([name, true]);
    }
    expect([guesthouse.saw.includes(forHost), await provedAt(p, showsItself(guesthouse))]).toEqual([false, forHost]);
  });

  test("a statement counts by the clock as it is at each offer: once it is over, the key for the address proves", async () => {
    const { p, guesthouse, forHost } = await aScene("over");
    expect(await provedAt(p, guesthouse)).toBe(forHost);
    p.clock.t = T0 + DAY;
    expect(await provedAt(p, guesthouse)).toBe((await keyFor(p, ORIGIN))!);
  });

  test("nothing of it is kept: an address that says the next time that it is another's sees no key of the host's again", async () => {
    const { p, guesthouse, forHost } = await aScene("passed on");
    expect(await provedAt(p, guesthouse)).toBe(forHost);
    showsItself(guesthouse, stranger);
    expect(await provedAt(p, guesthouse)).toBe((await keyFor(p, ORIGIN))!);
    expect((await coreOf(p.wallet).relationships.find(ORIGIN))?.theirDid ?? null).toBe(null);
  });
});
