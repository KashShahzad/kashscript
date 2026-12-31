/**
 * KS-W4 on a phone that is out of memory for a moment, or lacks an algorithm: what the runtime could not do says nothing
 * about whose address an issuer's is, so it never chooses which of a person's keys proves. The hand-over ends there, or
 * goes on with the very key it would have proved with.
 */

import { beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { namedBy } from "../src/relationships";
import { hostShownAt } from "../src/whose-address";
import { aPhone, coreOf, party, recordOf, shortOnce, withoutEd25519, type Accepted, type Party, type Phone } from "./ks-w2-host";
import { acceptedHere, Address, bookedAs, collect, keyFor, showsItself, signedMetadata, web, type Issuer } from "./ks-w4-host";

setDefaultTimeout(120_000);

const ORIGIN = "https://api.book.example";
let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A phone that accepted the host's booking and said yes to the address, and the host's own issuer there. */
async function aScene(seed: string): Promise<{ readonly p: Phone; readonly guesthouse: Issuer; readonly done: Accepted }> {
  const address = new Address(ORIGIN);
  const guesthouse = showsItself(address.issuer("garden-guesthouse", host));
  const p = await aPhone({ seed });
  p.net.answer = web(address);
  await p.wallet.proof.set(host.did, "on");
  const done = await acceptedHere(p, host, record);
  await p.wallet.proof.set(ORIGIN, "on");
  return { p, guesthouse, done };
}

/** What a call says that it did not say with room enough, wherever it is refused memory once. The runtime's own error is no word. */
async function saidElse(call: () => Promise<string>): Promise<readonly string[]> {
  const words = new Set<string>();
  const { asked, value: whole } = await shortOnce(0, call);
  expect(asked).toBeGreaterThan(0);
  for (let nth = 1; nth <= asked; nth++) {
    const { value, word } = await shortOnce(nth, call);
    words.add(value ?? word ?? whole!);
  }
  return [...words].filter((word) => word !== whole);
}

/**
 * A step in which WebCrypto fails once, for a reason it does not give. A runtime may hide its own shortage so
 * (`runtime.ts` in identity-core), and attest can only read it as a signature that does not hold.
 */
async function cryptoFailingOnce<T>(step: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as { verify: (...args: unknown[]) => Promise<boolean> };
  const real = subtle.verify;
  subtle.verify = () => {
    subtle.verify = real;
    return Promise.reject(new DOMException("The operation failed for an operation-specific reason", "OperationError"));
  };
  try {
    return await step();
  } finally {
    subtle.verify = real;
  }
}

describe("a phone out of memory for a moment", () => {
  test("never reads a host's own statement as nothing shown, nor one that shows nothing as a host's", async () => {
    const { p, guesthouse } = await aScene("no room to read it");
    const at = { metadataUrl: `${ORIGIN}/.well-known/openid-credential-issuer/api/issuance/garden-guesthouse`, issuer: guesthouse.url, credentialEndpoint: `${guesthouse.url}/credential` };
    const read = async (): Promise<string> => (await hostShownAt(coreOf(p.wallet), at)) ?? "nothing shown";
    const others = new Address(ORIGIN).issuer("corner-cafe", host);
    for (const [text, as] of [[await signedMetadata(guesthouse), host.did], [await signedMetadata(others), "nothing shown"]] as const) {
      p.net.answer = async () => ({ status: 200, text });
      expect(await read()).toBe(as);
      expect(await saidElse(read)).toEqual([]);
    }
  });

  test("never takes a host it has a place of for one it has none of", async () => {
    const { p } = await aScene("no room to find it");
    const find = async (): Promise<string> => namedBy(await coreOf(p.wallet).relationships.inOrder(), host.did)?.counterparty ?? "no place of it";
    expect(await find()).toBe(host.did);
    expect(await saidElse(find)).toEqual([]);
  });

  test("proves with the key it accepted with or with none, wherever in a hand-over that moment comes; the next offer goes through", async () => {
    const { p, guesthouse, done } = await aScene("no room for a hand-over");
    const handover = async (nth: number): Promise<number> => {
      const view = await p.wallet.receive.open(guesthouse.offerOf(bookedAs(done.body)));
      return (await shortOnce(nth, () => p.wallet.receive.accept(view))).asked;
    };
    const asked = await handover(0);
    for (let nth = 1; nth <= asked; nth += 13) await handover(nth);
    expect([[...new Set(guesthouse.saw)], await keyFor(p, ORIGIN)]).toEqual([[done.countersignerDid], null]);
    expect((await collect(p, guesthouse.offerOf(bookedAs(done.body)))).slots).toEqual([done.slot]);
    expect((await p.wallet.records.list()).length).toBe(1);
  });
});

describe("a phone whose WebCrypto fails once and does not say why", () => {
  test("reads the statement again, or ends the hand-over there with the offer unspent: it proves with the key it accepted with, and with no other", async () => {
    // attest takes such a failure for a P-256 signature that does not hold, and lets it through where the key is Ed25519.
    for (const [alg, came, saw] of [["ES256", "stored", 1], ["Ed25519", "OperationError", 0]] as const) {
      const by = await party(alg);
      const address = new Address(ORIGIN);
      const guesthouse = showsItself(address.issuer("garden-guesthouse", by));
      const p = await aPhone({ seed: `crypto fails once, ${alg}` });
      p.net.answer = web(address);
      const done = await acceptedHere(p, by, await recordOf(by));
      const link = guesthouse.offerOf(bookedAs(done.body));
      const got = await cryptoFailingOnce(() => collect(p, link)).then((r) => r.status, (e: unknown) => (e as Error).name);
      expect([alg, got, guesthouse.saw.length, p.sent.filter((r) => r.method !== "GET").length > 0]).toEqual([alg, came, saw, saw > 0]);
      if (saw === 0) expect((await collect(p, link)).slots).toEqual([done.slot]);
      expect([alg, guesthouse.saw]).toEqual([alg, [done.countersignerDid]]);
    }
  });
});

describe("a phone whose runtime lacks the algorithm a statement is signed with", () => {
  test("says so, and proves with no key: the offer is not spent, and goes through where the runtime has it", async () => {
    const { p, guesthouse, done } = await aScene("no such algorithm");
    const link = guesthouse.offerOf(bookedAs(done.body));
    expect((await withoutEd25519(() => collect(p, link))).status).toBe("RUNTIME_UNSUPPORTED");
    expect([guesthouse.saw, p.sent.filter((r) => r.method !== "GET")]).toEqual([[], []]);
    expect([(await collect(p, link)).slots, guesthouse.saw]).toEqual([[done.slot], [done.countersignerDid]]);
  });
});
