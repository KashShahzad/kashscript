/**
 * KS-W4: what the wallet does where a host hands over the receipt of a booking the person accepted, against a stand-in of
 * the engine as it is (`ks-w4-host.ts`): its metadata says nothing of whose address it is. Which key accepts, which key
 * proves, and how each is found.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { aPhone, coreOf, party, recordOf, stay, type Party } from "./ks-w2-host";
import { acceptedHere, Address, bookedAs, collect, keyFor, web, type Issuer } from "./ks-w4-host";

const ORIGIN = "https://api.book.example";
let host: Party;
let other: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  [host, other] = [await party(), await party()];
  record = await recordOf(host);
});

/** The two hosts at one address, as the engine serves them. */
const atOneAddress = (): { readonly address: Address; readonly guesthouse: Issuer; readonly cafe: Issuer } => {
  const address = new Address(ORIGIN);
  return { address, guesthouse: address.issuer("garden-guesthouse", host), cafe: address.issuer("corner-cafe", other) };
};

describe("an address that says nothing of whose it is", () => {
  test("the wallet accepts with its key for the host, found by the host's identifier, and proves with its key for the web address, found by the offer: it is refused at its own booking", async () => {
    const { address, guesthouse } = atOneAddress();
    const p = await aPhone({ seed: "today" });
    p.net.answer = web(address);
    const done = await acceptedHere(p, host, record);
    const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));

    const [forHost, forAddress] = [await keyFor(p, host.did), await keyFor(p, ORIGIN)];
    expect(done.countersignerDid === forHost).toBe(true);
    expect(guesthouse.saw).toEqual([forAddress!]);
    expect(forAddress === forHost).toBe(false);
    expect(got.status).toBe("ISSUER_REFUSED");
    expect((await p.wallet.records.list()).map((e) => e.slot)).toEqual([done.slot]);
  });

  test("two hosts there that hand something over see one key", async () => {
    const { address, guesthouse, cafe } = atOneAddress();
    const p = await aPhone({ seed: "today, two" });
    p.net.answer = web(address);
    for (const [issuer, of] of [[guesthouse, record], [cafe, await recordOf(other)]] as const) {
      expect((await collect(p, issuer.offer({ to: null, credentials: [of] }))).status).toBe("stored");
    }
    expect([...guesthouse.saw, ...cafe.saw]).toEqual([(await keyFor(p, ORIGIN))!, (await keyFor(p, ORIGIN))!]);
  });

  test("a booking accepted with the key for the web address is collected, and held once (twice, and asked about, before KS-W4: the host's copy has an empty withdrawal, and the wallet's own has none)", async () => {
    const { address, guesthouse } = atOneAddress();
    const p = await aPhone({ seed: "today, twice" });
    p.net.answer = web(address);
    // The host's sessions are signed at this address, so the wallet knows the host by it, and accepts with that key.
    await coreOf(p.wallet).relationships.learnTheirDid(await p.wallet.proof.set(ORIGIN, "on"), host.did);
    const of = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW4000000STAY" }));
    const done = await acceptedHere(p, host, of);
    expect(done.countersignerDid === (await keyFor(p, ORIGIN))).toBe(true);
    const got = await collect(p, guesthouse.offerOf(bookedAs(done.body)));
    expect(got).toEqual({ status: "stored", asked: [], slots: [done.slot] });
    expect((await p.wallet.records.list()).map((e) => e.slot)).toEqual([done.slot]);
  });
});
