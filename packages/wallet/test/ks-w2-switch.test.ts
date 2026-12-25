/**
 * KS-W2 step 2: the person's choice about a place comes first (d49). Unanswered or off, `accept` signs nothing and leaves
 * nothing, and declining is not calling it.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { createHeadlessWallet } from "../src/headless";
import { Countersign } from "../src/countersign";
import { aPhone, askFor, coreOf, party, recordOf, T0, type Party } from "./ks-w2-host";

let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

describe("the switch is honoured, and nothing is made before it", () => {
  test("unset: the app is told to ask, and no key, place, log line or record is made", async () => {
    const p = await aPhone({ seed: "unset" });
    const view = await p.wallet.countersign.open(await askFor(host, record), record);
    const before = p.stored();
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "needs-choice", counterparty: host.did });
    expect(p.stored() === before).toBe(true);
    expect(await p.wallet.relationships.list()).toEqual([]);
    expect(await coreOf(p.wallet).keys.list()).toEqual([]);
    expect(await p.wallet.log.list()).toEqual([]);
    expect(p.sent).toEqual([]);
  });

  test("off: the same, and the place stays as the person left it", async () => {
    const p = await aPhone({ seed: "off" });
    await p.wallet.proof.set(host.did, "off", "The garden guesthouse");
    const view = await p.wallet.countersign.open(await askFor(host, record), record);
    expect(view.proof).toBe("off");
    const before = p.stored();
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect(p.stored() === before).toBe(true);
    expect((await p.wallet.relationships.list()).map((r) => [r.proof, r.keyId])).toEqual([["off", null]]);
    expect(p.sent).toEqual([]);
  });

  test("the choice is asked under the name the wallet has for the place, not only the requester's", async () => {
    const p = await aPhone({ seed: "named" });
    const core = coreOf(p.wallet);
    await core.relationships.learnTheirDid(await core.relationships.ensure("https://cafe.example", "The corner café"), host.did);
    const view = await p.wallet.countersign.open(await askFor(host, record), record);
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "needs-choice", counterparty: "https://cafe.example" });
  });
});

describe("declining is not signing", () => {
  test("a view opened and left, or opened ten times, leaves the store byte for byte as it was, and reaches no one", async () => {
    const p = await createHeadlessWallet({ practice: true, seed: "left", now: () => T0, transport: async () => ({ status: 200, text: "" }) });
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
    const request = await askFor(host, record);
    const before = p.inspect.snapshot();
    for (let i = 0; i < 10; i++) await p.wallet.countersign.open(request, record);
    expect(p.inspect.snapshot() === before).toBe(true);
    expect(p.inspect.traffic()).toEqual([]);
    expect(await p.wallet.log.list()).toEqual([]);
  });

  test("there is no call for a no", () => {
    expect(Object.getOwnPropertyNames(Countersign.prototype).filter((n) => /declin|refus|reject|dismiss|cancel/i.test(n))).toEqual([]);
  });
});
