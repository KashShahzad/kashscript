/**
 * KS-W2 step 5: a kept acceptance goes to the address its own request names, on the place's own origin, or nowhere. One
 * that may not have arrived stays kept, says so, and can be sent again byte for byte.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import type { SignedCountersignRequest } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { canonicalize } from "@kashscript/identity-core";
import { ACCEPTANCE_ADDRESS_LABEL } from "../src/index";
import { accepted, aPhone, askFor, coreOf, DAY, party, recordOf, refusal, T0, type Accepted, type Party, type Phone } from "./ks-w2-host";

const ADDRESS = "https://guesthouse.example/api/v1/acceptances";
let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

const goesTo = (...addresses: string[]) => ({ disclosures: [{ label: "From", value: "A sample guesthouse" }, ...addresses.map((value) => ({ label: ACCEPTANCE_ADDRESS_LABEL, value }))] });

/** A receipt accepted here, whose request names these addresses. */
async function acceptedHere(p: Phone, over: Readonly<Record<string, unknown>> = goesTo(ADDRESS)): Promise<{ request: SignedCountersignRequest; done: Accepted }> {
  if ((await p.wallet.proof.get(host.did)) === "unset") await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
  const request = await askFor(host, record, over);
  return { request, done: await accepted(p, await p.wallet.countersign.open(request, record)) };
}

const markOf = async (p: Phone, done: Accepted) => (await p.wallet.records.get(done.slot))?.local.sent ?? null;

describe("sent only where the request's own signed line says", () => {
  test("the label is the one the specification names", () => {
    expect(ACCEPTANCE_ADDRESS_LABEL).toBe("Acceptance goes to");
  });

  test("what is posted is what accept answered, as JSON; the view says where before the person signs, and nothing is sent before `send`", async () => {
    const p = await aPhone({ seed: "sent" });
    p.net.answer = async () => ({ status: 201, text: JSON.stringify({ receiptNo: "SAMPLE-1" }) });
    await p.wallet.proof.set(host.did, "on");
    const request = await askFor(host, record, { ...goesTo(ADDRESS), withdrawalFeed: "https://guesthouse.example/withdrawn" });
    const view = await p.wallet.countersign.open(request, record);
    expect(view.sendsTo).toBe(ADDRESS);
    const done = await accepted(p, view);
    expect([done.sendsTo, done.sent]).toEqual([ADDRESS, null]);
    expect(p.sent).toEqual([]);

    expect(await p.wallet.countersign.send(done)).toEqual({ status: "sent", answer: { receiptNo: "SAMPLE-1" } });
    expect(p.sent).toEqual([{ url: ADDRESS, method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: canonicalize(done.body) }]);
    expect(JSON.parse(p.sent[0]!.body!)).toEqual(done.body);
    expect(await markOf(p, done)).toBe("confirmed");
    expect(await p.wallet.countersign.signed(request)).toEqual({ ...done, sent: "confirmed" });
  });

  test("nothing a caller writes in the result is where it goes, or what is sent", async () => {
    const p = await aPhone({ seed: "no caller's address" });
    p.net.answer = async () => ({ status: 200, text: "" });
    const { done } = await acceptedHere(p);
    const altered = { ...done, sendsTo: "https://elsewhere.example/", counterparty: "https://elsewhere.example", body: { ...done.body, note: "one more thing" } };
    expect(await p.wallet.countersign.send(altered)).toEqual({ status: "sent", answer: null });
    expect(p.sent.map((r) => [r.url, r.body])).toEqual([[ADDRESS, canonicalize(done.body)]]);
  });

  test("no line, two lines, or one that is no plain https address in its one spelling: it goes nowhere from here, and the person still has what they signed", async () => {
    const cases: [string, Readonly<Record<string, unknown>>][] = [
      ["no line", {}],
      ["two lines", goesTo(ADDRESS, "https://elsewhere.example/")],
      ["the same line twice", goesTo(ADDRESS, ADDRESS)],
      ["the label in other letters", { disclosures: [{ label: "acceptance goes to", value: ADDRESS }] }],
      ["empty", goesTo("")],
      ["words", goesTo("our front desk")],
      ["http", goesTo("http://guesthouse.example/a")],
      ["another scheme", goesTo("javascript:alert(1)")],
      ["a name and a password", goesTo("https://guest:secret@guesthouse.example/a")],
      ["a name", goesTo("https://guesthouse.example@elsewhere.example/a")],
      ["a password alone", goesTo("https://:secret@guesthouse.example/a")],
      ["a fragment", goesTo("https://guesthouse.example/a#b")],
      ["a backslash", goesTo("https://guesthouse.example\\@elsewhere.example/a")],
      ["capitals", goesTo("https://Guesthouse.example/a")],
      ["a port that goes without saying", goesTo("https://guesthouse.example:443/a")],
      ["a path that climbs", goesTo("https://guesthouse.example/a/../b")],
      ["no path at all", goesTo("https://guesthouse.example")],
      ["another alphabet", goesTo("https://gu\u0435sthouse.example/a")],
      ["a space", goesTo(" https://guesthouse.example/a")],
      ["a line inside", goesTo("https://guesthouse.example/\na")],
    ];
    for (const [name, over] of cases) {
      const p = await aPhone({ seed: `nowhere ${name}` });
      await p.wallet.proof.set(host.did, "on");
      const view = await p.wallet.countersign.open(await askFor(host, record, over), record);
      const done = await accepted(p, view);
      expect([name, view.sendsTo, done.sendsTo]).toEqual([name, null, null]);
      expect([name, await refusal(() => p.wallet.countersign.send(done))]).toEqual([name, "NOWHERE_TO_SEND"]);
      expect([name, p.sent.length, await markOf(p, done)]).toEqual([name, 0, null]);
    }
  });

  test("where the wallet knows the place by its address, only that origin will do", async () => {
    for (const [address, goes] of [
      ["https://cafe.example/acceptances?of=1", true],
      ["https://cafe.example.elsewhere.example/acceptances", false],
      ["https://receipts.cafe.example/acceptances", false],
      ["https://cafe.example:8443/acceptances", false],
    ] as const) {
      const p = await aPhone({ seed: `origin ${address}` });
      p.net.answer = async () => ({ status: 200, text: "" });
      await coreOf(p.wallet).relationships.learnTheirDid(await p.wallet.proof.set("https://cafe.example", "on", "The corner café"), host.did);
      const done = await accepted(p, await p.wallet.countersign.open(await askFor(host, record, goesTo(address)), record));
      expect([address, done.sendsTo]).toEqual([address, goes ? address : null]);
      expect([address, await refusal(() => p.wallet.countersign.send(done))]).toEqual([address, goes ? "no refusal" : "NOWHERE_TO_SEND"]);
      expect(p.sent.map((r) => r.url)).toEqual(goes ? [address] : []);
    }
  });
});

describe("what a failed or unanswered send leaves", () => {
  test("no answer, or one that is no yes: kept, marked unconfirmed, and sent again byte for byte, after a restart too", async () => {
    for (const [name, answer] of [
      ["lost", async () => { throw new Error("the line went dead"); }],
      ["409", async () => ({ status: 409, text: "{}" })],
      ["500", async () => ({ status: 500, text: "" })],
      ["302", async () => ({ status: 302, text: "" })],
    ] as const) {
      const p = await aPhone({ seed: `unconfirmed ${name}`, chip: true });
      const { request, done } = await acceptedHere(p);
      p.net.answer = answer as never;
      expect([name, await refusal(() => p.wallet.countersign.send(done))]).toEqual([name, "ACCEPTANCE_UNCONFIRMED"]);
      expect([name, await markOf(p, done)]).toEqual([name, "unconfirmed"]);

      const wallet = await p.reopen();
      const found = (await wallet.countersign.signed(request))!;
      expect(found).toEqual({ ...done, sent: "unconfirmed" });
      p.net.answer = async () => ({ status: 201, text: "" });
      p.clock.t = T0 + 8 * DAY; // past the window: what was signed was signed inside it
      expect((await wallet.countersign.send(found)).status).toBe("sent");
      expect(p.sent.length).toBe(2);
      expect(p.sent[1]!).toEqual(p.sent[0]!);
      expect((await wallet.countersign.signed(request))!.sent).toBe("confirmed");
    }
  });

  test("marked before the transport has it, so an app closed while it waits has not forgotten", async () => {
    const p = await aPhone({ seed: "marked first" });
    const { done } = await acceptedHere(p);
    let atSending: unknown = "never sent";
    p.net.answer = async () => {
      atSending = await markOf(p, done);
      return { status: 200, text: "" };
    };
    await p.wallet.countersign.send(done);
    expect(atSending).toBe("unconfirmed");
  });

  test("once they have answered it stays so, whatever a later send does", async () => {
    const p = await aPhone({ seed: "stays confirmed" });
    const { done } = await acceptedHere(p);
    p.net.answer = async () => ({ status: 200, text: "" });
    await p.wallet.countersign.send(done);
    p.net.answer = async () => { throw new Error("the line went dead"); };
    expect(await refusal(() => p.wallet.countersign.send(done))).toBe("ACCEPTANCE_UNCONFIRMED");
    expect(await markOf(p, done)).toBe("confirmed");
  });

  test("one refused before it leaves is not marked: no transport, or another place's name for the person in it", async () => {
    const off = await aPhone({ seed: "offline", offline: true });
    const { done } = await acceptedHere(off);
    expect(await refusal(() => off.wallet.countersign.send(done))).toBe("OFFLINE");
    expect(await markOf(off, done)).toBe(null);

    const p = await aPhone({ seed: "a name of elsewhere" });
    const here = await acceptedHere(p);
    const { relationships } = coreOf(p.wallet);
    await relationships.learnTheirDid(await relationships.ensure("https://clinic.example"), "A sample guesthouse"); // sixteen letters or more, and in the request
    expect(await refusal(() => p.wallet.countersign.send(here.done))).toBe("IDENTIFIER_LEAK");
    expect([p.sent.length, await markOf(p, here.done)]).toEqual([0, null]);
  });

  test("a store that refuses the mark: before it leaves nothing is sent; after they answered it was sent", async () => {
    const p = await aPhone({ seed: "a mark refused" });
    const { done } = await acceptedHere(p);
    const put = p.store.put.bind(p.store);
    let refuses = true;
    p.store.put = async (name, bytes) => {
      if (refuses) throw new Error("the store refused the write");
      return put(name, bytes);
    };
    p.net.answer = async () => {
      refuses = true;
      return { status: 200, text: "" };
    };
    expect(await refusal(() => p.wallet.countersign.send(done))).toContain("the store refused the write");
    expect(p.sent).toEqual([]);
    refuses = false;
    expect((await p.wallet.countersign.send(done)).status).toBe("sent");
    refuses = false;
    expect([p.sent.length, await markOf(p, done)]).toEqual([1, "unconfirmed"]);
  });
});

describe("whose it is to send", () => {
  test("the person's choice is asked here too: off sends nothing, and on a phone the record was brought to it is asked first", async () => {
    const p = await aPhone({ seed: "turned off" });
    const { done } = await acceptedHere(p);
    await p.wallet.proof.set(host.did, "off");
    const before = p.stored();
    expect(await p.wallet.countersign.send(done)).toEqual({ status: "off" });
    expect(p.stored() === before).toBe(true);

    const q = await aPhone({ seed: "brought here" });
    await q.wallet.importAll((await p.wallet.exportAll()).text);
    const found = (await q.wallet.countersign.signed(done.body.request))!;
    expect(await q.wallet.countersign.send(found)).toEqual({ status: "needs-choice", counterparty: host.did });
    await q.wallet.proof.set(host.did, "on");
    q.net.answer = async () => ({ status: 200, text: "" });
    expect((await q.wallet.countersign.send(found)).status).toBe("sent");
    expect([p.sent.length, q.sent.map((r) => r.body)]).toEqual([0, [canonicalize(done.body)]]);
  });

  test("a place the wallet has met under two names is one party: its own identifier, in its own request, is no other place's name", async () => {
    const p = await aPhone({ seed: "two names of one" });
    p.net.answer = async () => ({ status: 200, text: "" });
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
    await coreOf(p.wallet).relationships.learnTheirDid(await p.wallet.proof.set("https://cafe.example", "on", "The corner café"), host.did);
    const { done } = await acceptedHere(p);
    expect((await p.wallet.countersign.send(done)).status).toBe("sent");
    expect(p.sent.map((r) => r.url)).toEqual([ADDRESS]);
  });

  test("one the person removes as it goes out is not written back", async () => {
    const p = await aPhone({ seed: "removed as it goes" });
    p.net.answer = async () => ({ status: 200, text: "" });
    const { done } = await acceptedHere(p);
    const core = coreOf(p.wallet);
    const send = core.send.bind(core);
    core.send = async (...going) => {
      await p.wallet.records.remove(done.slot);
      return send(...going);
    };
    expect((await p.wallet.countersign.send(done)).status).toBe("sent");
    expect(await p.wallet.records.list()).toEqual([]);
  });

  test("a slot that holds no acceptance of this wallet's, and anything that is no result, is not found", async () => {
    const p = await aPhone({ seed: "not found" });
    const { done } = await acceptedHere(p);
    const { records } = coreOf(p.wallet);
    const built = await records.build({ kind: "dsse", value: record }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    const plain = await records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
    const odd: unknown[] = [undefined, null, "a slot", {}, { slot: 7 }, { slot: "0".repeat(32) }, { slot: plain }, { get slot() { throw new TypeError("no"); } }];
    for (const [i, result] of odd.entries()) expect([i, await refusal(() => p.wallet.countersign.send(result as Accepted))]).toEqual([i, "NOT_FOUND"]);
    await p.wallet.records.remove(done.slot);
    expect(await refusal(() => p.wallet.countersign.send(done))).toBe("NOT_FOUND");
    expect(p.sent).toEqual([]);
  });
});
