/**
 * KS-W2, the fresh read: a phone that is out of memory for a moment. What the runtime could not do then says nothing
 * about a request, a record, a place or what is kept, so the wallet says nothing about them either. Seen once in a whole
 * run of the suite, on a machine with no memory left: a good record was refused as one that could not be kept.
 */

import { beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import type { SignedCountersignRequest } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { THANK_YOU_VCT } from "@kashscript/attest/exchange";
import { encodeStatusList, signStatusList, STATUS_LIST_FORMAT, STATUS_LIST_MIN_ENTRIES } from "@kashscript/attest/holder";
import { issueSdJwt } from "@kashscript/attest/sd-jwt";
import { deriveDidKey } from "@kashscript/identity-core";
import { ACCEPTANCE_ADDRESS_LABEL, type CountersignView } from "../src/index";
import { nameOf } from "../src/countersign-read";
import { bytesToBase64, bytesToHex, utf8 } from "../src/crypto/bytes";
import { seededRandom } from "../src/crypto/drbg";
import { typedKey } from "../src/keys";
import { signedPayloadOf } from "../src/records";
import { LOG } from "../src/vault";
import { accepted, aPhone, askFor, bundleOf, coreOf, party, recordOf, refusal, shortOnce, stay, T0, WORK, type Party, type Phone, type Short } from "./ks-w2-host";

setDefaultTimeout(120_000);

let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A request open before a person who keeps records with this host. */
async function shown(p: Phone, over: Readonly<Record<string, unknown>> = {}): Promise<{ request: SignedCountersignRequest; view: CountersignView }> {
  await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
  const request = await askFor(host, record, over);
  return { request, view: await p.wallet.countersign.open(request, record) };
}

/**
 * What a call came to, how often: refused room once at every `each`th place it asks at, so that a walk takes seconds.
 * `last`: only at that many places, at its end. `steps`: how many places in a row it is refused.
 */
async function walk<T>(each: number, call: () => Promise<T>, said: (short: Short<T>) => string | null, { last, steps }: { readonly last?: number; readonly steps?: number } = {}): Promise<Readonly<Record<string, number>>> {
  const came: Record<string, number> = {};
  const { asked } = await shortOnce(0, call);
  for (let nth = last === undefined ? 1 : Math.max(1, asked - last + 1); nth <= asked; nth += each) {
    const word = said(await shortOnce(nth, call, steps));
    if (word !== null) came[word] = (came[word] ?? 0) + 1;
  }
  return came;
}

describe("a good request, on a phone out of memory for a moment", () => {
  test("is never called a bad one when it is opened: it is shown as it is, or the runtime's own error is thrown", async () => {
    const p = await aPhone({ seed: "no room to open it" });
    const { request, view } = await shown(p);
    const as = JSON.stringify(view);
    expect(await walk(7, () => p.wallet.countersign.open(request, record), ({ value, word }) => (value === null || JSON.stringify(value) === as ? word : "another view"))).toEqual({});
  });

  test("is never called a bad one when it is accepted, and what is signed is kept once, by that call or by the next", async () => {
    const walked = async (nth: number): Promise<{ asked: number; word: string | null }> => {
      const p = await aPhone({ seed: "no room to accept it" });
      const { view } = await shown(p);
      const { asked, value, word } = await shortOnce(nth, () => p.wallet.countersign.accept(view));
      // The next call has all the room it asks for.
      const done = await accepted(p, view);
      if (value !== null) expect([nth, value]).toEqual([nth, done]);
      expect([nth, (await p.wallet.records.list()).map((r) => r.slot), (await p.wallet.log.list()).length]).toEqual([nth, [done.slot], 1]);
      return { asked, word };
    };
    const { asked } = await walked(0);
    const words: Record<string, number> = {};
    for (let nth = 1; nth <= asked; nth += 23) {
      const { word } = await walked(nth);
      if (word !== null) words[word] = (words[word] ?? 0) + 1;
    }
    expect(words).toEqual({});
  });

  test("once accepted, it is found again and sent: never one the wallet does not hold", async () => {
    const p = await aPhone({ seed: "no room to find it" });
    const { request, view } = await shown(p, { disclosures: [{ label: ACCEPTANCE_ADDRESS_LABEL, value: "https://host.example/accept" }] });
    const done = await accepted(p, view);
    p.net.answer = async () => ({ status: 200, text: "{}" });
    await p.wallet.countersign.send(done);
    const found = async (): Promise<string> => ((await p.wallet.countersign.signed(request)) === null ? "it is not kept" : "found");
    expect(await walk(7, found, ({ value, word }) => (value === "found" ? null : value ?? word))).toEqual({});
    expect(await walk(7, async () => (await p.wallet.countersign.send(done)).status, ({ value, word }) => (value === "sent" ? null : value ?? word))).toEqual({});
  });
});

describe("a request to refuse, on a phone out of memory for a moment", () => {
  test("a view the app changed is refused in its own word, though the runtime has no room to write down what it was changed to", async () => {
    const p = await aPhone({ seed: "no room for the change" });
    const { view } = await shown(p);
    const noRoom = (): never => {
      throw new RangeError("Out of memory");
    };
    Object.defineProperty(view.record.payload, "added", { enumerable: true, get: noRoom });
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("REQUEST_INVALID");
  });

  test("is refused in its own word and never shown: a second one for a record the person accepted", async () => {
    const p = await aPhone({ seed: "no room to refuse it" });
    await accepted(p, (await shown(p)).view);
    const again = await askFor(host, record);
    const open = async (): Promise<string> => {
      await p.wallet.countersign.open(again, record);
      return "shown";
    };
    expect(await walk(17, open, ({ value, word }) => (word === "ALREADY_COUNTERSIGNED" ? null : value ?? word))).toEqual({});
  });

  test("is refused in its own word and never shown: one that names the person as another place knows them", async () => {
    const p = await aPhone({ seed: "no room to look for a name" });
    await p.wallet.proof.set(host.did, "on");
    const { keyId } = await coreOf(p.wallet).relationships.ensureKey(await p.wallet.proof.set("https://clinic.example", "on", "A clinic"));
    const about = await recordOf(host, stay({ note: bytesToBase64(utf8(`{"guest":"${keyId}"}`)) }));
    const request = await askFor(host, about);
    const open = async (): Promise<string> => {
      await p.wallet.countersign.open(request, about);
      return "shown";
    };
    expect(await walk(17, open, ({ value, word }) => (word === "SIGN_REFUSED: it names the person as another place knows them" ? null : value ?? word))).toEqual({});
  });
});

describe("what the wallet keeps, on a phone out of memory for a moment", () => {
  test("a list that suspends the host still says so, and one that withdraws a receipt does", async () => {
    const p = await aPhone({ seed: "no room to read a list" });
    await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK], standing: "suspended" }]));
    const { request, view } = await shown(p);
    expect(view.words[0]).toContain("has paused");
    const lists = async (): Promise<string> => (await p.wallet.trust.reports()).map((r) => r.reason ?? (r.pinned ? "good" : "no publisher of theirs")).join(" ");
    expect(await walk(1, lists, ({ value, word }) => (value === "good" ? null : value ?? word))).toEqual({});
    const said = async (): Promise<string> => (await p.wallet.countersign.open(request, record)).words.join(" ");
    expect(await walk(9, said, ({ value, word }) => (value === view.words.join(" ") ? null : value ?? word))).toEqual({});
    // What it says of them is looked up last. A list that pauses them in one place and lists them in another has paused them.
    await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK], standing: "suspended" }, { did: host.did, label: "The garden guesthouse", dsts: [WORK] }]));
    expect(await said()).toBe(view.words.join(" "));
    expect(await walk(1, said, ({ value, word }) => (value === view.words.join(" ") ? null : value ?? word), { last: 60 })).toEqual({});

    const entry = { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "7", statusListCredential: "https://host.example/status" } as const;
    const bits = new Uint8Array(STATUS_LIST_MIN_ENTRIES / 8);
    bits[0] = 1; // the last bit of the first byte is the seventh entry's
    const list = { format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: entry.statusListCredential, issuer: host.did, statusPurpose: "revocation", encodedList: await encodeStatusList(bits), issuedAtUnix: T0, validUntilUnix: null } as const;
    await p.wallet.status.carry(await signStatusList(list, host.dsse));
    const carried = async (): Promise<string> => (await coreOf(p.wallet).trust.statusReports()).map((r) => r.reason ?? "good").join(" ");
    expect(await walk(1, carried, ({ value, word }) => (value === "good" ? null : value ?? word))).toEqual({});
    const about = await recordOf(host, stay({ credentialStatus: entry }));
    const state = async (): Promise<string> => (await p.wallet.check(about)).status.state;
    expect(await walk(2, state, ({ value, word }) => (value === "revoked" ? null : value ?? word))).toEqual({});
  });

  test("is never taken for nothing: no earlier line of the log goes, no place is met twice, no record is left out or kept twice", async () => {
    const p = await aPhone({ seed: "no room to read the store" });
    await accepted(p, (await shown(p)).view);
    const { log, records } = coreOf(p.wallet);
    const kept = async (): Promise<unknown> => [(await log.list())[0], (await p.wallet.relationships.list()).map((r) => [r.slot, r.keyId]), (await records.list()).map((r) => r.slot)];
    const before = await kept();
    const [entry] = await records.list();
    const calls: Readonly<Record<string, () => Promise<unknown>>> = {
      "a line is added to the log": () => log.append({ kind: "excessive-ask", atUnix: T0, ask: { key: "a test's", version: 1, sha256: "0".repeat(64) }, rules: [], note: null }),
      "the choice about the place is made again": () => p.wallet.proof.set(host.did, "on"),
      "the record comes in again": () => records.hold(entry!, entry!.local),
    };
    for (const [what, call] of Object.entries(calls)) {
      const { asked } = await shortOnce(0, call);
      for (let nth = 1; nth <= asked; nth++) {
        await shortOnce(nth, call);
        expect([what, nth, await kept()]).toEqual([what, nth, before]);
      }
    }
    expect(await walk(1, () => p.wallet.records.list(), ({ value, word }) => (value?.length === 0 ? "a record is left out" : word))).toEqual({});
    expect(await walk(1, () => p.wallet.relationships.list(), ({ value, word }) => (value?.length === 0 ? "a place is left out" : word))).toEqual({});
  });

  test("a key is known by its other name", async () => {
    const p = await aPhone({ seed: "no room for a name" });
    const { countersignerDid } = await accepted(p, (await shown(p)).view);
    const { keys } = coreOf(p.wallet);
    const other = deriveDidKey(typedKey((await keys.list())[0]!.publicKey));
    const theirs = ({ value, word }: Short<string>): string | null => (value === countersignerDid ? null : value ?? word);
    expect(await walk(1, async () => nameOf(other), theirs)).toEqual({});
    expect(await walk(1, async () => (await keys.named(other))?.keyId ?? "no key of theirs", theirs)).toEqual({});
  });

  test("and where it is no text it is said to be damaged, and is not written over", async () => {
    const { vault, log } = coreOf((await aPhone({ seed: "no text" })).wallet);
    await vault.putBytes(LOG, Uint8Array.of(0xff));
    expect(await refusal(() => log.list())).toBe("VAULT_CORRUPT");
    expect(await refusal(() => log.append({ kind: "excessive-ask", atUnix: T0, ask: { key: "a test's", version: 1, sha256: "0".repeat(64) }, rules: [], note: null }))).toBe("VAULT_CORRUPT");
    expect(await vault.getBytes(LOG)).toEqual(Uint8Array.of(0xff));
  });

  test("is never said not to open: an unlock with no room for it throws the runtime's own error, and the next one opens", async () => {
    const p = await aPhone({ seed: "no room to unlock" });
    const unlock = async (): Promise<boolean> => {
      p.wallet.lock();
      await p.wallet.unlock();
      return p.wallet.unlocked;
    };
    expect(await walk(1, unlock, ({ word }) => word)).toEqual({});
    expect(await unlock()).toBe(true);
  });

  test("a receipt that says it is practice is never said to be none", async () => {
    const p = await aPhone({ seed: "no room to read practice" });
    await p.wallet.proof.set(host.did, "on");
    const about = await recordOf(host, stay({ practice: true }));
    const { body } = await accepted(p, await p.wallet.countersign.open(await askFor(host, about), about));
    expect(await walk(3, async () => (await p.wallet.check(bundleOf(body))).practice, ({ value, word }) => (value === false ? "not practice" : word))).toEqual({});
  });
});

describe("a good receipt, on a phone out of memory for a moment", () => {
  test("is never said not to match its signatures, and what practice keys accepted is never said to be real", async () => {
    const p = await aPhone({ seed: "no room to check it", strength: "practice" });
    const { request, view } = await shown(p);
    const { body } = await accepted(p, view);
    const checked = async (): Promise<string> => {
      const { state, practice } = await p.wallet.check(bundleOf(body));
      return `${state}, ${practice ? "practice" : "real"}`;
    };
    expect(await walk(5, checked, ({ value, word }) => (value === "signed-by-both, practice" ? null : value ?? word))).toEqual({});
    const again = async (): Promise<string> => ((await p.wallet.countersign.signed(request))?.practice === true ? "practice" : "real");
    expect(await walk(5, again, ({ value, word }) => (value === "practice" ? null : value ?? word))).toEqual({});
  });

  test("is known for the kind it is, and what the person's own lists say of who signed it is said", async () => {
    const p = await aPhone({ seed: "no room to know it" });
    const { request, view } = await shown(p);
    await accepted(p, view);
    const credential = await issueSdJwt({ header: { kid: host.did }, claims: { iss: host.did, iat: T0, vct: THANK_YOU_VCT }, signer: host.dsse });
    const signed = async (): Promise<string> => ((await p.wallet.countersign.signed(request))?.practice === true ? "practice" : "real");
    for (const [says, right] of [[{ standing: "suspended" }, "has paused"], [{ grade: 0 }, "practice"]] as const) {
      await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK, THANK_YOU_VCT], ...says }]));
      for (const value of [credential, record]) {
        const words = async (): Promise<string> => (await p.wallet.check(value)).words.join(" ");
        const whole = await words();
        expect(whole).toContain(right);
        const said = ({ value, word }: Short<string>): string | null => (value === whole ? null : value ?? word);
        // Its kind is read first, and what a list says of who signed it last.
        expect(await walk(7, words, said)).toEqual({});
        expect(await walk(1, words, said, { last: 12 })).toEqual({});
      }
    }
    // Practice, where only the list says so.
    expect(await signed()).toBe("practice");
    expect(await walk(1, signed, ({ value, word }) => (value === "practice" ? null : value ?? word), { last: 40 })).toEqual({});
  });
});

describe("a phone that stays out of memory for some steps", () => {
  /** How many places in a row are refused: a few, or every one to the end of the call. */
  const STEPS = [2, 5, Infinity];

  test("is told nothing false when a good request is opened: neither reading of it is believed", async () => {
    const p = await aPhone({ seed: "no room for some steps" });
    await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK], standing: "suspended" }]));
    const { request, view } = await shown(p);
    const as = JSON.stringify(view);
    for (const steps of STEPS) {
      const came = await walk(23, () => p.wallet.countersign.open(request, record), ({ value, word }) => (value === null || JSON.stringify(value) === as ? word : "another view"), { steps });
      expect([steps, came]).toEqual([steps, {}]);
    }
  });

  test("is told nothing false when it is accepted, and the next call finishes", async () => {
    for (const steps of STEPS) {
      const walked = async (nth: number): Promise<{ asked: number; word: string | null }> => {
        const p = await aPhone({ seed: "no room for some steps of it" });
        const { view } = await shown(p);
        const { asked, value, word } = await shortOnce(nth, () => p.wallet.countersign.accept(view), steps);
        const done = await accepted(p, view);
        if (value !== null) expect([steps, nth, value]).toEqual([steps, nth, done]);
        expect([steps, nth, (await p.wallet.records.list()).map((r) => r.slot), (await p.wallet.log.list()).length]).toEqual([steps, nth, [done.slot], 1]);
        return { asked, word };
      };
      const { asked } = await walked(0);
      const words: Record<string, number> = {};
      for (let nth = 1; nth <= asked; nth += 97) {
        const { word } = await walked(nth);
        if (word !== null) words[word] = (words[word] ?? 0) + 1;
      }
      expect([steps, words]).toEqual([steps, {}]);
    }
  });

  test("has still accepted what it accepted: it is found, and a second request for it is not shown", async () => {
    const p = await aPhone({ seed: "no room for some steps to find it" });
    const { request, view } = await shown(p);
    const { slot } = await accepted(p, view);
    const again = await askFor(host, record);
    const open = async (): Promise<string> => {
      await p.wallet.countersign.open(again, record);
      return "shown";
    };
    for (const steps of STEPS) {
      const found = await walk(29, async () => (await p.wallet.countersign.signed(request))?.slot ?? "none is kept", ({ value, word }) => (value === slot ? null : value ?? word), { steps });
      const second = await walk(29, open, ({ value, word }) => (word === "ALREADY_COUNTERSIGNED" ? null : value ?? word), { steps });
      expect([steps, found, second]).toEqual([steps, {}, {}]);
    }
  });

  test("keeps its lists, and knows its own keys by their other names and what a record says", async () => {
    const p = await aPhone({ seed: "no room for some steps of the store" });
    await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK] }]));
    const { countersignerDid } = await accepted(p, (await shown(p)).view);
    const { keys } = coreOf(p.wallet);
    const other = deriveDidKey(typedKey((await keys.list())[0]!.publicKey));
    for (const steps of STEPS) {
      const lists = await walk(1, async () => (await p.wallet.trust.reports()).map((r) => r.reason ?? "good").join(" "), ({ value, word }) => (value === "good" ? null : value ?? word), { steps });
      const named = await walk(1, async () => (await keys.named(other))?.keyId ?? "no key of theirs", ({ value, word }) => (value === countersignerDid ? null : value ?? word), { steps });
      const says = await walk(1, async () => (signedPayloadOf({ kind: "dsse", value: record }) === null ? "it says nothing" : "what it says"), ({ value, word }) => (value === "what it says" ? null : value ?? word), { steps });
      expect([steps, lists, named, says]).toEqual([steps, {}, {}, {}]);
    }
  });
});

describe("a practice run, on a machine out of memory for a moment", () => {
  test("goes on from its seed: a draw that failed was given to no one, and the next one is that draw", async () => {
    const source = (): (() => Promise<string>) => {
      const random = seededRandom("a practice run");
      return async () => bytesToHex(await random(48));
    };
    const whole = source();
    const draws = [await whole(), await whole(), await whole()];
    // The first draw seeds the source, and the second does not.
    for (const before of [0, 1]) {
      for (let nth = 1, places = 1; nth <= places; nth++) {
        const draw = source();
        const got: string[] = [];
        while (got.length < before) got.push(await draw());
        const { asked, value } = await shortOnce(nth, draw);
        // It asks for one place more until every place was refused once.
        if (value === null) places = nth + 1;
        else expect([asked, value]).toEqual([nth - 1, draws[got.push(value) - 1]!]);
        while (got.length < draws.length) got.push(await draw());
        expect([before, nth, got]).toEqual([before, nth, draws]);
      }
    }
  });
});
