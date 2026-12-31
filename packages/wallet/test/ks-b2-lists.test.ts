/**
 * KS-B2 — a status list is its issuer's own, as a trust list is its publisher's.
 *
 * The wallet kept one list for an address, the newest whoever had signed it. Anybody can sign a list under any address,
 * and the app fetches the addresses that stand in the records a person keeps. So a list of a stranger's, dated later,
 * took the place of the host's own, and a receipt the host had withdrawn read as standing again, on the phone and in the
 * file its holder takes from it. What a server sends is bounded too: for each address the newest list of each party
 * whose records name it, and one of anybody else's, until the address answers again.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { CLOCK_SKEW_SEC } from "@kashscript/attest/log";
import { checkStatus, DST_STATUS_LIST, encodeStatusList, setStatusBit, signStatusList, STATUS_LIST_FORMAT, STATUS_LIST_MIN_ENTRIES, verifyHolderExport } from "@kashscript/attest/holder";
import { toDidKey } from "@kashscript/identity-core";
import { aPhone, coreOf, DAY, HOUR, party, recordOf, stay, T0, type Party, type Phone } from "./ks-w2-host";

const ADDRESS = "https://host.example/status";
const entry = { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "7", statusListCredential: ADDRESS } as const;

/** The address the stranger's own records name. */
const THEIRS = "https://stranger.example/status";

let host: Party;
let stranger: Party;
let receipt: DsseEnvelope;
/** One the person took from the stranger, who so has an address of their own on this phone. */
let theirRecord: DsseEnvelope;
beforeAll(async () => {
  [host, stranger] = [await party(), await party()];
  receipt = await recordOf(host, stay({ credentialStatus: entry }));
  theirRecord = await recordOf(stranger, stay({ credentialStatus: { ...entry, statusListCredential: THEIRS } }));
});

/** A list under the host's address, by whoever signs it, on which the receipt is withdrawn or is not: its place is the seventh. */
const listBy = (by: Party, issuedAtUnix: number, withdrawn: boolean, id = ADDRESS, validUntilUnix: number | null = null): Promise<DsseEnvelope> => listOf(by, issuedAtUnix, withdrawn ? [7] : [], id, validUntilUnix);

/** A list on which the records at these places are withdrawn. */
async function listOf(by: Party, issuedAtUnix: number, places: readonly number[], id = ADDRESS, validUntilUnix: number | null = null): Promise<DsseEnvelope> {
  const bits = new Uint8Array(STATUS_LIST_MIN_ENTRIES / 8);
  for (const at of places) setStatusBit(bits, at, true);
  return signStatusList({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id, issuer: by.dsse.keyid, statusPurpose: "revocation", encodedList: await encodeStatusList(bits), issuedAtUnix, validUntilUnix }, by.dsse);
}

/** A list its issuer signed that does not unpack. */
const unreadable = (by: Party, issuedAtUnix: number, id = ADDRESS, encodedList = "uAAAA"): Promise<DsseEnvelope> =>
  signEnvelope({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id, issuer: by.dsse.keyid, statusPurpose: "revocation", encodedList, issuedAtUnix, validUntilUnix: null }, DST_STATUS_LIST, by.dsse);

/** A phone that keeps the receipt, and the stranger's record where it is asked for. */
async function keeping(seed: string, more: readonly DsseEnvelope[] = []): Promise<Phone> {
  const p = await aPhone({ seed: `ks-b2 lists ${seed}` });
  const { records } = coreOf(p.wallet);
  for (const value of [receipt, ...more]) {
    const built = await records.build({ kind: "dsse", value }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    await records.hold(built.record, { counterparty: value === receipt ? host.did : stranger.did, boundKey: null, copyGroup: null, assignedVerifier: null });
  }
  return p;
}

/** The app fetches, and each address answers with what stands beside it here. */
async function fetched(p: Phone, served: Readonly<Record<string, unknown>>): Promise<readonly (readonly [boolean, string | null, string | null])[]> {
  p.net.answer = async ({ url }) => (served[url] === undefined ? { status: 404, text: "" } : { status: 200, text: JSON.stringify(served[url]) });
  return (await p.wallet.status.prefetch()).map((r) => [r.ok, r.id, r.reason]);
}

/** What the receipt's status is on the phone, and as anyone reads the file taken from it; and how many lists are carried. */
async function reads(p: Phone): Promise<readonly (string | number)[]> {
  const text = (await p.wallet.exportAll()).text;
  const file = await verifyHolderExport(JSON.parse(text), { nowSec: T0 });
  const inFile = file.records.filter((r) => r.issuer === host.did).map((r) => r.status.state);
  return [(await p.wallet.check(receipt)).status.state, ...inFile, (await coreOf(p.wallet).trust.statusEnvelopes()).length];
}

describe("another issuer's list under the host's address", () => {
  test("dated later, it does not take the place of the host's own: what the host withdrew still reads as withdrawn, whichever came first", async () => {
    const [own, strange] = [await listBy(host, T0 - HOUR, true), await listBy(stranger, T0, false)];
    for (const order of [[own, strange], [strange, own]]) {
      const p = await keeping(order[0] === own ? "own first" : "strange first");
      for (const list of order) expect((await p.wallet.status.carry(list)).ok).toBe(true);
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
    }
  });

  test("the host's own newer one takes the place of its older one, also where it names itself by its key's other spelling", async () => {
    const byDidKey: Party = { ...host, dsse: { ...host.dsse, keyid: toDidKey(host.did) } };
    for (const by of [host, byDidKey]) {
      const p = await keeping(`newer by ${by.dsse.keyid.slice(0, 8)}`);
      await p.wallet.status.carry(await listBy(stranger, T0 - 3 * HOUR, false));
      await p.wallet.status.carry(await listBy(host, T0 - 2 * HOUR, false));
      await p.wallet.status.carry(await listBy(by, T0 - HOUR, true));
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
      // And the older one, come again, is not carried in its place.
      expect((await p.wallet.status.carry(await listBy(host, T0 - 2 * HOUR, false))).issuedAtUnix).toBe(T0 - HOUR);
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
    }
  });
});

describe("a list fetched from an address", () => {
  test("that says it is another address's is not carried: a stranger's server cannot speak of the host's receipts", async () => {
    const p = await keeping("fetched", [theirRecord]);
    const aboutTheHost = await listBy(stranger, T0, true);
    expect(await fetched(p, { [THEIRS]: aboutTheHost })).toEqual([]);
    expect(await reads(p)).toEqual(["unknown", "unknown", 0]);
    expect(await fetched(p, { [THEIRS]: aboutTheHost, [ADDRESS]: await listBy(host, T0 - HOUR, false) })).toEqual([[true, ADDRESS, null]]);
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 1]);
    // One under its own address is carried as before, and one that does not read says why, as before.
    expect(await fetched(p, { [THEIRS]: await listBy(stranger, T0, true, THEIRS) })).toEqual([[true, THEIRS, null]]);
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 2]);
    expect(await fetched(p, { [ADDRESS]: { payload: "" } })).toEqual([[false, null, "MALFORMED_STATUS_LIST"]]);
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 2]);
  });

  test("under a new name each time fills no phone: one of them is carried, beside the host's own, until the address answers with the host's", async () => {
    const p = await keeping("new names");
    const serve = async (list: DsseEnvelope) => fetched(p, { [ADDRESS]: list });
    for (let i = 0; i < 3; i++) await serve(await listBy(await party(), T0 - i, false));
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 1]);
    const own = await listBy(host, T0 - 2 * HOUR, true);
    await serve(own);
    expect(await reads(p)).toEqual(["revoked", "revoked", 1]);
    for (let i = 0; i < 3; i++) await serve(await listBy(await party(), T0 + i, false));
    expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
    // The host's own again, the very list that is carried, and then its next one.
    for (const list of [own, await listBy(host, T0 - HOUR, true)]) {
      await serve(list);
      expect(await reads(p)).toEqual(["revoked", "revoked", 1]);
    }
  });

  test("a stranger's list that withdraws everything speaks only until the address answers with the host's own again", async () => {
    const p = await keeping("for a time");
    const own = await listBy(host, T0 - HOUR, false);
    for (const [list, state, carried] of [[own, "not-revoked", 1], [await listBy(stranger, T0, true), "revoked", 2], [own, "not-revoked", 1]] as const) {
      await fetched(p, { [ADDRESS]: list });
      expect(await reads(p)).toEqual([state, state, carried]);
    }
  });
});

describe("two lists of one second, by one host", () => {
  test("are both carried where they are given, so the one that withdraws is read; the one its address answers with takes the place of either", async () => {
    const [first, then] = [await listBy(host, T0, false), await listBy(host, T0, true)];
    for (const order of [[first, then], [then, first]]) {
      const p = await keeping(order[0] === first ? "first, then" : "then, first");
      for (const list of [...order, first, then]) await p.wallet.status.carry(list);
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
      expect(await fetched(p, { [ADDRESS]: then })).toEqual([[true, ADDRESS, null]]);
      expect((await reads(p)).slice(0, 2)).toEqual(["revoked", "revoked"]);
    }
    const p = await keeping("answered twice in one second");
    for (const list of [first, then]) await fetched(p, { [ADDRESS]: list });
    expect(await reads(p)).toEqual(["revoked", "revoked", 1]);
    for (let i = 1; i < 4; i++) await fetched(p, { [ADDRESS]: await listBy(host, T0, true, ADDRESS, T0 + i * HOUR) });
    expect(await reads(p)).toEqual(["revoked", "revoked", 1]);
  });
});

/** Which of the first places the phone reads as withdrawn, when its clock says so. */
async function withdrawnOn(p: Phone, nowSec: number, places = 8): Promise<readonly number[]> {
  const was = p.clock.t;
  p.clock.t = nowSec;
  const lists = await coreOf(p.wallet).trust.statusReports();
  p.clock.t = was;
  return [...Array(places).keys()].filter((i) => checkStatus({ ...entry, statusListIndex: String(i) }, lists, { nowSec }).state === "revoked");
}
const carried = async (p: Phone): Promise<readonly number[]> => (await coreOf(p.wallet).trust.statusReports()).map((r) => (r.issuedAtUnix ?? 0) - T0);

describe("a list its host dated ahead of the phone's clock (KS-B3)", () => {
  test("is kept beside the newest of the others and takes no withdrawal out, given or fetched, first or last; alone, it is read as before", async () => {
    const [own, ahead] = [await listBy(host, T0 - HOUR, true), await listBy(host, T0 + DAY, false)];
    for (const [how, order] of [["given", [own, ahead]], ["given", [ahead, own]], ["fetched", [own, ahead]], ["fetched", [ahead, own]]] as const) {
      const p = await keeping(`ahead ${how} ${order[0] === own ? "last" : "first"}`);
      for (const list of order) {
        if (how === "given") await p.wallet.status.carry(list);
        else await fetched(p, { [ADDRESS]: list });
      }
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
      // An attest from before KS-B2 reads the first list it finds in a file, so the ones that are not ahead stand first.
      expect(await carried(p)).toEqual([-HOUR, DAY]);
      // The next one dated ahead takes that one's place, and no other's.
      await p.wallet.status.carry(await listBy(host, T0 + 2 * DAY, false));
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
      expect(await carried(p)).toEqual([-HOUR, 2 * DAY]);
    }
    const alone = await keeping("ahead alone");
    await alone.wallet.status.carry(ahead);
    expect(await reads(alone)).toEqual(["not-revoked", "not-revoked", 1]);
  });

  // By KS-B3's fresh read: the phone goes by attest's allowance, and no test held it to the second here.
  test("ahead is further than clocks differ here too: at the allowance the newest takes the older one's place, and a second past it it stands beside it", async () => {
    for (const how of ["given", "fetched"] as const) {
      for (const [sec, kept, state] of [[CLOCK_SKEW_SEC, [CLOCK_SKEW_SEC], "not-revoked"], [CLOCK_SKEW_SEC + 1, [-HOUR, CLOCK_SKEW_SEC + 1], "revoked"]] as const) {
        const p = await keeping(`the allowance, ${how} ${sec}`);
        for (const list of [await listBy(host, T0 - HOUR, true), await listBy(host, T0 + sec, false)]) {
          if (how === "given") await p.wallet.status.carry(list);
          else await fetched(p, { [ADDRESS]: list });
        }
        expect([how, sec, await carried(p), (await reads(p))[0]]).toEqual([how, sec, kept, state]);
      }
    }
  });

  test("on a phone whose own clock was a day behind nothing genuine was dropped: once the clock is right the list is read, with nothing fetched", async () => {
    const p = await keeping("a slow clock");
    p.clock.t = T0 - DAY;
    await p.wallet.status.carry(await listBy(host, T0 - 2 * DAY, true));
    await p.wallet.status.carry(await listBy(host, T0, false));
    expect((await p.wallet.check(receipt)).status.state).toBe("revoked");
    p.clock.t = T0;
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 2]);
    // And the next list that comes takes the place of both.
    await p.wallet.status.carry(await listBy(host, T0 + 60, false));
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 1]);
  });

  // Found by KS-B3's fresh read. On a phone more than the allowance behind, the list its host made this minute is ahead too,
  // and one dated further ahead made it needless: a wrong clock on the phone was enough to lose what was withdrawn.
  test("on a phone an hour behind, what the host withdraws now is kept beside one dated a year ahead, and read, given or fetched, first or last", async () => {
    const [far, made] = [await listBy(host, T0 + 365 * DAY, false), await listBy(host, T0 - 60, true)];
    for (const [how, order] of [["given", [far, made]], ["given", [made, far]], ["fetched", [far, made]], ["fetched", [made, far]]] as const) {
      const p = await keeping(`an hour behind, ${how} ${order[0] === far ? "last" : "first"}`);
      p.clock.t = T0 - HOUR;
      for (const list of order) {
        if (how === "given") await p.wallet.status.carry(list);
        else await fetched(p, { [ADDRESS]: list });
      }
      expect((await p.wallet.check(receipt)).status.state).toBe("revoked");
      // The host's next list takes the place of its last, and once the phone's clock is right it is the newest that is not ahead.
      await fetched(p, { [ADDRESS]: await listBy(host, T0 - 30, true) });
      expect(await carried(p)).toEqual([365 * DAY, -30]);
      p.clock.t = T0;
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
      expect(await carried(p)).toEqual([-30, 365 * DAY]);
    }
  });

  test("on such a phone, what the host lifts now is kept as well, and read once the clock is right, with nothing fetched", async () => {
    const p = await keeping("an hour behind, lifted");
    p.clock.t = T0 - HOUR;
    for (const list of [await listBy(host, T0 - DAY, true), await listBy(host, T0 + 365 * DAY, false), await listBy(host, T0 - 60, false)]) await fetched(p, { [ADDRESS]: list });
    expect((await p.wallet.check(receipt)).status.state).toBe("revoked");
    p.clock.t = T0;
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 3]);
  });

  test("on such a phone, one that cannot be read is kept beside it too: *not revoked* does not stand for it", async () => {
    const p = await keeping("an hour behind, unreadable");
    p.clock.t = T0 - HOUR;
    await fetched(p, { [ADDRESS]: await listBy(host, T0 + 365 * DAY, false) });
    await fetched(p, { [ADDRESS]: await unreadable(host, T0 - 60) });
    expect((await p.wallet.check(receipt)).status.state).toBe("unknown");
  });

  test("of three that are ahead, each withdrawing something, the one dated first goes: what an address answers with last is always known", async () => {
    const p = await keeping("three ahead");
    const answer = async (day: number, places: readonly number[]): Promise<readonly [readonly number[], readonly number[]]> => {
      await fetched(p, { [ADDRESS]: await listOf(host, T0 + day * DAY, places) });
      return [await withdrawnOn(p, T0), (await carried(p)).map((t) => t / DAY)];
    };
    expect(await answer(12, [7])).toEqual([[7], [12]]);
    expect(await answer(13, [3])).toEqual([[3, 7], [13, 12]]);
    expect(await answer(14, [5])).toEqual([[3, 5], [14, 13]]);
    // Dated before both, as today's list is on a slow phone.
    expect(await answer(11, [6])).toEqual([[5, 6], [14, 11]]);
    // One that withdraws no more than the two do takes neither's place, whatever its day.
    expect(await answer(10, [5])).toEqual([[5, 6], [14, 11]]);
    expect(await answer(16, [])).toEqual([[5, 6], [14, 11]]);
    // A later one that withdraws all that both do stands alone.
    expect(await answer(15, [5, 6])).toEqual([[5, 6], [15]]);
  });
});

describe("what the phone keeps as its clock moves on (KS-B3's fresh read)", () => {
  // One kept because it was ahead is one of the others once its day has come, and nothing took it out then: a host whose
  // clock runs fast, or an honest one on a phone whose clock is slow, left one more list there at every answer.
  test("a host whose clock runs a day fast leaves two there, however long it goes on", async () => {
    const p = await keeping("a day fast");
    const kept: number[] = [];
    for (let day = 0; day < 5; day++) {
      p.clock.t = T0 + day * DAY;
      await fetched(p, { [ADDRESS]: await listBy(host, p.clock.t + DAY, false) });
      kept.push((await carried(p)).length);
    }
    expect(kept).toEqual([1, 2, 2, 2, 2]);
  });

  test("whatever an address answers with, and whenever, six are kept at the most, and what it withdraws in its last answer that reads is read", async () => {
    let x = 20_261_227;
    const next = (n: number): number => (x = (x * 48_271) % 2_147_483_647) % n;
    for (let round = 0; round < 4; round++) {
      const p = await keeping(`any day ${round}`);
      for (let i = 0; i < 14; i++) {
        p.clock.t += [0, 60, HOUR, DAY][next(4)]!;
        const at = p.clock.t + [-HOUR, 0, CLOCK_SKEW_SEC, CLOCK_SKEW_SEC + 1, HOUR, DAY, 30 * DAY][next(7)]!;
        const places = [0, 1, 2, 3].filter(() => next(3) === 0);
        const reads = next(4) > 0;
        await fetched(p, { [ADDRESS]: reads ? await listOf(host, at, places) : await unreadable(host, at) });
        expect((await carried(p)).length).toBeLessThanOrEqual(6);
        if (reads && at > p.clock.t + CLOCK_SKEW_SEC) expect(await withdrawnOn(p, p.clock.t, 4)).toEqual(expect.arrayContaining([...places]));
      }
    }
  });
});

describe("a newer list of the host's that says nothing (KS-B3)", () => {
  test("past its own validity: what the older one withdrew stands, given or fetched, first or last", async () => {
    const [older, ended] = [await listBy(host, T0 - 2 * HOUR, true), await listBy(host, T0 - HOUR, false, ADDRESS, T0 - 60)];
    for (const order of [[older, ended], [ended, older]]) {
      const p = await keeping(`ended ${order[0] === older ? "last" : "first"}`);
      for (const list of order) await fetched(p, { [ADDRESS]: list });
      expect(await reads(p)).toEqual(["revoked", "revoked", 2]);
    }
    const p = await keeping("ended, nothing withdrawn");
    await p.wallet.status.carry(await listBy(host, T0 - 2 * HOUR, false));
    await p.wallet.status.carry(ended);
    expect(await reads(p)).toEqual(["unknown", "unknown", 2]);
  });

  test("that does not unpack: the older one's withdrawal stands, and its *not revoked* does not; the file leaves the one that does not read out, by name", async () => {
    const silent = await unreadable(host, T0 - HOUR);
    for (const [withdrawn, state] of [[true, "revoked"], [false, "unknown"]] as const) {
      const p = await keeping(`unreadable ${withdrawn}`);
      await fetched(p, { [ADDRESS]: await listBy(host, T0 - 2 * HOUR, withdrawn) });
      expect(await fetched(p, { [ADDRESS]: silent })).toEqual([[false, ADDRESS, "STATUS_LIST_UNDECODABLE"]]);
      expect((await p.wallet.check(receipt)).status.state).toBe(state);
      const out = await p.wallet.exportAll();
      expect(out.leftOut.map((l) => [l.kind, l.id, l.reasons[0]])).toEqual([["status-list", ADDRESS, "STATUS_LIST_UNDECODABLE"]]);
      expect(JSON.parse(out.text).statusLists).toHaveLength(1);
      // The host's next list, which reads, takes the place of both.
      await fetched(p, { [ADDRESS]: await listBy(host, T0, withdrawn) });
      expect(await reads(p)).toEqual([withdrawn ? "revoked" : "not-revoked", withdrawn ? "revoked" : "not-revoked", 1]);
    }
  });

  test("that does not unpack and is longer than any that does is not kept: the phone goes on as of the older one", async () => {
    // Four characters of a payload hold three of what it says; what a list says beside its bits is a few hundred.
    for (const [characters, state, lists] of [[2_249_000, "unknown", 2], [2_250_000, "not-revoked", 1]] as const) {
      const p = await keeping(`unreadable of ${characters}`);
      await fetched(p, { [ADDRESS]: await listBy(host, T0 - 2 * HOUR, false) });
      const long = await unreadable(host, T0 - HOUR, ADDRESS, "u" + "A".repeat(characters));
      expect(await fetched(p, { [ADDRESS]: long })).toEqual([[false, ADDRESS, "STATUS_LIST_UNDECODABLE"]]);
      expect([(await p.wallet.check(receipt)).status.state, (await carried(p)).length]).toEqual([state, lists]);
    }
  });

  test("that says it is another address's says nothing of the host's receipts either", async () => {
    const p = await keeping("unreadable elsewhere", [theirRecord]);
    await fetched(p, { [ADDRESS]: await listBy(host, T0 - HOUR, false) });
    await fetched(p, { [THEIRS]: await unreadable(host, T0), [ADDRESS]: await listBy(host, T0 - HOUR, false) });
    await fetched(p, { [THEIRS]: await unreadable(stranger, T0) });
    expect(await reads(p)).toEqual(["not-revoked", "not-revoked", 1]);
  });
});

describe("what an address answers with, of one second with a list the phone holds (KS-B3)", () => {
  // Found by KS-B2's fresh read: the answer took the other's place, also when it was the one that does not withdraw. So a
  // host's server that answered once more with the first of the two had the receipt read as standing, here and in the file.
  test("of two lists of one second, an address that answers with the one that withdraws nothing does not take out the one that does", async () => {
    const [first, then] = [await listBy(host, T0, false), await listBy(host, T0, true)];
    const p = await keeping("a tie that clears");
    await fetched(p, { [ADDRESS]: then });
    expect((await reads(p)).slice(0, 2)).toEqual(["revoked", "revoked"]);
    await fetched(p, { [ADDRESS]: first });
    expect((await reads(p)).slice(0, 2)).toEqual(["revoked", "revoked"]);
  });

  test("a third of the same second: it takes the place of what it covers, and is not kept where that would lift a withdrawal", async () => {
    const p = await keeping("a third");
    const answer = async (places: readonly number[], validUntilUnix: number | null = null): Promise<readonly [readonly number[], number]> => {
      await fetched(p, { [ADDRESS]: await listOf(host, T0, places, ADDRESS, validUntilUnix) });
      return [await withdrawnOn(p, T0), (await carried(p)).length];
    };
    expect(await answer([7])).toEqual([[7], 1]);
    expect(await answer([3])).toEqual([[3, 7], 2]);
    // Neither covers it, and it covers neither: to take it in, one that withdraws something would have to go.
    expect(await answer([5])).toEqual([[3, 7], 2]);
    // One that covers one of the two, and then one that covers both.
    expect(await answer([1, 7])).toEqual([[1, 3, 7], 2]);
    expect(await answer([1, 3, 5, 7])).toEqual([[1, 3, 5, 7], 1]);
    // One that ends in a minute would lift it all a minute later: it is kept beside where it withdraws more, and not at all where it does not.
    expect(await answer([1, 3, 5, 7], T0 + 60)).toEqual([[1, 3, 5, 7], 1]);
    expect(await answer([1, 2, 3, 5, 7], T0 + 60)).toEqual([[1, 2, 3, 5, 7], 2]);
    expect(await withdrawnOn(p, T0 + HOUR)).toEqual([1, 3, 5, 7]);
  });

  // By KS-B3's fresh read: no test held this. Two of one second are kept, so one that withdraws nothing must be neither of them.
  test("one that withdraws nothing holds no place against one that does, though that one ends sooner: each of two withdrawals after it is read", async () => {
    const p = await keeping("an empty one first");
    for (const [places, ends] of [[[], null], [[7], T0 + DAY], [[3], T0 + DAY]] as const) await fetched(p, { [ADDRESS]: await listOf(host, T0, places, ADDRESS, ends) });
    expect([await withdrawnOn(p, T0), (await carried(p)).length]).toEqual([[3, 7], 2]);
  });

  test("whatever an address answers with in one second, nothing the phone holds as withdrawn stops being so, and two lists are kept at the most", async () => {
    let x = 20_261_226;
    const next = (n: number): number => (x = (x * 48_271) % 2_147_483_647) % n;
    for (let round = 0; round < 6; round++) {
      const p = await keeping(`any order ${round}`);
      let before: readonly (readonly number[])[] = [[], []];
      for (let i = 0; i < 12; i++) {
        const places = [0, 1, 2, 3].filter(() => next(2) === 1);
        await fetched(p, { [ADDRESS]: await listOf(host, T0, places, ADDRESS, next(3) === 0 ? T0 + HOUR : null) });
        const now = [await withdrawnOn(p, T0, 4), await withdrawnOn(p, T0 + 2 * HOUR, 4)];
        for (const [k, was] of before.entries()) expect(was.filter((e) => !now[k]!.includes(e))).toEqual([]);
        before = now;
        expect((await carried(p)).length).toBeLessThanOrEqual(2);
      }
    }
  });

  test("whatever a host's address answers with, what the phone keeps for it has a bound", async () => {
    const p = await keeping("the bound");
    let most = 0;
    for (const at of [T0 - HOUR, T0 + DAY]) {
      for (const list of [await listOf(host, at, [1]), await listOf(host, at, [2]), await listOf(host, at, [3])]) await fetched(p, { [ADDRESS]: list });
      for (const list of [await unreadable(host, at + 1), await listOf(host, at + 2, [], ADDRESS, T0 - 2 * DAY), await unreadable(host, at + 3), await listOf(host, at, [4])]) {
        await fetched(p, { [ADDRESS]: list });
        most = Math.max(most, (await carried(p)).length);
      }
    }
    expect(most).toBe(6);
    expect(await withdrawnOn(p, T0)).toEqual([1, 2]);
    // One newer list that reads clears each side, but for one dated ahead that cannot be read: that goes once its day has come.
    await fetched(p, { [ADDRESS]: await listOf(host, T0, [1, 2]) });
    await fetched(p, { [ADDRESS]: await listOf(host, T0 + 2 * DAY, [1, 2]) });
    expect([await withdrawnOn(p, T0), await carried(p)]).toEqual([[1, 2], [0, 2 * DAY, DAY + 3]]);
    p.clock.t = T0 + 2 * DAY;
    await fetched(p, { [ADDRESS]: await listOf(host, T0 + 2 * DAY, [1, 2]) });
    expect(await carried(p)).toEqual([2 * DAY]);
  });
});
