/**
 * KS-B2, step 7: where a record's status list is given more than once, the newest decides.
 *
 * `checkStatus` took the first list that carries the id. A file may hold an older one beside a newer, and a caller that
 * went to the network gives what it fetched behind what the file carries: so a record its issuer had withdrawn was read
 * as standing, *as of* the older time, even by a checker that had just fetched the list that withdraws it.
 *
 * Whose list it is, attest cannot tell: anybody can sign one under any address. So the newest of each issuer is read,
 * and where two issuers' lists differ, the more careful reading stands. Otherwise a list of the holder's own, dated
 * tomorrow, would lift a withdrawal.
 */

import { beforeAll, describe, expect, it } from "bun:test";
import { toDidKey } from "@kashscript/identity-core";
import { signEnvelope, type DsseEnvelope } from "../src/dsse";
import { CLOCK_SKEW_SEC } from "../src/log";
import {
  checkStatus,
  createStatusBitstring,
  DST_STATUS_LIST,
  encodeStatusList,
  HOLDER_EXPORT_FORMAT,
  makeKeyResolver,
  setStatusBit,
  setZlibProvider,
  signStatusList,
  STATUS_LIST_FORMAT,
  STATUS_LIST_MIN_ENTRIES,
  verifyHolderExport,
  verifyStatusList,
  type HolderExport,
  type StatusListEntry,
  type StatusListReport,
  type StatusPurpose,
} from "../src/holder";
import { accepted, acceptanceBy, alsoSignedBy, bundleOf, manifestFor, party, recordBy, requestBy, T0, type Party } from "./helpers/acceptances";

const LIST = "https://host.example/status/1";
const INDEX = 7;
const NOW = T0 + 10_000;
const entryOf = (statusPurpose: StatusPurpose, index = INDEX): StatusListEntry => ({ type: "BitstringStatusListEntry", statusPurpose, statusListIndex: String(index), statusListCredential: LIST });

interface Written {
  readonly at: number;
  readonly set?: boolean;
  readonly purpose?: StatusPurpose;
  readonly validUntilUnix?: number;
}
const packed = new Map<boolean, string>();
async function listBy(by: Party, { at, set = false, purpose = "revocation", validUntilUnix }: Written): Promise<DsseEnvelope> {
  if (!packed.has(set)) {
    const bits = createStatusBitstring();
    if (set) setStatusBit(bits, INDEX, true);
    packed.set(set, await encodeStatusList(bits));
  }
  return signStatusList(
    { format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: LIST, issuer: by.name, statusPurpose: purpose, encodedList: packed.get(set)!, issuedAtUnix: at, validUntilUnix: validUntilUnix ?? null },
    by.dsse,
  );
}
const noOthers = makeKeyResolver(new Map(), new Map());
const read = (envelope: DsseEnvelope, source: "carried" | "fetched" = "carried"): Promise<StatusListReport> => verifyStatusList(envelope, { resolveKey: noOthers, nowSec: NOW, source });

let issuer: Party;
let holder: Party;
let older: DsseEnvelope;
let newer: DsseEnvelope;
beforeAll(async () => {
  [issuer, holder] = [await party(), await party()];
  older = await listBy(issuer, { at: T0 + 100 });
  newer = await listBy(issuer, { at: T0 + 200, set: true });
});
const stateOf = async (lists: readonly (DsseEnvelope | StatusListReport)[], purpose: StatusPurpose = "revocation"): Promise<[string, number | null]> => {
  const reports = await Promise.all(lists.map((l) => ("payloadType" in l ? read(l) : l)));
  const v = checkStatus(entryOf(purpose), reports, { nowSec: NOW });
  return [v.state, v.asOfUnix];
};

describe("one issuer's lists: the newest decides, whatever the order", () => {
  it("withdrawn in the newer: revoked, as of the newer, first or last", async () => {
    expect(await stateOf([older, newer])).toEqual(["revoked", T0 + 200]);
    expect(await stateOf([newer, older])).toEqual(["revoked", T0 + 200]);
  });

  it("a suspension that was lifted: the newer list lifts it, first or last", async () => {
    const [suspended, lifted] = [await listBy(issuer, { at: T0 + 100, set: true, purpose: "suspension" }), await listBy(issuer, { at: T0 + 200, purpose: "suspension" })];
    expect(await stateOf([suspended, lifted], "suspension")).toEqual(["not-revoked", T0 + 200]);
    expect(await stateOf([lifted, suspended], "suspension")).toEqual(["not-revoked", T0 + 200]);
  });

  it("two of one second: the one that withdraws, first or last", async () => {
    const same = await listBy(issuer, { at: T0 + 200 });
    expect(await stateOf([same, newer])).toEqual(["revoked", T0 + 200]);
    expect(await stateOf([newer, same])).toEqual(["revoked", T0 + 200]);
  });

  it("the newest is past its validity: nothing is known, and the older one does not speak for it", async () => {
    const ended = await listBy(issuer, { at: T0 + 300, set: true, validUntilUnix: T0 + 400 });
    expect(await stateOf([older, ended])).toEqual(["unknown", T0 + 300]);
    expect(await stateOf([ended, older])).toEqual(["unknown", T0 + 300]);
  });

  it("the issuer's name under its other spelling is the same issuer", async () => {
    const underDidKey: Party = { ...issuer, name: toDidKey(issuer.did), dsse: { ...issuer.dsse, keyid: toDidKey(issuer.did) } };
    const [suspended, lifted] = [await listBy(issuer, { at: T0 + 100, set: true, purpose: "suspension" }), await listBy(underDidKey, { at: T0 + 200, purpose: "suspension" })];
    expect(await stateOf([suspended, lifted], "suspension")).toEqual(["not-revoked", T0 + 200]);
  });

  it("a list that does not read, or is for another purpose, or stands under another address, decides nothing", async () => {
    const bad = { ...(await read(older)), ok: false, issuedAtUnix: T0 + 900 };
    const elsewhere = { ...(await read(older)), id: "https://host.example/status/2", issuedAtUnix: T0 + 900 };
    const suspension = await listBy(issuer, { at: T0 + 900, purpose: "suspension" });
    expect(await stateOf([older, bad, elsewhere, suspension, newer])).toEqual(["revoked", T0 + 200]);
    expect((await stateOf([bad, elsewhere, suspension]))[0]).toBe("unknown");
  });
});

describe("a withdrawal's window: judged by the earliest of the issuer's lists that shows it", () => {
  /** The words on a record signed at `T0`, whose issuer may withdraw it for an hour. */
  const said = async (lists: readonly DsseEnvelope[]): Promise<string> => {
    const v = checkStatus(entryOf("withdrawal"), await Promise.all(lists.map((l) => read(l))), { nowSec: NOW, recordSignedAtUnix: T0, withdrawalWindowSec: 3600 });
    expect(v.state).toBe("withdrawn");
    return v.text;
  };
  const withdrawalAt = (at: number, by = issuer, set = true, validUntilUnix?: number): Promise<DsseEnvelope> => listBy(by, { at, set, purpose: "withdrawal", ...(validUntilUnix === undefined ? {} : { validUntilUnix }) });

  it("an earlier list showed it in time, and the newest says it still: inside the window, by the earlier one's time, first or last", async () => {
    const [early, late] = [await withdrawalAt(T0 + 600), await withdrawalAt(T0 + 9000)];
    for (const lists of [[early, late], [late, early]]) {
      const text = await said(lists);
      expect(text).toStartWith("withdrawn as of 2023-11-15T00:43:20Z");
      expect(text).toEndWith(" — inside the withdrawal window, first shown by the list of 2023-11-14T22:23:20Z");
    }
  });

  it("an earlier list that has run out was still made in its time", async () => {
    expect(await said([await withdrawalAt(T0 + 600, issuer, true, T0 + 700), await withdrawalAt(T0 + 9000)])).toContain("inside the withdrawal window, first shown by");
  });

  it("the newest alone in time, or none in time: in today's words", async () => {
    expect(await said([await withdrawalAt(T0 + 600)])).toEndWith(" — inside the withdrawal window");
    expect(await said([await withdrawalAt(T0 + 9000)])).toContain("dated after the withdrawal window closed");
    expect(await said([await withdrawalAt(T0 + 8000), await withdrawalAt(T0 + 9000)])).toContain("dated after the withdrawal window closed");
    // An earlier list on which the record still stood shows no withdrawal.
    expect(await said([await withdrawalAt(T0 + 600, issuer, false), await withdrawalAt(T0 + 9000)])).toContain("dated after the withdrawal window closed");
  });
});

describe("two issuers' lists under one address: the more careful reading stands", () => {
  it("a list of the holder's own, dated later, lifts no withdrawal, first or last", async () => {
    const own = await listBy(holder, { at: NOW, set: false });
    expect(await stateOf([newer, own])).toEqual(["revoked", T0 + 200]);
    expect(await stateOf([own, newer])).toEqual(["revoked", T0 + 200]);
  });

  it("nor does it make a list that has run out read as standing", async () => {
    const ended = await listBy(issuer, { at: T0 + 300, set: true, validUntilUnix: T0 + 400 });
    const own = await listBy(holder, { at: NOW, set: false });
    expect(await stateOf([own, ended])).toEqual(["unknown", T0 + 300]);
  });

  it("where both say the same, the older time is said", async () => {
    const own = await listBy(holder, { at: NOW, set: false });
    expect(await stateOf([own, older])).toEqual(["not-revoked", T0 + 100]);
    expect(await stateOf([older, own])).toEqual(["not-revoked", T0 + 100]);
  });
});

describe("a whole export", () => {
  /** An export of one receipt its host can withdraw, with these lists. */
  async function exportWith(statusLists: readonly DsseEnvelope[]): Promise<HolderExport> {
    const guest = await party();
    const alone = await recordBy(issuer, { credentialStatus: entryOf("revocation") });
    const request = await requestBy(issuer, alone);
    const value = bundleOf(await alsoSignedBy(alone, guest), request, [await acceptanceBy(guest, request)]);
    return {
      formatVersion: HOLDER_EXPORT_FORMAT,
      exportedAtUnix: T0 + 500,
      records: [{ manifest: await manifestFor(value), artifact: { kind: "countersign-bundle", value } }],
      keySuccession: [],
      trustLists: [],
      statusLists,
      revocations: [],
      heldKeys: [],
      encryptedKeyBackup: null,
    };
  }

  it("that holds an older and a newer list: the record is withdrawn, whichever comes first", async () => {
    for (const lists of [[older, newer], [newer, older]]) {
      const r = await verifyHolderExport(await exportWith(lists), { nowSec: NOW });
      expect(r.reasons).toEqual([]);
      expect([r.records[0]!.status.state, r.records[0]!.status.asOfUnix]).toEqual(["revoked", T0 + 200]);
    }
  });

  it("that holds the older, and the newer just fetched: the fetched one decides, and the words say so", async () => {
    const r = await verifyHolderExport(await exportWith([older]), { nowSec: NOW, fetchedStatusLists: [newer] });
    const { state, source, text } = r.records[0]!.status;
    expect([state, source]).toEqual(["revoked", "fetched"]);
    expect(text).toContain("fetched from the issuer");
  });

  it("that holds the newer, and an older one just fetched from a slow copy: the newer decides", async () => {
    const r = await verifyHolderExport(await exportWith([newer]), { nowSec: NOW, fetchedStatusLists: [older] });
    expect([r.records[0]!.status.state, r.records[0]!.status.source]).toEqual(["revoked", "carried"]);
  });

  it("whose newer list this machine had no memory to unpack: the older one does not answer in its place", async () => {
    // How zlib says it of itself, in Node and in Bun (`zlib.codes[-4]`). No packed bytes make it say so.
    const error = Object.assign(new Error("Zlib error"), { errno: -4, code: "Z_MEM_ERROR" });
    const file = await exportWith([older, newer]);
    const zlib = await import("node:zlib");
    const here = globalThis as { DecompressionStream?: unknown };
    const stream = here.DecompressionStream;
    delete here.DecompressionStream; // so that zlib is asked on every runtime
    setZlibProvider(async () => ({
      gzipSync: (bytes) => zlib.gzipSync(bytes),
      gunzipSync: (bytes, opts) => {
        const bits = zlib.gunzipSync(bytes, opts);
        if (bits.some((b) => b !== 0)) throw error; // the list that withdraws
        return bits;
      },
    }));
    try {
      const said = await verifyHolderExport(file, { nowSec: NOW }).then((r) => r.records[0]!.status.state, (e: unknown) => (e === error ? "the runtime's own error" : String(e)));
      expect(said).toBe("the runtime's own error");
    } finally {
      setZlibProvider(() => import("node:zlib"));
      if (stream !== undefined) here.DecompressionStream = stream;
    }
  });
});

describe("a record with no list of its own", () => {
  it("is as before", async () => {
    const w = await accepted();
    const file: HolderExport = { formatVersion: HOLDER_EXPORT_FORMAT, exportedAtUnix: T0 + 500, records: [{ manifest: await manifestFor(w.bundle), artifact: { kind: "countersign-bundle", value: w.bundle } }], keySuccession: [], trustLists: [], statusLists: [older, newer], revocations: [], heldKeys: [], encryptedKeyBackup: null };
    expect((await verifyHolderExport(file, { nowSec: NOW })).records[0]!.status.state).toBe("no-status-entry");
  });
});

describe("a list dated ahead of the reader's clock (KS-B3)", () => {
  const DAY = 86_400;
  const at = async (nowSec: number | undefined, lists: readonly DsseEnvelope[], purpose: StatusPurpose = "revocation"): Promise<[string, number | null]> => {
    const v = checkStatus(entryOf(purpose), await Promise.all(lists.map((l) => read(l))), nowSec === undefined ? {} : { nowSec });
    return [v.state, v.asOfUnix];
  };

  it("lifts no withdrawal the same issuer has made since, first or last; alone, it says what it said", async () => {
    const ahead = await listBy(issuer, { at: NOW + 365 * DAY });
    expect((await stateOf([ahead]))[0]).toBe("not-revoked");
    expect((await stateOf([ahead, newer]))[0]).toBe("revoked");
    expect((await stateOf([newer, ahead]))[0]).toBe("revoked");
  });

  it("nothing it withdraws is dropped: it is read beside the newest of the others", async () => {
    const ahead = await listBy(issuer, { at: NOW + 365 * DAY, set: true });
    expect(await stateOf([ahead])).toEqual(["revoked", NOW + 365 * DAY]);
    expect(await stateOf([older, ahead])).toEqual(["revoked", NOW + 365 * DAY]);
    expect(await stateOf([ahead, older])).toEqual(["revoked", NOW + 365 * DAY]);
  });

  it("ahead is further than clocks differ: at the allowance the newest decides, and a second past it does not", async () => {
    expect(CLOCK_SKEW_SEC).toBe(300);
    const suspended = await listBy(issuer, { at: NOW - DAY, set: true, purpose: "suspension" });
    const lifted = await listBy(issuer, { at: NOW + CLOCK_SKEW_SEC, purpose: "suspension" });
    for (const lists of [[suspended, lifted], [lifted, suspended]]) {
      expect(await at(NOW, lists, "suspension")).toEqual(["not-revoked", NOW + CLOCK_SKEW_SEC]);
      expect(await at(NOW - 1, lists, "suspension")).toEqual(["suspended", NOW - DAY]);
    }
  });

  it("a reader whose own clock is a day behind hears each withdrawal at once, and that one was lifted a day late", async () => {
    const [first, then] = [await listBy(issuer, { at: NOW - DAY, purpose: "suspension" }), await listBy(issuer, { at: NOW - 60, set: true, purpose: "suspension" })];
    expect(await at(NOW - DAY, [first, then], "suspension")).toEqual(["suspended", NOW - 60]);
    const lifted = await listBy(issuer, { at: NOW, purpose: "suspension" });
    expect(await at(NOW - DAY, [first, then, lifted], "suspension")).toEqual(["suspended", NOW - 60]);
    expect(await at(NOW, [first, then, lifted], "suspension")).toEqual(["not-revoked", NOW]);
    const [stays, goes] = [await listBy(issuer, { at: NOW - 2 * DAY, set: true, purpose: "suspension" }), lifted];
    expect(await at(NOW - DAY, [stays, goes], "suspension")).toEqual(["suspended", NOW - 2 * DAY]);
    expect(await at(NOW, [stays, goes], "suspension")).toEqual(["not-revoked", NOW]);
  });

  // Found by KS-B3's fresh read. Of two lists dated ahead the later one decided, and a reader whose clock is more than the
  // allowance behind has the list its issuer made this minute among them: so one dated a year ahead lifted what it withdrew.
  it("lifts no withdrawal that is itself ahead of a slow clock, first or last", async () => {
    const [far, made] = [await listBy(issuer, { at: NOW + 365 * DAY }), await listBy(issuer, { at: NOW - 60, set: true })];
    for (const behind of [0, 60 + CLOCK_SKEW_SEC, 61 + CLOCK_SKEW_SEC, DAY]) {
      expect(await at(NOW - behind, [far, made])).toEqual(["revoked", NOW - 60]);
      expect(await at(NOW - behind, [made, far])).toEqual(["revoked", NOW - 60]);
    }
  });

  it("of those dated ahead none is known to be the later: what one withdraws stands until its day has come, and then the newest decides", async () => {
    const [suspended, lifted] = [await listBy(issuer, { at: NOW + DAY, set: true, purpose: "suspension" }), await listBy(issuer, { at: NOW + 2 * DAY, purpose: "suspension" })];
    for (const lists of [[suspended, lifted], [lifted, suspended]]) {
      expect(await stateOf(lists, "suspension")).toEqual(["suspended", NOW + DAY]);
      expect(await at(NOW + 2 * DAY - CLOCK_SKEW_SEC - 1, lists, "suspension")).toEqual(["suspended", NOW + DAY]);
      expect(await at(NOW + 2 * DAY - CLOCK_SKEW_SEC, lists, "suspension")).toEqual(["not-revoked", NOW + 2 * DAY]);
    }
  });

  it("`maxAgeSec` ends the reading of a list whose day is long past, also where one dated ahead stands beside it", async () => {
    const ahead = await listBy(issuer, { at: NOW + 365 * DAY });
    const reports = await Promise.all([older, ahead].map((l) => read(l)));
    expect(checkStatus(entryOf("revocation"), reports, { nowSec: NOW, maxAgeSec: 3600 }).state).toBe("unknown");
  });

  it("where the caller gives no clock, no list is ahead of it: the newest decides", async () => {
    const ahead = await listBy(issuer, { at: NOW + 365 * DAY });
    expect(await at(undefined, [newer, ahead])).toEqual(["not-revoked", NOW + 365 * DAY]);
  });
});

describe("a newer list that says nothing (KS-B3)", () => {
  /** One the issuer signed under this address that does not unpack. */
  const unreadable = async (by: Party, at: number, purpose: StatusPurpose = "revocation"): Promise<StatusListReport> => {
    const r = await read(
      await signEnvelope({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: LIST, issuer: by.name, statusPurpose: purpose, encodedList: "uAAAA", issuedAtUnix: at, validUntilUnix: null }, DST_STATUS_LIST, by.dsse),
    );
    expect([r.ok, r.reason, r.issuedAtUnix]).toEqual([false, "STATUS_LIST_UNDECODABLE", at]);
    return r;
  };
  const tooSmall = async (at: number): Promise<StatusListReport> => {
    const r = await read(
      await signEnvelope({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: LIST, issuer: issuer.name, statusPurpose: "revocation", encodedList: await encodeStatusList(new Uint8Array(16)), issuedAtUnix: at, validUntilUnix: null }, DST_STATUS_LIST, issuer.dsse),
    );
    expect([r.ok, r.reason]).toEqual([false, "STATUS_LIST_TOO_SMALL"]);
    return r;
  };

  it("that does not unpack: the older one's withdrawal stands, and its *not revoked* does not, first or last", async () => {
    for (const silent of [await unreadable(issuer, T0 + 300), await tooSmall(T0 + 300)]) {
      for (const [lists, said] of [[[older, silent], ["unknown", T0 + 300]], [[newer, silent], ["revoked", T0 + 200]], [[older, newer, silent], ["revoked", T0 + 200]]] as const) {
        expect(await stateOf(lists)).toEqual([...said]);
        expect(await stateOf([...lists].reverse())).toEqual([...said]);
      }
      expect(await stateOf([silent])).toEqual(["unknown", T0 + 300]);
    }
  });

  it("that is past its own validity: the same rule", async () => {
    const ended = await listBy(issuer, { at: T0 + 300, validUntilUnix: T0 + 400 });
    for (const lists of [[newer, ended], [ended, newer]]) expect(await stateOf(lists)).toEqual(["revoked", T0 + 200]);
    for (const lists of [[older, ended], [ended, older]]) expect(await stateOf(lists)).toEqual(["unknown", T0 + 300]);
  });

  it("that does not reach the record's place: the same rule", async () => {
    const far = STATUS_LIST_MIN_ENTRIES + 7;
    const long = createStatusBitstring(STATUS_LIST_MIN_ENTRIES * 2);
    setStatusBit(long, far, true);
    const withdrawn = await signStatusList({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: LIST, issuer: issuer.name, statusPurpose: "revocation", encodedList: await encodeStatusList(long), issuedAtUnix: T0 + 50, validUntilUnix: null }, issuer.dsse);
    const v = checkStatus(entryOf("revocation", far), [await read(older), await read(withdrawn)], { nowSec: NOW });
    expect([v.state, v.asOfUnix]).toEqual(["revoked", T0 + 50]);
  });

  it("the newest that says something decides over those before it: what it lifted is not brought back", async () => {
    const [suspended, lifted] = [await listBy(issuer, { at: T0 + 100, set: true, purpose: "suspension" }), await listBy(issuer, { at: T0 + 200, purpose: "suspension" })];
    const silent = await unreadable(issuer, T0 + 300, "suspension");
    expect(await stateOf([suspended, lifted, silent], "suspension")).toEqual(["unknown", T0 + 300]);
    expect(await stateOf([silent, lifted, suspended], "suspension")).toEqual(["unknown", T0 + 300]);
    // And one that came after what cannot be read decides alone.
    const since = await listBy(issuer, { at: T0 + 400, purpose: "suspension" });
    expect(await stateOf([suspended, silent, since], "suspension")).toEqual(["not-revoked", T0 + 400]);
  });

  it("of one second, one that reads and one that does not: what it withdraws stands, and *not revoked* does not", async () => {
    const silent = await unreadable(issuer, T0 + 200);
    const same = await listBy(issuer, { at: T0 + 200 });
    expect(await stateOf([same, silent])).toEqual(["unknown", T0 + 200]);
    expect(await stateOf([silent, newer])).toEqual(["revoked", T0 + 200]);
  });

  it("that is ahead of a slow clock: one dated a year ahead does not say *not revoked* in its place, first or last", async () => {
    const [far, silent] = [await read(await listBy(issuer, { at: NOW + 365 * 86_400 })), await unreadable(issuer, NOW - 60)];
    for (const lists of [[far, silent], [silent, far]]) {
      const v = checkStatus(entryOf("revocation"), lists, { nowSec: NOW - 86_400 });
      expect([v.state, v.asOfUnix]).toEqual(["unknown", NOW - 60]);
    }
  });

  it("an older one that has ended too decides nothing by itself, and so nothing beside it", async () => {
    const endedToo = await listBy(issuer, { at: T0 + 200, set: true, validUntilUnix: T0 + 250 });
    expect(await stateOf([endedToo, await unreadable(issuer, T0 + 300)])).toEqual(["unknown", T0 + 300]);
  });

  it("the words name the list they rest on, and the newer one", async () => {
    const [clear, set, silent] = [await read(older), await read(newer), await unreadable(issuer, T0 + 300)];
    expect(checkStatus(entryOf("revocation"), [clear, silent], { nowSec: NOW }).text).toBe("status unknown — the list its issuer made at 2023-11-14T22:18:20Z cannot be read");
    expect(checkStatus(entryOf("revocation"), [set, silent], { nowSec: NOW }).text).toBe(
      "revoked as of 2023-11-14T22:16:40Z (carried with the record, nothing fetched) — another list of its issuer's, of 2023-11-14T22:18:20Z, says nothing of it",
    );
  });

  it("a list whose signature is not its issuer's says nothing for that issuer, whatever is wrong with it", async () => {
    const forged = await unreadable(holder, T0 + 300).then((r) => ({ ...r, issuer: issuer.name, reason: "STATUS_LIST_SIGNATURE_INVALID" as const }));
    expect(await stateOf([older, forged])).toEqual(["not-revoked", T0 + 100]);
    expect(await stateOf([newer, forged])).toEqual(["revoked", T0 + 200]);
  });
});
