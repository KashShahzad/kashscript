/**
 * KS-B3: what a reader is told of a withdrawal that is none, and of one whose time does not read.
 *
 * What stood in a withdrawal's place and was no object was reported as presented, with no fault: a file could show one
 * that nobody checked, and still pass. A withdrawal its requester signed with no number for its time had no effect, and
 * nothing said so; kept as a record, it was even said to be dated after the signing.
 */

import { beforeAll, describe, expect, it } from "bun:test";
import { verifyCountersignBundle, type CountersignBundle } from "../src/countersign";
import { accepted, heldAs, T0, withdrawalBy } from "./helpers/acceptances";

const NOT_VERIFIED = "a withdrawal was presented but does not verify against this request";
const NO_TIME = "the withdrawal presented says no time that reads, so nothing shows whether it came before a signing";
const AFTER = "a withdrawal of the request was presented, dated after the signing — it does not withdraw this record";

let w: Awaited<ReturnType<typeof accepted>>;
beforeAll(async () => {
  w = await accepted();
});
const withdrawnBy = (withdrawal: unknown): CountersignBundle => ({ ...w.bundle, withdrawal }) as CountersignBundle;

describe("a withdrawal presented beside a bundle", () => {
  it("that is no object does not verify, and the bundle says so: its acceptance stands as it was", async () => {
    const good = await withdrawalBy(w.host, w.request, T0 + 90);
    for (const what of ["withdrawn", "", 7, 0, true, false, [], [good]]) {
      const r = await verifyCountersignBundle(withdrawnBy(what));
      expect([what, r.ok, r.reasons, r.withdrawalPresented, r.withdrawalSignatureOk, r.withdrawnBeforeSigning]).toEqual([what, false, ["WITHDRAWAL_SIGNATURE_INVALID"], true, false, false]);
      expect([what, r.notes.includes(NOT_VERIFIED), r.acceptances.map((a) => a.ok)]).toEqual([what, true, [true]]);
      expect([what, (await heldAs(withdrawnBy(what))).ok]).toEqual([what, false]);
    }
  });

  it("that is none is not presented, as before", async () => {
    for (const none of [null, undefined]) {
      const r = await verifyCountersignBundle(withdrawnBy(none));
      expect([none, r.ok, r.withdrawalPresented, r.withdrawalSignatureOk]).toEqual([none, true, false, null]);
    }
    const { withdrawal: _none, ...without } = w.bundle;
    expect((await verifyCountersignBundle(without as CountersignBundle)).withdrawalPresented).toBe(false);
  });

  it("signed, with no number for its time: it has no effect, and it is said that its time does not read, and never that it came after", async () => {
    for (const time of [String(T0 + 30), null, [T0 + 30], {}, undefined]) {
      const bundle = withdrawnBy(await withdrawalBy(w.host, w.request, time as never));
      const r = await verifyCountersignBundle(bundle);
      expect([time, r.ok, r.withdrawalPresented, r.withdrawalSignatureOk, r.withdrawnBeforeSigning]).toEqual([time, true, true, true, false]);
      expect([time, r.notes.includes(NO_TIME)]).toEqual([time, true]);
      const held = await heldAs(bundle);
      expect([time, held.ok, held.notes.includes(NO_TIME), held.notes.includes(AFTER)]).toEqual([time, true, true, false]);
    }
  });

  it("signed, with a time: before the signing it withdraws, after it does not, and each is said as before", async () => {
    const before = await verifyCountersignBundle(withdrawnBy(await withdrawalBy(w.host, w.request, T0 + 30)));
    expect([before.reason, before.notes.includes(NO_TIME)]).toEqual(["WITHDRAWN_BEFORE_SIGNING", false]);
    const after = withdrawnBy(await withdrawalBy(w.host, w.request, T0 + 90));
    const [r, held] = [await verifyCountersignBundle(after), await heldAs(after)];
    expect([r.ok, r.notes.includes(NO_TIME), held.ok, held.notes.includes(AFTER)]).toEqual([true, false, true, true]);
  });
});
