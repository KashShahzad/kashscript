/**
 * KS-B2: a request's window is two times, each a number.
 *
 * The check compared whatever stood there. A window written as text was read as if it were the numbers it spells, and
 * the ceiling of KS-Q4 (no approval link is open longer than 90 days) looked at numbers alone. So a link could stay open
 * for as long as its maker liked, and an acceptance under it checked.
 */

import { beforeAll, describe, expect, it } from "bun:test";
import { COUNTERSIGN_MAX_TTL_SECONDS, verifyCountersignBundle } from "../src/countersign";
import { accepted, acceptanceBy, bundleOf, HOUR, requestBy, T0 } from "./helpers/acceptances";

let w: Awaited<ReturnType<typeof accepted>>;
beforeAll(async () => {
  w = await accepted();
});

/** The verdict on the guest's acceptance, signed long after the request, where the request states this window. */
async function under(window: Readonly<Record<string, unknown>>, signedAtUnix = T0 + 60) {
  const request = await requestBy(w.host, w.alone, window as never);
  const r = await verifyCountersignBundle(bundleOf(w.record, request, [await acceptanceBy(w.guest, request, { signedAtUnix })]));
  return [r.ok, r.reason, r.acceptances[0]?.inWindow];
}

describe("the window of a request", () => {
  it("is held to its ceiling and to its two ends, as before", async () => {
    expect(await under({})).toEqual([true, null, true]);
    expect(await under({ expiresAtUnix: T0 + COUNTERSIGN_MAX_TTL_SECONDS })).toEqual([true, null, true]);
    expect(await under({ expiresAtUnix: T0 + COUNTERSIGN_MAX_TTL_SECONDS + 1 })).toEqual([false, "REQUEST_WINDOW_TOO_LONG", true]);
    expect(await under({ expiresAtUnix: T0 + 59 })).toEqual([false, "SIGNED_OUTSIDE_WINDOW", false]);
    expect(await under({ issuedAtUnix: T0 + 61 })).toEqual([false, "SIGNED_OUTSIDE_WINDOW", false]);
  });

  it("is no window where an end is written as anything but a number: nothing was signed inside it", async () => {
    const seen: Record<string, unknown> = {};
    const years = T0 + 20 * COUNTERSIGN_MAX_TTL_SECONDS;
    const windows = {
      "its end as text, years on": { expiresAtUnix: String(years) },
      "both as text": { issuedAtUnix: String(T0), expiresAtUnix: String(years) },
      "no beginning": { issuedAtUnix: null },
      "its beginning empty": { issuedAtUnix: "" },
      "its beginning a list": { issuedAtUnix: [] },
      "its end a list of one": { expiresAtUnix: [years] },
    };
    for (const [name, window] of Object.entries(windows)) seen[name] = await under(window, "expiresAtUnix" in window ? years - 60 : T0 + 60);
    expect(seen).toEqual(Object.fromEntries(Object.keys(windows).map((name) => [name, [false, "SIGNED_OUTSIDE_WINDOW", false]])));
  });

  it("is no window either where its ends are numbers no clock reaches: nothing was signed inside it (KS-B3)", async () => {
    // The last second a date can hold is a time like any other; the next is none.
    const last = 8_640_000_000_000;
    expect(await under({ issuedAtUnix: last - HOUR, expiresAtUnix: last }, last)).toEqual([true, null, true]);
    for (const far of [last + 1, 1e300, -last - 1, -1e300]) {
      expect([far, ...(await under({ issuedAtUnix: far, expiresAtUnix: far }, far))]).toEqual([far, false, "SIGNED_OUTSIDE_WINDOW", false]);
    }
  });
});
