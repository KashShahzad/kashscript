/**
 * day.test.ts — WS-10, 3 of 3: a day is that zone's day, signed as the moment it ends there, and read back in the zone it
 * ends a day in (the workspace plan's §13).
 */
import { describe, expect, test } from "bun:test";

import { dayEndsAt, dayNoonAt, dayOf, dayStartsAt, endsADayIn, isDay, isDayEnd, readDay, zoneAt, zoneKnown, zoneNow } from "../src/day.ts";

const ZONES = ["Asia/Karachi", "Asia/Kathmandu", "Asia/Kolkata", "Pacific/Chatham", "Europe/London", "America/Los_Angeles", "Pacific/Kiritimati", "Pacific/Pago_Pago", "UTC"];
const next = (day: string): string => new Date(Date.parse(`${day}T00:00:00.000Z`) + 86_400_000).toISOString().slice(0, 10);

describe("the moment a day ends where the business is", () => {
  test("28 February ends in Pakistan at 18:59:59.999 UTC; the end of UTC's 28 February is 1 March there", () => {
    expect(dayEndsAt("2027-02-28", "Asia/Karachi")).toBe("2027-02-28T18:59:59.999Z");
    expect(dayOf("2027-02-28T23:59:59.999Z", "Asia/Karachi")).toBe("2027-03-01");
  });

  test("in every zone, on an ordinary day and on the days clocks change, it is the day's last millisecond there, of a minute 14, 29, 44 or 59", () => {
    for (const zone of ZONES) {
      for (const day of ["2027-02-28", "2027-03-28", "2027-04-04", "2027-10-31", "2027-11-07", "2028-02-29"]) {
        const end = dayEndsAt(day, zone);
        expect([zone, day, dayOf(end, zone), dayOf(Date.parse(end) + 1, zone)]).toEqual([zone, day, day, next(day)]);
        expect([zone, day, isDayEnd(end), endsADayIn(end, zone)]).toEqual([zone, day, true, true]);
        expect(dayOf(dayStartsAt(day, zone), zone)).toBe(day);
        expect(dayOf(Date.parse(dayStartsAt(day, zone)) - 1, zone)).not.toBe(day);
        expect(dayOf(dayNoonAt(day, zone), zone)).toBe(day);
      }
    }
  });

  test("the ledger's check is the shape alone: an instant to the millisecond, at the last millisecond of a quarter hour's last minute", () => {
    expect(isDayEnd("2027-02-28T18:59:59.999Z")).toBe(true);
    expect(isDayEnd("2027-02-28T18:14:59.999Z")).toBe(true);
    for (const v of ["2027-02-28T18:59:58.999Z", "2027-02-28T18:58:59.999Z", "2027-02-28T19:00:00.000Z", "2027-02-28T18:59:59.998Z", "2027-02-28T18:59:59Z", "2027-02-28T18:59:59.999+00:00", "2027-02-28", "2027-02-30T18:59:59.999Z"]) expect([v, isDayEnd(v)]).toEqual([v, false]);
    expect(isDay("2028-02-29")).toBe(true);
    expect(isDay("2027-02-29")).toBe(false);
    expect(() => dayEndsAt("28 February", "Asia/Karachi")).toThrow("DAY_SHAPE");
  });
});

describe("a day read back as the ledger reads it", () => {
  const karachi = { zone: "Asia/Karachi", from: "2026-12-01T00:00:00.000Z" };
  const tokyo = { zone: "Asia/Tokyo", from: "2027-01-15T00:00:00.000Z" };

  test("in the zone it ends a day in, the latest first: a later change of zone never moves it", () => {
    const signed = dayEndsAt("2027-02-28", "Asia/Karachi");
    expect(readDay(signed, [karachi])).toBe("2027-02-28");
    expect(readDay(signed, [karachi, tokyo])).toBe("2027-02-28");
    expect(dayOf(signed, "Asia/Tokyo")).toBe("2027-03-01");
    expect(readDay(dayEndsAt("2027-02-28", "Asia/Tokyo"), [karachi, tokyo])).toBe("2027-02-28");
  });

  test("a day signed before any zone was set is UTC's; one that ends a day in no zone of the history reads in the zone in force now", () => {
    expect(readDay("2027-02-28T23:59:59.999Z", [karachi])).toBe("2027-02-28");
    expect(readDay("2027-02-28T21:00:00.000Z", [karachi])).toBe("2027-03-01");
    expect(readDay("2027-02-28T18:59:59.999Z", [{ zone: "Not/AZone", from: karachi.from }])).toBe("2027-02-28");
  });

  test("the zone in force at a moment, and now", () => {
    expect(zoneAt([], "2027-01-01T00:00:00.000Z")).toBe("UTC");
    expect(zoneAt([karachi, tokyo], "2027-01-01T00:00:00.000Z")).toBe("Asia/Karachi");
    expect(zoneAt([karachi, tokyo], "2027-02-01T00:00:00.000Z")).toBe("Asia/Tokyo");
    expect(zoneNow([karachi, tokyo])).toBe("Asia/Tokyo");
    expect(zoneNow([])).toBe("UTC");
    expect(zoneKnown("Asia/Karachi")).toBe(true);
    expect(zoneKnown("Not/AZone")).toBe(false);
  });

  test("a runtime with no memory for a zone says so in its own error, never that there is no such zone", () => {
    const real = Intl.DateTimeFormat;
    const noRoom = new RangeError("Out of memory");
    Intl.DateTimeFormat = function (): never {
      throw noRoom;
    } as unknown as typeof Intl.DateTimeFormat;
    const said: unknown[] = [];
    try {
      for (const ask of [() => zoneKnown("Asia/Tashkent"), () => readDay("2027-02-28T18:59:59.999Z", [{ zone: "Asia/Tashkent", from: karachi.from }])]) {
        try {
          said.push(ask());
        } catch (err) {
          said.push(err === noRoom ? "its own error" : err);
        }
      }
    } finally {
      Intl.DateTimeFormat = real;
    }
    expect(said).toEqual(["its own error", "its own error"]);
    expect(zoneKnown("Asia/Tashkent")).toBe(true);
  });

  test("a zone no runtime knows is not known whatever its name says, and a day is read past it", () => {
    for (const zone of ["out of memory", "Asia/Out of memory", "cannot allocate", "allocation failed"]) {
      expect([zone, zoneKnown(zone)]).toEqual([zone, false]);
      expect([zone, readDay("2027-02-28T18:59:59.999Z", [karachi, { zone, from: tokyo.from }])]).toEqual([zone, "2027-02-28"]);
    }
  });
});
