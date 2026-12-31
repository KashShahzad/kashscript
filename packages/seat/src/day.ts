/**
 * Days in the business's time zone (WS-10, 3 of 3; the workspace plan's §13).
 *
 * A `day` is signed as the moment it ends where the business is: the last millisecond before the next midnight in the
 * zone in force. Every zone in use is a whole number of quarter hours from UTC, within fourteen hours either way, so that
 * moment is always the last millisecond of a minute 14, 29, 44 or 59. That shape is all a ledger checks on replay
 * (`isDayEnd`): it never asks a time-zone database, whose rules change, so a ledger replays the same anywhere. Whether a
 * day ends in the zone in force is asked only by the host admitting it.
 *
 * A signed day is read back in whichever zone of the ledger's history it ends a day in, the latest first (`readDay`), so a
 * later change of zone never moves a day already signed. The history starts at UTC, the zone before any is set.
 */

import { rethrowIfOutOfRoom } from "@kashscript/identity-core";

/** Defined false by a host's release (BUD-1's D; OS-11t): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** One setting of the business's time zone, and from when it holds. */
export interface ZoneSetting {
  readonly zone: string;
  readonly from: string;
}

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
const INSTANT_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const formats = new Map<string, Intl.DateTimeFormat>();
function format(zone: string): Intl.DateTimeFormat {
  let f = formats.get(zone);
  if (f === undefined) {
    f = new Intl.DateTimeFormat("en-US", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit", hourCycle: "h23" });
    formats.set(zone, f);
  }
  return f;
}

/** Whether this runtime knows a zone by that name. */
export function zoneKnown(zone: string): boolean {
  try {
    format(zone);
    return true;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return false;
  }
}

/** Whether a string names a calendar day, as `YYYY-MM-DD`. */
export function isDay(day: string): boolean {
  const m = DAY.exec(day);
  if (m === null) return false;
  return new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))).toISOString().slice(0, 10) === day;
}

function utcMidnight(day: string): number {
  if (!isDay(day)) throw new Error((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`DAY_SHAPE: "${day}" is not a day, as 2027-02-28.`) : "DAY_SHAPE:");
  return Date.parse(`${day}T00:00:00.000Z`);
}

/** The calendar day an instant falls on in a zone, as `YYYY-MM-DD`. */
export function dayOf(instant: string | number, zone: string): string {
  const parts = format(zone).formatToParts(new Date(instant));
  const part = (type: string): string => parts.find((p) => p.type === type)!.value;
  return `${part("year")}-${part("month")}-${part("day")}`;
}

/** The moment a day ends in a zone: the last millisecond before the next midnight there, as an ISO instant. */
export function dayEndsAt(day: string, zone: string): string {
  const base = utcMidnight(day);
  // Within fourteen hours of UTC either way, a day ends between ten hours and a day and a half after UTC's midnight: so
  // nine hours after it is never past the day there, and thirty-seven always is. The first millisecond past it is found
  // between them.
  let lo = base + 9 * HOUR_MS;
  let hi = base + 37 * HOUR_MS;
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (dayOf(mid, zone) > day) hi = mid;
    else lo = mid;
  }
  return new Date(lo).toISOString();
}

/** The moment a day starts in a zone: the millisecond after the day before it ends. */
export function dayStartsAt(day: string, zone: string): string {
  const before = new Date(utcMidnight(day) - DAY_MS).toISOString().slice(0, 10);
  return new Date(Date.parse(dayEndsAt(before, zone)) + 1).toISOString();
}

/** Noon of a day in a zone: a time offered from a starting date, so that it falls on that date there. */
export function dayNoonAt(day: string, zone: string): string {
  return new Date(Date.parse(dayStartsAt(day, zone)) + 12 * HOUR_MS).toISOString();
}

/**
 * Whether an instant has the shape of a day's end in some zone a whole number of quarter hours from UTC: the last
 * millisecond of a minute 14, 29, 44 or 59, written as an ISO instant to the millisecond. The ledger's check (§13).
 */
export function isDayEnd(v: string): boolean {
  if (!INSTANT_MS.test(v)) return false;
  const t = Date.parse(v);
  if (!Number.isFinite(t) || new Date(t).toISOString() !== v) return false;
  const d = new Date(t);
  return d.getUTCMilliseconds() === 999 && d.getUTCSeconds() === 59 && d.getUTCMinutes() % 15 === 14;
}

/** Whether a signed day ends a day in this zone. The host's check when it admits one (`DAY_NOT_IN_ZONE`). */
export function endsADayIn(v: string, zone: string): boolean {
  return isDayEnd(v) && dayEndsAt(dayOf(v, zone), zone) === v;
}

/** The zone in force at an instant, from a ledger's history of its settings: UTC before any. */
export function zoneAt(zones: readonly ZoneSetting[], at: string | number): string {
  const t = typeof at === "number" ? at : Date.parse(at);
  let zone = "UTC";
  for (const z of zones) if (Date.parse(z.from) <= t) zone = z.zone;
  return zone;
}

/** The zone in force now: the last one set, or UTC. */
export function zoneNow(zones: readonly ZoneSetting[]): string {
  return zones.length === 0 ? "UTC" : zones[zones.length - 1]!.zone;
}

/**
 * The day a signed `day` names, as `YYYY-MM-DD`: read in whichever zone of the ledger's history it ends a day in, the
 * latest first, then UTC. A later change of zone never moves a day signed before it. One that ends a day in none of them
 * (its zone's rules changed since) is read in the zone in force now.
 */
export function readDay(v: string, zones: readonly ZoneSetting[]): string {
  const tried = new Set<string>();
  for (const zone of [...zones.map((z) => z.zone)].reverse().concat("UTC")) {
    if (tried.has(zone) || !zoneKnown(zone)) continue;
    tried.add(zone);
    if (endsADayIn(v, zone)) return dayOf(v, zone);
  }
  const now = zoneNow(zones);
  return dayOf(v, zoneKnown(now) ? now : "UTC");
}
