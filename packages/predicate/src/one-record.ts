/**
 * One record, one receipt, however many copies of it are shown (KS-A1e; ADR-0050's note of 2026-12-24; not exported).
 *
 * A person's copies of one record are made so that nobody can tell they are of one. So two SD-JWT receipts of one type
 * may be one record, and an attestation's copy may be of the countersigned record beside it. What tells two apart is the
 * record id a rule's query reads; an artifact's own is the hash an attestation's copy names it by. A yes never rests on
 * two receipts that are not told apart so.
 *
 * Only what the rule reads is looked at, never what else a token shows: a person's own device holds every disclosure, so
 * the checklist would otherwise say yes where the desk cannot.
 */

import { ATTESTATION_VCT } from "@kashscript/attest/attestation";
import { SD_JWT_FORMAT } from "./constants";
import type { MatchedReceipt, Met } from "./criteria";

type Receipts = readonly MatchedReceipt[];

/** How many readings of one condition are tried before a person decides. */
const MOST_READINGS = 1_024;

/** Receipts of one `group` may be one record. `record` is the one it is of, or null where the rule does not read it. */
interface Shown {
  readonly group: string | null;
  readonly record: string | null;
}

function shownAs({ view, values }: MatchedReceipt): Shown {
  if (view.format === SD_JWT_FORMAT) return { group: view.type, record: values.record === undefined ? null : JSON.stringify(values.record) };
  return typeof view.recordHash === "string" ? { group: ATTESTATION_VCT, record: JSON.stringify(view.recordHash) } : { group: null, record: null };
}

/** The least of a set a condition holds for: each receipt dropped, in order, while it still holds without it. */
export function leastOf(set: Receipts, holds: (set: Receipts) => boolean): Receipts {
  let kept = set;
  for (const m of set) {
    const without = kept.filter((x) => x !== m);
    if (holds(without)) kept = without;
  }
  return kept;
}

/**
 * The least receipts a condition holds for, no two of which may be one record; null where there are none. `least` is the
 * least of `all`, for which it holds. Where that rests on two that may be one, the condition is read again over the
 * receipts of their group the rule tells apart, and over each of the others alone. Nothing the condition does not hold
 * for is read again. `stopped`: the readings, or a condition's own steps, ran out first.
 */
export function toldApart(all: Receipts, least: Receipts, met: (set: Receipts) => Met): { readonly chosen: Receipts | null; readonly stopped: boolean } {
  const shown = new Map(all.map((m) => [m, shownAs(m)]));
  let left = MOST_READINGS;
  let stopped = false;
  const read = (set: Receipts): boolean => {
    const answer = stopped || left-- === 0 ? null : met(set);
    if (answer === null) stopped = true;
    return answer === true;
  };

  /** A group of which two in `set` may be one record, or null. */
  const unsure = (set: Receipts): string | null => {
    const records = new Map<string, Set<string | null>>();
    for (const m of set) {
      const { group, record } = shown.get(m)!;
      if (group === null) continue;
      const seen = records.get(group) ?? new Set();
      if (seen.size > 0 && (record === null || seen.has(null) || seen.has(record))) return group;
      records.set(group, seen.add(record));
    }
    return null;
  };

  /** `set` with no two of `group` that may be one: those the rule tells apart, the record itself standing for its copies; then each of the others alone. */
  function* apart(set: Receipts, group: string): Generator<Receipts> {
    const told = new Map<string, MatchedReceipt>();
    const others: MatchedReceipt[] = [];
    for (const m of set) {
      const s = shown.get(m)!;
      if (s.group !== group) continue;
      if (s.record === null) others.push(m);
      else if (!told.has(s.record) || m.view.format !== SD_JWT_FORMAT) told.set(s.record, m);
    }
    const kept = new Set(told.values());
    if (kept.size > 0) yield set.filter((m) => shown.get(m)!.group !== group || kept.has(m));
    for (const one of others) yield set.filter((m) => shown.get(m)!.group !== group || m === one);
  }

  const settle = (set: Receipts, leastOfSet: Receipts): Receipts | null => {
    const group = unsure(leastOfSet);
    if (group === null) return leastOfSet;
    for (const one of apart(set, group)) {
      if (stopped) return null;
      if (!read(one)) continue;
      // With nothing left to tell apart, what is left is only to drop what it holds without, as for any other set.
      const found = unsure(one) === null ? leastOf(one, (x) => met(x) === true) : settle(one, leastOf(one, read));
      if (found !== null) return found;
    }
    return null;
  };
  return { chosen: settle(all, least), stopped };
}
