/**
 * The keep choices this wallet has handed to the app and not yet seen settled (TM-29x, ADR-0048 §4).
 *
 * A keep choice (a handoff, or a door's decision, from a sender no pinned list names) is handed to the app as a
 * `PendingRecords`, and comes back to `receive.keep` or `receive.discard`. What comes back is the app's copy. So the
 * wallet keeps its own: the pending object it handed out, its own text of it, and for a door's decision the name of
 * the `choice` entry that names its key. In memory alone, per wallet, as the choice itself always was: a run that did
 * not hand it out never has it, and nothing of it is written.
 *
 * `keep` and `discard` act only on the wallet's own text, read back. The app's copy only says which choice is meant:
 * the very object handed out, else the one open choice whose copy keys are exactly the ones it names, else, for a
 * choice that has no copy key (a handoff whose records are bound to the place's own key), the one open choice whose
 * text it is, unchanged (TM-29x's fresh read). Anything else names no open choice, and is refused.
 */

import type { WalletCore } from "./core";
import type { PendingRecords } from "./receive";
import { rethrowIfOutOfRoom } from "./runtimes-own";

interface Handed {
  /** The pending as the wallet made it, as text: what is kept or discarded, never the app's copy. */
  readonly said: string;
  /**
   * A door's decision: the `choice` entry naming its key. A handoff with copy keys: its entry under `PREFIX.handoff`,
   * naming their slots (TM-29y). Null for a handoff with none, whose records are bound to the place's own key.
   */
  readonly entry: string | null;
  /** The slots of its records that a `keep` held before this device ran out of memory (KS-B3): the choice is not made yet, and they go or stay with it. */
  readonly held: readonly string[];
}

/** A choice taken off the open list: the wallet's own pending, its entry, what of it is held already, and a way to put it back. */
export interface TakenChoice {
  readonly own: PendingRecords;
  readonly entry: string | null;
  readonly held: readonly string[];
  /** The settlement did not happen: the choice is open again, with what of it is held by now. */
  readonly putBack: (held: Iterable<string>) => void;
}

const open = new WeakMap<WalletCore, Map<PendingRecords, Handed>>();
function openIn(core: WalletCore): Map<PendingRecords, Handed> {
  let choices = open.get(core);
  if (choices === undefined) {
    choices = new Map();
    open.set(core, choices);
  }
  return choices;
}

/** Hand a keep choice to the app. The wallet keeps its own text of it, and returns the very object it handed out. */
export function handOut(core: WalletCore, pending: PendingRecords, entry: string | null): PendingRecords {
  openIn(core).set(pending, { said: JSON.stringify(pending), entry, held: [] });
  return pending;
}

/** The copy keys a pending names, as a set: null when it names none, or names them as something other than strings. */
function keysOf(p: unknown): ReadonlySet<string> | null {
  const keys = typeof p === "object" && p !== null ? (p as { copyKeys?: unknown }).copyKeys : undefined;
  if (!Array.isArray(keys) || keys.length === 0 || !keys.every((k): k is string => typeof k === "string")) return null;
  return new Set(keys);
}

const sameSet = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean => a.size === b.size && [...a].every((k) => b.has(k));

/** The app's copy as text, to compare with the wallet's own: null when it has none (a value JSON cannot write). */
function textOf(p: unknown): string | null {
  try {
    return JSON.stringify(p) ?? null;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * The open choice `handed` names, taken off the open list before anything is awaited, so two settlements of one choice
 * never both run. Null when it names none: the choice ended (its 30 days, or another run), it was already settled, or
 * this wallet did not hand it out.
 */
export function take(core: WalletCore, handed: unknown): TakenChoice | null {
  const choices = openIn(core);
  let found: PendingRecords | null = choices.has(handed as PendingRecords) ? (handed as PendingRecords) : null;
  if (found === null) {
    const named = keysOf(handed);
    // A copy that names no copy key can name only a choice that has none, and only by being its text, unchanged.
    const text = named === null ? textOf(handed) : null;
    const matching = [...choices.keys()].filter((p) => {
      const said = choices.get(p)!.said;
      const own = keysOf(JSON.parse(said));
      if (named !== null) return own !== null && sameSet(own, named);
      return own === null && text !== null && said === text;
    });
    if (matching.length === 1) found = matching[0]!;
  }
  if (found === null) return null;
  const key = found;
  const handedOut = choices.get(key)!;
  const own = JSON.parse(handedOut.said) as PendingRecords; // read first: a choice that could not be read stays open (KS-B3)
  choices.delete(key);
  return { own, entry: handedOut.entry, held: handedOut.held, putBack: (held) => void choices.set(key, { ...handedOut, held: [...held] }) };
}

/** A door's entry ended (`resume` cleared it): its choice, if it was one, is no longer open. */
export function forgetEntry(core: WalletCore, entry: string): void {
  const choices = openIn(core);
  for (const [p, h] of choices) if (h.entry === entry) choices.delete(p);
}
