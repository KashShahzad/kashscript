/**
 * A handoff's copy keys, named before they are made (TM-29y, ADR-0049 §5 B), as a door's decision names its key first
 * (TM-29w, ADR-0047 §2).
 *
 * Once a handoff's token is live, `receive.accept` writes one sealed entry naming the slots its copy keys will be made
 * in, and only then makes each key in its slot. So whatever stops the app between the keys and their records being
 * held, the keys can be cleared later by those names alone:
 *
 *   the entry     version 1 under `PREFIX.handoff`, named by a fresh slot of its own: when the handoff began, the place,
 *                 and the key slots. Never exported, never in a backup, never sent, and not a waiting decision
 *   held          the records were held: the entry goes (a removal that fails is left for the next `resume`)
 *   a choice      an unlisted sender's records wait for the person's keep choice: the entry stays, live in this run
 *   kept          `receive.keep` held them: the entry goes
 *   gone          `receive.discard`, or a handoff refused: the keys go, then the entry
 *   stopped       this device ran out of memory, or lacks an algorithm (KS-B3): nothing was refused, so nothing goes now.
 *                 The entry stays, no longer live, and the next `resume` clears the keys no held copy is bound to
 *   sent          a door's send names the keys it makes for the person's own word the same way (KS-W1): the entry goes
 *                 once the send's copies are claimed and before the transport has it, and the keys stay
 *   left          an entry an earlier run left (not live in this run: a handoff stopped before its records came, or a
 *                 keep choice that went with the app's memory) is cleared at the next `resume`, its keys first. `resume`
 *                 reports nothing for it: the records never came, as the person saw when the app stopped
 *
 * **Never a sweep:** only a key an entry names is cleared, by its slot, and never one a held copy is bound to. The keys
 * an entry names that no held copy is bound to are in no backup.
 */

import type { WalletCore } from "./core";
import { forgetEntry } from "./choices";
import { runtimesOwn } from "./runtimes-own";
import { PREFIX } from "./vault";

/** The entry as stored: version 1. */
interface HandoffEntry {
  readonly v: 1;
  /** When the handoff began: the entry is written before its keys are made. */
  readonly begunAtUnix: number;
  /** The place's origin; for a door's send, the door. */
  readonly counterparty: string;
  /** The vault slots the copy keys are made in, named before they are made. */
  readonly keySlots: readonly string[];
}

/** A handoff begun: its entry's name, and the slots to make its copy keys in, in order. */
export interface BegunHandoff {
  readonly name: string;
  readonly keySlots: readonly string[];
}

/** An entry this version reads, or null (one a later version wrote is left as it is). */
function readEntry(value: unknown): HandoffEntry | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (v.v !== 1 || !Array.isArray(v.keySlots) || !v.keySlots.every((s): s is string => typeof s === "string" && s.length > 0)) return null;
  return value as HandoffEntry;
}

/** The handoffs live in this run, per wallet: begun by an `accept` still running, or a keep choice handed to the app. */
const live = new WeakMap<WalletCore, Set<string>>();
function liveIn(core: WalletCore): Set<string> {
  let names = live.get(core);
  if (names === undefined) {
    names = new Set();
    live.set(core, names);
  }
  return names;
}

/**
 * Write the entry naming `n` slots, before any key is made in them. Live in this run until it ends, and from before
 * the entry is written (TM-29y's fresh read): a `resume` that lands while it is being written reads it as this run's,
 * never as an earlier run's, so it never clears an entry whose keys are about to be made. An entry whose write fails is
 * not begun: if the write landed all the same, it names no key yet, and the next `resume` clears it.
 */
export async function beginHandoff(core: WalletCore, counterparty: string, n: number): Promise<BegunHandoff> {
  const keySlots: string[] = [];
  for (let i = 0; i < n; i++) keySlots.push(await core.vault.newSlot());
  const name = PREFIX.handoff + (await core.vault.newSlot());
  liveIn(core).add(name);
  try {
    await core.vault.put(name, { v: 1, begunAtUnix: core.now(), counterparty, keySlots } satisfies HandoffEntry);
  } catch (e) {
    liveIn(core).delete(name);
    throw e;
  }
  return { name, keySlots };
}

/** The keys held copies are bound to: never cleared under them. */
async function boundKeys(core: WalletCore): Promise<ReadonlySet<string>> {
  return new Set((await core.records.list()).flatMap((e) => (e.local.boundKey === null ? [] : [e.local.boundKey])));
}

/** Clear the keys an entry named, by their slots: whatever of each was written, unless a held copy is bound to it. */
async function dropSlots(core: WalletCore, slots: readonly string[]): Promise<void> {
  const bound = await boundKeys(core);
  for (const slot of slots) {
    const key = await core.keys.atSlot(slot);
    if (key !== null && bound.has(key.keyId)) continue;
    await core.keys.removeSlot(slot);
  }
}

/**
 * The handoff's records are held (by `accept`, or by `keep`): its entry goes. It is no longer live, so a removal that
 * fails leaves an entry the next `resume` clears, which then finds every key it names bound to a held copy, or gone.
 */
export async function endHandoff(core: WalletCore, name: string): Promise<void> {
  liveIn(core).delete(name);
  await core.vault.remove(name).catch(() => undefined);
}

/**
 * A door's send is leaving (KS-W1): the keys its entry names, made for the person's own word, are the request's from now
 * on, and are never read for clearing again. The entry goes before the transport has the request, and where it will not
 * go this throws, so that nothing is sent whose key a later `resume` would clear.
 */
export async function leaveHandoff(core: WalletCore, name: string): Promise<void> {
  await core.vault.remove(name);
  liveIn(core).delete(name);
}

/**
 * The handoff ended with nothing more to hold (`discard`, or refused): every key its entry names that no held copy is
 * bound to goes, then the entry. It is no longer live, so a stop or a failure part way leaves an entry the next
 * `resume` clears.
 */
export async function dropHandoff(core: WalletCore, name: string): Promise<void> {
  liveIn(core).delete(name);
  const entry = readEntry(await core.vault.get<unknown>(name));
  if (entry !== null) await dropSlots(core, entry.keySlots);
  await core.vault.remove(name);
}

/**
 * A handoff, or a door's send, that did not come to its end. Refused: as `dropHandoff`, and one that fails part way leaves
 * the entry for the next `resume`, since what is thrown is the refusal's own word. Stopped by what this device could not
 * do (KS-B3): nothing is deleted on that. The entry is no longer live, so the next `resume` clears what no held copy needs.
 */
export async function stopHandoff(core: WalletCore, name: string, why: unknown): Promise<void> {
  if (runtimesOwn(why)) liveIn(core).delete(name);
  else await dropHandoff(core, name).catch(() => undefined);
}

/**
 * At `resume`: every entry an earlier run left (not live in this run) is cleared, its keys first, then the entry. One a
 * later version wrote, which this one cannot read, is left as it is. Nothing is reported, and nothing is sent.
 */
export async function clearLeftHandoffs(core: WalletCore): Promise<void> {
  // One record that does not open might be bound to a key such an entry names: nothing is cleared while there is one (KS-W1).
  if ((await core.records.unreadable()).length > 0) return;
  const liveNow = liveIn(core);
  for (const { name, value } of await core.vault.all<unknown>(PREFIX.handoff)) {
    if (liveNow.has(name)) continue;
    const entry = readEntry(value);
    if (entry === null) continue;
    await dropSlots(core, entry.keySlots);
    await core.vault.remove(name);
    // A keep choice whose entry ended is no longer open.
    forgetEntry(core, name);
  }
}

/** The keys every handoff entry names that no held copy is bound to: kept out of every backup. */
export async function handoffKeys(core: WalletCore): Promise<ReadonlySet<string>> {
  const bound = await boundKeys(core);
  const out = new Set<string>();
  for (const { value } of await core.vault.all<unknown>(PREFIX.handoff)) {
    const entry = readEntry(value);
    if (entry === null) continue;
    for (const slot of entry.keySlots) {
      const key = await core.keys.atSlot(slot);
      if (key !== null && !bound.has(key.keyId)) out.add(key.keyId);
    }
  }
  return out;
}
