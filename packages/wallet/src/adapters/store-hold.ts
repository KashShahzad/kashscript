/**
 * One run at a store (TM-29x step 2, ADR-0048's dated note of 2026-12-23, at the founder's answer on a second tab).
 *
 * A run knows an entry is an earlier run's only because its own memory lacks it (ADR-0047 §4). So two runs open over
 * one store at once (on the web, two tabs over one IndexedDB) would each end the other's live entries. The store is
 * held by one run at a time, and a run that does not hold it never opens.
 */

import { WalletError } from "../errors";

/** A Web Lock's mode (W3C Web Locks API §2.3). */
export type LockMode = "exclusive" | "shared";

/**
 * The part of the browser's Web Locks API the wallet uses: a lock asked with `ifAvailable`, exclusive or shared (W3C
 * Web Locks API §3.2.1; shared since TM-29y). `navigator.locks` is one; `PracticeLocks` is a practice stand-in.
 */
export interface WebLocks {
  request(name: string, options: { readonly mode: LockMode; readonly ifAvailable: true }, callback: (lock: object | null) => unknown): Promise<unknown>;
}

/**
 * The origin's one Web Lock name (TM-29y, ADR-0049 §4). Every web wallet takes it: **exclusive** when its backend names
 * no lock of its own (or names this one), so such a backend excludes every other wallet of the origin whatever its
 * store; **shared** when its backend names its own, which it then takes exclusive. So a backend that names no lock never
 * opens beside one that names its own, and two that name the same lock never open beside each other. Two that name two
 * different locks over one store still do: every backend over one store names the same lock, and a wrapper of a backend
 * copies its `lockName` (a limit, in `specs/wallet.md` §9). A backend's own names begin with it. Never with `-`, which
 * the API reserves (§2.1).
 */
export const STORE_LOCK = "@kashscript/wallet";

/**
 * The locks each page holds now, counted by name, by its lock manager (one `navigator.locks` to a page): so a page
 * that opens its wallet a second time is told so, and never that another tab has it (TM-29x's fresh read). Counted,
 * since a page may hold the origin's name shared for two stores at once (TM-29y). In memory, as the lock is, and kept on
 * `globalThis` under one registered symbol, so every copy of this code a page loads reads the one count (KS-W1).
 */
const PAGE_LOCKS = Symbol.for("@kashscript/wallet/page-locks");
function pageLocks(): WeakMap<WebLocks, Map<string, number>> {
  const g = globalThis as unknown as Record<symbol, WeakMap<WebLocks, Map<string, number>> | undefined>;
  return (g[PAGE_LOCKS] ??= new WeakMap());
}
function countsOf(locks: WebLocks): Map<string, number> {
  const heldHere = pageLocks();
  let counts = heldHere.get(locks);
  if (counts === undefined) {
    counts = new Map();
    heldHere.set(locks, counts);
  }
  return counts;
}
function count(locks: WebLocks, name: string, by: 1 | -1): void {
  const counts = countsOf(locks);
  const n = (counts.get(name) ?? 0) + by;
  if (n > 0) counts.set(name, n);
  else counts.delete(name);
}

/**
 * One Web Lock, asked once with `ifAvailable`, held until the give-back it answers is called. `null`: another tab holds
 * the name in a mode this request cannot share (§2.5). It refuses in the page's own words (`OPEN_ALREADY`) when this page
 * holds the name already, in either mode, and as `RUNTIME_UNSUPPORTED` when the browser rejects the request.
 */
function holdOne(locks: WebLocks, name: string, mode: LockMode): Promise<(() => Promise<void>) | null> {
  return new Promise<(() => Promise<void>) | null>((resolve, reject) => {
    let granted = false;
    let counted = false;
    const uncount = (): void => {
      if (!counted) return;
      counted = false;
      count(locks, name, -1);
    };
    const requested = locks.request(name, { mode, ifAvailable: true }, (lock) => {
      if (lock === null) {
        if ((countsOf(locks).get(name) ?? 0) > 0) reject(new WalletError("OPEN_ALREADY", "this page holds this wallet's store already: it opened the wallet before"));
        else resolve(null);
        return undefined;
      }
      granted = true;
      counted = true;
      count(locks, name, 1);
      return new Promise<void>((giveUp) =>
        // Given back by `wallet.close()`, or by an open that failed: settled once the lock is released (§2.4: the
        // request's promise *"settles when the lock is released"*).
        resolve(() => {
          uncount();
          giveUp();
          return requested.then(
            () => undefined,
            () => undefined,
          );
        }),
      );
    });
    requested.then(
      () => {
        if (granted) uncount();
      },
      (e: unknown) => {
        // Once granted, the request settles only if the lock is taken from this tab (`steal`), which the wallet
        // never asks for and is not told of (a limit, in specs/wallet.md): the page no longer holds it.
        if (granted) uncount();
        else reject(new WalletError("RUNTIME_UNSUPPORTED", `the Web Locks API refused the request: ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`));
      },
    );
  });
}

/**
 * Hold a store for the life of this tab (`WalletPlatform.holdStore`), by the origin's one name and, when the backend
 * names its own lock, that one too (TM-29y, ADR-0049 §4): `STORE_LOCK` shared, then `ownName` exclusive; or, with no
 * name of its own (or `STORE_LOCK` itself), `STORE_LOCK` exclusive. Each is asked once, with `ifAvailable`, so a second
 * tab learns at once, with no waiting and no queue, that another tab holds the store: its callback is invoked with
 * `null` (§3.2.1). When the second request is refused, the first lock is given back before the open is refused, so a
 * refused tab holds nothing.
 * The holding tab's callbacks answer promises that settle only when the run gives the store up, which `openWallet`
 * does when it fails to open, and `wallet.close()` when the run is over (TM-29y). Until then the tab holds them, and
 * the locks go with the page: *"When this promise settles, the lock is released"* (§2.4), and the page's unloading
 * releases them (§2.6).
 * No timer, no heartbeat, nothing written. A request the browser rejects (a page not fully active, no lock manager)
 * is refused in words: the wallet never guesses that it is alone. A page that asks again for a lock it holds already,
 * in either mode, is refused in its own words (`OPEN_ALREADY`): it opened its wallet before, and no other tab need be
 * open.
 */
export function holdForTheTab(locks: WebLocks, ownName?: string): () => Promise<(() => Promise<void>) | null> {
  const asks: readonly { readonly name: string; readonly mode: LockMode }[] =
    ownName === undefined || ownName === STORE_LOCK
      ? [{ name: STORE_LOCK, mode: "exclusive" }]
      : [
          { name: STORE_LOCK, mode: "shared" },
          { name: ownName, mode: "exclusive" },
        ];
  return async () => {
    const held: (() => Promise<void>)[] = [];
    // Given back in the order opposite to the asking: the store's own name first, then the origin's.
    const giveBack = async (): Promise<void> => {
      for (const give of held.splice(0).reverse()) await give();
    };
    for (const ask of asks) {
      let one: (() => Promise<void>) | null;
      try {
        one = await holdOne(locks, ask.name, ask.mode);
      } catch (e) {
        await giveBack();
        throw e;
      }
      if (one === null) {
        await giveBack();
        return null;
      }
      held.push(one);
    }
    let given: Promise<void> | null = null;
    return () => (given ??= giveBack());
  };
}

/**
 * The stores this app's process holds now (TM-29y, ADR-0049 §3), shared by every copy of the package an app's bundle
 * loads: kept on `globalThis` under one registered symbol. In memory, so a hold ends with the process, whatever stops it.
 */
const PROCESS_HOLDS = Symbol.for("@kashscript/wallet/process-holds");
function processHolds(): Set<unknown> {
  const g = globalThis as unknown as Record<symbol, Set<unknown> | undefined>;
  let held = g[PROCESS_HOLDS];
  if (held === undefined) {
    held = new Set();
    g[PROCESS_HOLDS] = held;
  }
  return held;
}

/**
 * Hold a store for the life of this process (`WalletPlatform.holdStore`), where there is no Web Lock: the Expo adapter
 * (TM-29y, ADR-0049 §3). `store` names the store, one value per store. A second wallet over a store this process holds
 * is refused at once, before it reads anything, in its own words (`OPEN_ALREADY`): the app made its wallet before, and
 * closes it (`wallet.close()`) before it makes another. No timer, nothing written; the hold ends with the process, and
 * `close()` gives it back.
 */
export function holdForTheProcess(store: unknown): () => Promise<(() => void) | null> {
  return async () => {
    const held = processHolds();
    if (held.has(store)) throw new WalletError("OPEN_ALREADY", "this app holds this wallet's store already: a wallet made over it is open, and is closed before another is made");
    held.add(store);
    let given = false;
    return () => {
      if (given) return;
      given = true;
      held.delete(store);
    };
  };
}
