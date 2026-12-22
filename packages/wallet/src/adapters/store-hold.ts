/**
 * One run at a store (TM-29x step 2, ADR-0048's dated note of 2026-12-23, at the founder's answer on a second tab).
 *
 * A run knows an entry is an earlier run's only because its own memory lacks it (ADR-0047 §4). So two runs open over
 * one store at once (on the web, two tabs over one IndexedDB) would each end the other's live entries. The store is
 * held by one run at a time, and a run that does not hold it never opens.
 */

import { WalletError } from "../errors";

/**
 * The part of the browser's Web Locks API the wallet uses: an exclusive lock asked with `ifAvailable` (W3C Web Locks
 * API §3.2.1). `navigator.locks` is one; `PracticeLocks` is a practice stand-in.
 */
export interface WebLocks {
  request(name: string, options: { readonly mode: "exclusive"; readonly ifAvailable: true }, callback: (lock: object | null) => unknown): Promise<unknown>;
}

/**
 * The Web Lock a web wallet's store is held under when its backend names none: one name for the whole origin, so two
 * such backends exclude each other whatever their stores. It does not exclude a backend that names its own lock: two
 * names are two locks, so every backend over one store must name the same one (TM-29x's fresh read). A backend's own
 * names begin with it. Never with `-`, which the API reserves (§2.1).
 */
export const STORE_LOCK = "@kashscript/wallet";

/**
 * The stores each page holds now, by its lock manager (one `navigator.locks` to a page): so a page that opens its
 * wallet a second time is told so, and never that another tab has it (TM-29x's fresh read). In memory, as the lock is.
 */
const heldHere = new WeakMap<WebLocks, Set<string>>();
function heldBy(locks: WebLocks): Set<string> {
  let names = heldHere.get(locks);
  if (names === undefined) {
    names = new Set();
    heldHere.set(locks, names);
  }
  return names;
}

/**
 * Hold a store for the life of this tab, by one Web Lock (`WalletPlatform.holdStore`). It is asked once, exclusive,
 * with `ifAvailable`, so a second tab learns at once, with no waiting, that another tab holds the store: its callback
 * is invoked with `null` (§3.2.1). The holding tab's callback answers a promise that settles only when the run gives
 * the store up, which `openWallet` does only when it fails to open. Until then the tab holds it, and the lock goes with
 * the page: *"When this promise settles, the lock is released"* (§2.4), and the page's unloading releases it (§2.6).
 * No timer, no heartbeat, nothing written. A request the browser rejects (a page not fully active, no lock manager)
 * is refused in words: the wallet never guesses that it is alone. A page that asks again for a store it holds already
 * is refused in its own words (`OPEN_ALREADY`): it opened its wallet before, and no other tab need be open.
 */
export function holdForTheTab(locks: WebLocks, name: string): () => Promise<(() => void) | null> {
  return () =>
    new Promise<(() => void) | null>((resolve, reject) => {
      let granted = false;
      const here = heldBy(locks);
      locks
        .request(name, { mode: "exclusive", ifAvailable: true }, (lock) => {
          if (lock === null) {
            if (here.has(name)) reject(new WalletError("OPEN_ALREADY", "this page holds this wallet's store already: it opened the wallet before"));
            else resolve(null);
            return undefined;
          }
          granted = true;
          here.add(name);
          return new Promise<void>((giveUp) =>
            resolve(() => {
              here.delete(name);
              giveUp();
            }),
          );
        })
        .then(
          () => {
            if (granted) here.delete(name);
          },
          (e: unknown) => {
            // Once granted, the request settles only if the lock is taken from this tab (`steal`), which the wallet
            // never asks for and is not told of (a limit, in specs/wallet.md): the page no longer holds it.
            if (granted) here.delete(name);
            else reject(new WalletError("RUNTIME_UNSUPPORTED", `the Web Locks API refused the request: ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`));
          },
        );
    });
}
