/**
 * A practice stand-in for a browser's Web Locks API (TM-29x step 2), so that a practice run can open a second tab
 * beside the first and see what the wallet does. **Practice only:** it never stands in for a browser at a counter.
 *
 * It keeps to what the API's text (W3C Web Locks API, Working Draft, 12 November 2026) says of the one kind of request
 * the wallet makes, an exclusive lock asked with `ifAvailable`, and refuses every other kind:
 * - granted only when no tab holds a lock of that name; otherwise the callback is invoked with `null` and the request
 *   is not rejected (§3.2.1, `ifAvailable`; §4.1);
 * - released when the callback's promise settles (§2.4, the lock's waiting promise);
 * - released when its tab closes (§2.6: *"Whenever the unloading document cleanup steps run with a document,
 *   terminate remaining locks and requests with its agent."*);
 * - a name starting with `-` is reserved (§2.1), and a closed tab's request is rejected, as a page no longer fully
 *   active has its requests rejected (§3.2.1).
 *
 * Each tab's view is one `PracticeTab`, which an adapter takes where it would take `navigator.locks`.
 */

import type { WebLocks } from "../../adapters/store-hold";

interface Held {
  readonly tab: PracticeTab;
  readonly lock: object;
}

export class PracticeLocks {
  private readonly held = new Map<string, Held>();

  /** A new tab of this browser: its own view of the API, sharing the browser's locks. */
  tab(): PracticeTab {
    return new PracticeTab(this.held);
  }

  /** The names some tab holds now, for a run to read. */
  heldNames(): readonly string[] {
    return [...this.held.keys()].sort();
  }
}

export class PracticeTab implements WebLocks {
  private closed = false;

  /** @internal — use {@link PracticeLocks.tab}. */
  constructor(private readonly held: Map<string, Held>) {}

  request(name: string, options: { readonly mode: "exclusive"; readonly ifAvailable: true }, callback: (lock: object | null) => unknown): Promise<unknown> {
    if (this.closed) return Promise.reject(Object.assign(new Error("this practice tab is closed"), { name: "InvalidStateError" }));
    if (name.startsWith("-")) return Promise.reject(Object.assign(new Error("a lock name starting with - is reserved"), { name: "NotSupportedError" }));
    if (options.mode !== "exclusive" || options.ifAvailable !== true) return Promise.reject(new Error("the practice stand-in answers only an exclusive lock asked with ifAvailable"));
    if (this.held.has(name)) return Promise.resolve().then(() => callback(null));
    const lock = Object.freeze({ name, mode: "exclusive" as const });
    this.held.set(name, { tab: this, lock });
    return Promise.resolve()
      .then(() => callback(lock))
      .finally(() => {
        if (this.held.get(name)?.lock === lock) this.held.delete(name);
      });
  }

  /** The tab closes: every lock it holds is released (§2.6), and it asks for none again. */
  close(): void {
    this.closed = true;
    for (const [name, h] of [...this.held]) if (h.tab === this) this.held.delete(name);
  }
}
