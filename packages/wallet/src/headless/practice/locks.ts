/**
 * A practice stand-in for a browser's Web Locks API (TM-29x step 2), so that a practice run can open a second tab
 * beside the first and see what the wallet does. **Practice only:** it never stands in for a browser at a counter.
 *
 * It keeps to what the API's text (W3C Web Locks API, Working Draft, 12 November 2026) says of the kinds of request the
 * wallet makes, a lock asked with `ifAvailable`, exclusive or shared (shared since TM-29y, ADR-0049 §4), and refuses
 * every other kind:
 * - granted only when grantable (§2.5): *"If mode is "exclusive", then return true if no lock in held has name equal
 *   to name, and false otherwise."* · *"Otherwise, mode is "shared"; return true if no lock in held has mode
 *   "exclusive" and has name equal to name, and false otherwise."* Otherwise the callback is invoked with `null` and the
 *   request is not rejected (§3.2.1, `ifAvailable`; §4.1). The wallet never queues, so §2.5's first step (a request
 *   behind another in the queue) never arises here;
 * - released when the callback's promise settles (§2.4, the lock's waiting promise);
 * - released when its tab closes (§2.6: *"Whenever the unloading document cleanup steps run with a document,
 *   terminate remaining locks and requests with its agent."*);
 * - a name starting with `-` is reserved (§2.1), and a closed tab's request is rejected, as a page no longer fully
 *   active has its requests rejected (§3.2.1).
 *
 * Each tab's view is one `PracticeTab`, which an adapter takes where it would take `navigator.locks`.
 */

import type { LockMode, WebLocks } from "../../adapters/store-hold";

interface Held {
  readonly tab: PracticeTab;
  readonly lock: object;
  readonly mode: LockMode;
}

/** One lock some tab holds, as a run reads it. */
export interface PracticeHeldLock {
  readonly name: string;
  readonly mode: LockMode;
}

export class PracticeLocks {
  private readonly held = new Map<string, Held[]>();

  /** A new tab of this browser: its own view of the API, sharing the browser's locks. */
  tab(): PracticeTab {
    return new PracticeTab(this.held);
  }

  /** The names some tab holds now, each once, for a run to read. */
  heldNames(): readonly string[] {
    return [...this.held.keys()].sort();
  }

  /** Each lock some tab holds now, with its mode (TM-29y): by name, then mode. */
  heldLocks(): readonly PracticeHeldLock[] {
    return [...this.held.entries()]
      .flatMap(([name, hs]) => hs.map((h) => ({ name, mode: h.mode })))
      .sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : x.mode < y.mode ? -1 : x.mode > y.mode ? 1 : 0));
  }
}

export class PracticeTab implements WebLocks {
  private closed = false;

  /** @internal — use {@link PracticeLocks.tab}. */
  constructor(private readonly held: Map<string, Held[]>) {}

  request(name: string, options: { readonly mode: LockMode; readonly ifAvailable: true }, callback: (lock: object | null) => unknown): Promise<unknown> {
    if (this.closed) return Promise.reject(Object.assign(new Error("this practice tab is closed"), { name: "InvalidStateError" }));
    if (name.startsWith("-")) return Promise.reject(Object.assign(new Error("a lock name starting with - is reserved"), { name: "NotSupportedError" }));
    if ((options.mode !== "exclusive" && options.mode !== "shared") || options.ifAvailable !== true) {
      return Promise.reject(new Error("the practice stand-in answers only a lock asked with ifAvailable, exclusive or shared"));
    }
    const now = this.held.get(name) ?? [];
    const grantable = options.mode === "exclusive" ? now.length === 0 : !now.some((h) => h.mode === "exclusive");
    if (!grantable) return Promise.resolve().then(() => callback(null));
    const lock = Object.freeze({ name, mode: options.mode });
    this.held.set(name, [...now, { tab: this, lock, mode: options.mode }]);
    return Promise.resolve()
      .then(() => callback(lock))
      .finally(() => this.release(name, (h) => h.lock === lock));
  }

  /** The tab closes: every lock it holds is released (§2.6), and it asks for none again. */
  close(): void {
    this.closed = true;
    for (const name of [...this.held.keys()]) this.release(name, (h) => h.tab === this);
  }

  private release(name: string, which: (h: Held) => boolean): void {
    const left = (this.held.get(name) ?? []).filter((h) => !which(h));
    if (left.length === 0) this.held.delete(name);
    else this.held.set(name, left);
  }
}
