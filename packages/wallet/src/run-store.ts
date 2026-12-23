/**
 * The store as one run of the wallet sees it (TM-29y, ADR-0049 §3): every read, write, delete and list goes through it,
 * so that once the run is closed (`wallet.close()`) it touches the store no more.
 *
 * Closing refuses at once whatever comes next (`CLOSED`), then waits for what was already begun, so that the hold on
 * the store is given back only after this run's last write has landed: the next run never reads past one. It is in
 * memory, with no timer, and ends with the run.
 */

import { WalletError } from "./errors";
import type { BlobStore } from "./platform";

export class RunStore implements BlobStore {
  private closed = false;
  private readonly begun = new Set<Promise<unknown>>();

  constructor(private readonly inner: BlobStore) {}

  private run<T>(op: () => Promise<T>): Promise<T> {
    if (this.closed) return Promise.reject(new WalletError("CLOSED", "this wallet was closed; a new one is made to go on"));
    let p: Promise<T>;
    try {
      p = op();
    } catch (e) {
      return Promise.reject(e);
    }
    this.begun.add(p);
    const done = (): void => void this.begun.delete(p);
    p.then(done, done);
    return p;
  }

  put(name: string, bytes: Uint8Array): Promise<void> {
    return this.run(() => this.inner.put(name, bytes));
  }

  get(name: string): Promise<Uint8Array | null> {
    return this.run(() => this.inner.get(name));
  }

  delete(name: string): Promise<void> {
    return this.run(() => this.inner.delete(name));
  }

  list(prefix: string): Promise<readonly string[]> {
    return this.run(() => this.inner.list(prefix));
  }

  /** From now on nothing reaches the store; resolves once what was already begun has settled. */
  async close(): Promise<void> {
    this.closed = true;
    while (this.begun.size > 0) await Promise.allSettled([...this.begun]);
  }
}
