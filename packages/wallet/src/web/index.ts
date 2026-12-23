/**
 * @kashscript/wallet/web — the wallet in a browser: the organisation's own
 * wallet inside the portal (d44, d47(a)), or a person's where no phone app is
 * used. **Weaker, and labelled so.**
 *
 * The root is a WebCrypto P-256 key made for key agreement only and stored
 * non-extractable in IndexedDB: no script can read its private half, but any
 * script running on this origin can USE it, there is no face, fingerprint or
 * screen lock in front of it, and clearing the site's data destroys it. A
 * phone's secure chip is better on every count, so `root().info.weaker` is
 * true, the words say so, and creating one needs `acknowledgeWeaker: true`.
 * Passkeys are not used as a gate here: passkeys authenticate, device keys
 * sign, and the two are never conflated (d47(g)).
 */

import { openWallet, type Wallet } from "../index";
import { copyWith } from "../copy";
import type { WalletConfig } from "../core";
import { WalletError } from "../errors";
import { newAgreementKeyPair, softwareRoot } from "../adapters/software-root";
import { MemoryStore } from "../adapters/memory-store";
import { holdForTheTab, STORE_LOCK, type WebLocks } from "../adapters/store-hold";
import { systemClock, systemRandom, type BlobStore, type RootInfo, type Transport } from "../platform";
import { fetchTransport } from "../transport";
import { indexedDbBackend } from "./idb";

/** Where a browser wallet keeps its root and its sealed blobs. */
export interface WebBackend {
  getRoot(): Promise<CryptoKeyPair | null>;
  putRoot(pair: CryptoKeyPair): Promise<void>;
  readonly store: BlobStore;
  /**
   * The name of the Web Lock this store is held by, one name per store (TM-29x step 2), taken exclusive, with the
   * origin's one name (`STORE_LOCK`) taken shared beside it (TM-29y), so it never opens beside a backend that names
   * none. Default, none: the origin's one name, taken exclusive, which excludes every other web wallet of the origin.
   * Two backends over one store that name two different locks still exclude nothing of each other, so every backend
   * over one store names the same lock, and a wrapper of a backend copies its `lockName` (TM-29x's fresh read).
   */
  readonly lockName?: string;
}

/** A backend that forgets everything when the page goes — for tests and demos only. */
export function memoryWebBackend(): WebBackend {
  let root: CryptoKeyPair | null = null;
  return {
    getRoot: async () => root,
    putRoot: async (pair) => {
      root = pair;
    },
    store: new MemoryStore(),
    lockName: `${STORE_LOCK}:memory:${crypto.randomUUID()}`,
  };
}

export interface WebWalletOptions extends WalletConfig {
  /** Required: a browser keeps keys less safely than a phone's secure chip. */
  readonly acknowledgeWeaker: true;
  /** Default: IndexedDB, database "wallet". */
  readonly backend?: WebBackend;
  /** Default: `fetch` with no cookies, referrer, cache or redirects. `null`: never send. */
  readonly transport?: Transport | null;
  /** For tests: a stand-in for the browser's Web Locks API. Default: `navigator.locks` (TM-29x step 2). */
  readonly locks?: WebLocks;
}

/**
 * One tab at a time (TM-29x step 2, at the founder's answer of 2026-12-23): the tab holds its store by a Web Lock for
 * the life of the page, and a second tab over the same store never opens (`OPEN_ELSEWHERE`, whose words say the
 * wallet is open in another tab). A tab opens its wallet once: a second call over the same store, in the same tab, is a
 * second run and is refused too, in its own words (`OPEN_ALREADY`, TM-29x's fresh read): no other tab need be open.
 * Every web wallet also takes the origin's one name (TM-29y): shared when its backend names its own lock, exclusive
 * when it names none. `wallet.close()` gives the tab's locks back, so the same page, or another tab, can then open the
 * wallet again with no reload. Where the browser has no Web Locks API, or refuses the request, the wallet does not open
 * (`RUNTIME_UNSUPPORTED`): it never guesses that it is alone.
 */
export async function createWebWallet(opts: WebWalletOptions): Promise<Wallet> {
  if (opts.acknowledgeWeaker !== true) throw new WalletError("WEAKER_NOT_ACKNOWLEDGED");
  const locks = opts.locks ?? (globalThis as { navigator?: { locks?: WebLocks } }).navigator?.locks;
  if (locks === undefined) {
    throw new WalletError("RUNTIME_UNSUPPORTED", "missing: the Web Locks API (navigator.locks), which keeps the wallet to one tab at a time; without it the wallet can't tell whether another tab has it open, so it doesn't open");
  }
  const copy = copyWith(opts.copy);
  const backend = opts.backend ?? indexedDbBackend();
  const info: RootInfo = { strength: "browser", where: "browser", unlock: "none", weaker: true, text: copy.rootBrowser };
  return openWallet(
    {
      roots: {
        open: async () => {
          const pair = await backend.getRoot();
          return pair === null ? null : softwareRoot(pair, info);
        },
        create: async () => {
          const pair = await newAgreementKeyPair();
          await backend.putRoot(pair);
          return softwareRoot(pair, info);
        },
      },
      store: backend.store,
      random: systemRandom,
      now: systemClock,
      transport: opts.transport === undefined ? fetchTransport() : opts.transport,
      // The origin's one name, and the backend's own (TM-29y, ADR-0049 §4).
      holdStore: holdForTheTab(locks, backend.lockName),
    },
    opts,
  );
}

export { indexedDbBackend } from "./idb";
export { STORE_LOCK, type LockMode, type WebLocks } from "../adapters/store-hold";
