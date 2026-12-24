/**
 * @kashscript/wallet/expo — the person's wallet on a phone: the root in the
 * secure chip, unlocked by face, fingerprint or screen lock.
 *
 * Before anything, it checks the runtime (React Native has no WebCrypto of its
 * own — see `checkRuntime`) and the native module (absent in Expo Go), and it
 * refuses in plain words rather than falling back to a weaker key. A phone
 * with no screen lock, or an Android phone older than 12, cannot hold the
 * root; those people take part by text message or with a file (d42 §7).
 *
 * Apps call `wallet.lock()` when they go to the background. A wallet is made once in a process: the store is held
 * for the process until `wallet.close()` (TM-29y), so a second made over it while the first is open is refused
 * (`OPEN_ALREADY`). An app keeps the wallet it made, and closes it before it makes another (on a remount, say).
 */

import { setInflate, STATUS_LIST_MAX_BYTES, type InflateFunction } from "@kashscript/attest/holder";
import { openWallet, type Wallet } from "../index";
import { copyWith } from "../copy";
import type { WalletConfig } from "../core";
import { WalletError } from "../errors";
import type { Transport } from "../platform";
import { fetchTransport } from "../transport";
import { checkRuntime, EXPO_STORE, explainUnavailable, nativePlatform, type NativeRootModule } from "./adapter";
import { gunzipWithin } from "./gunzip";

/**
 * Unpacks a status list on a phone, to `mostBytes` at the most (attest's own bound when none is given), and gives a whole
 * list or throws (KS-W1, `gunzip.ts`).
 */
export const expoInflate: InflateFunction = (bytes: Uint8Array, mostBytes: number = STATUS_LIST_MAX_BYTES): Uint8Array => gunzipWithin(bytes, mostBytes);

export interface ExpoWalletOptions extends WalletConfig {
  /** Default: `fetch` with no cookies, referrer, cache or redirects. `null`: never send. */
  readonly transport?: Transport | null;
  /**
   * For tests: a stand-in for the native module, held as a store of its own. An app passes none: the app's own module
   * passed here would be held apart from the wallet made without it, and open beside it over the same files.
   */
  readonly native?: NativeRootModule;
}

export async function createExpoWallet(opts: ExpoWalletOptions = {}): Promise<Wallet> {
  setInflate(expoInflate);
  const copy = copyWith(opts.copy);
  const runtime = await checkRuntime();
  if (!runtime.ok) throw new WalletError("RUNTIME_UNSUPPORTED", `missing: ${runtime.missing.join("; ")}`);
  // Loaded only when needed, so tests and non-Expo bundles never reach for expo-modules-core.
  const native = opts.native ?? (await import("./native")).loadNativeRoot();
  if (native === null) throw new WalletError("RUNTIME_UNSUPPORTED", "the KashWalletRoot native module is not in this build (a development build is needed; Expo Go has none)");
  const availability = await native.isAvailable();
  if (!availability.available) throw new WalletError("ROOT_UNAVAILABLE", `${availability.reason ?? "unknown"}: ${explainUnavailable(availability.reason, copy)}`);
  // One run in a process (TM-29y, ADR-0049 §3): the app's own files are one store, and a stand-in is a store of its own.
  return openWallet(nativePlatform(native, copy, opts.transport === undefined ? fetchTransport() : opts.transport, opts.native ?? EXPO_STORE), opts);
}

export { checkRuntime, explainUnavailable, ROOT_ALIAS, type NativeAvailability, type NativeRootModule, type RuntimeCheck, type UnavailableReason } from "./adapter";

