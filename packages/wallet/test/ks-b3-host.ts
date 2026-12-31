/**
 * KS-B3's seams for the wallet's tests: a phone that has no memory for one text, or for an address, for a moment, a phone
 * whose WebCrypto reads no Ed25519 key to check a signature with, while every place it talks to does, and one whose
 * WebCrypto opens nothing that is sealed.
 */

import type { PracticeNetwork } from "../src/headless";
import type { Transport } from "../src/platform";
import { withoutEd25519 } from "./ks-w2-host";

/** What a call came to: what it answered, or what it threw, and how often it was refused room. */
export interface Told<T> {
  readonly value: T | null;
  readonly error: unknown;
  readonly refused: number;
}

/** Run a call where the runtime has no room for a JSON text `which` picks, the first `times` times it is given one. */
export async function noRoomToRead<T>(which: (text: string) => boolean, times: number, call: () => Promise<T>): Promise<Told<T>> {
  const real = JSON.parse;
  let refused = 0;
  JSON.parse = ((text: string, ...rest: unknown[]) => {
    if (refused < times && typeof text === "string" && which(text)) {
      refused++;
      throw new RangeError("Out of memory");
    }
    return (real as (...args: unknown[]) => unknown)(text, ...rest);
  }) as typeof JSON.parse;
  try {
    return { value: await call(), error: null, refused };
  } catch (error) {
    return { value: null, error, refused };
  } finally {
    JSON.parse = real;
  }
}

/**
 * Run a call on a phone that finds no more memory from the moment a place has answered at `path`, until the call has ended:
 * for no JSON, no text and no base64, either way. So a shortage lasts, as one does. What the place runs, it runs elsewhere.
 */
export async function noRoomOnceAnswered<T>(net: PracticeNetwork, place: Place, path: string, call: () => Promise<T>): Promise<Told<T>> {
  let out = false;
  let refused = 0;
  const parts: readonly (readonly [object, string])[] = [[JSON, "parse"], [JSON, "stringify"], [TextDecoder.prototype, "decode"], [TextEncoder.prototype, "encode"], [globalThis, "atob"], [globalThis, "btoa"]];
  const real = parts.map(([holder, name]) => (holder as Record<string, (...args: unknown[]) => unknown>)[name]!);
  for (const [i, [holder, name]] of parts.entries()) {
    (holder as Record<string, unknown>)[name] = function (this: unknown, ...args: unknown[]): unknown {
      if (!out) return real[i]!.apply(this, args);
      refused++;
      throw new RangeError("Out of memory");
    };
  }
  net.mount(place.origin, async (req) => {
    const was = out;
    out = false;
    const answer = await place.handler(req);
    out = was || new URL(req.url).pathname === path;
    return answer;
  });
  try {
    return { value: await call(), error: null, refused };
  } catch (error) {
    return { value: null, error, refused };
  } finally {
    for (const [i, [holder, name]] of parts.entries()) (holder as Record<string, unknown>)[name] = real[i];
    net.mount(place.origin, place.handler);
  }
}

/** What a call says where the runtime has no room to read an address with: its answer, or the error it threw, as text. */
export function noRoomForAnAddress(call: () => unknown): string {
  const real = globalThis.URL;
  globalThis.URL = new Proxy(real, {
    construct() {
      throw new RangeError("Out of memory");
    },
  });
  try {
    return `answered ${JSON.stringify(call()) ?? "nothing"}`;
  } catch (e) {
    return String(e);
  } finally {
    globalThis.URL = real;
  }
}

/** Run a call on a runtime whose WebCrypto knows no cipher to open a sealed value with. */
export async function withoutCiphers<T>(call: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as { decrypt: unknown; unwrapKey: unknown };
  const { decrypt, unwrapKey } = subtle;
  const none = () => Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"));
  Object.assign(subtle, { decrypt: none, unwrapKey: none });
  try {
    return await call();
  } finally {
    Object.assign(subtle, { decrypt, unwrapKey });
  }
}

/** A place on the practice network, as a test mounts one. */
export interface Place {
  readonly origin: string;
  readonly handler: Transport;
}

/** Run a call on a phone that reads no Ed25519 key, as an older browser reads none. The places it talks to run as they are. */
export async function onAnOldPhone<T>(net: PracticeNetwork, places: readonly Place[], call: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as { importKey: unknown };
  const real = subtle.importKey;
  for (const { origin, handler } of places) {
    net.mount(origin, async (req) => {
      const without = subtle.importKey;
      subtle.importKey = real;
      try {
        return await handler(req);
      } finally {
        subtle.importKey = without;
      }
    });
  }
  try {
    return await withoutEd25519(call);
  } finally {
    for (const { origin, handler } of places) net.mount(origin, handler);
  }
}
