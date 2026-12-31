/**
 * What this runtime cannot do, kept apart from what is wrong with a record: an
 * algorithm its WebCrypto does not have, and memory it has not got.
 *
 * Ed25519 arrived in browsers late (Chrome 137, Firefox 129, Safari 17) and some
 * WebViews still lack it, while P-256 is everywhere. A verifier that cannot run an
 * algorithm must say so — "not checked here" — and never report the signature as
 * invalid (d11).
 *
 * A runtime that cannot make room for a buffer or a text has said nothing of what
 * it was reading either (KS-B2). So every `catch` here that would answer *no* asks
 * {@link rethrowIfOutOfRoom} first, and *could not read* is never *no*.
 */

import { KashCryptoError } from "./errors";

/** True for the error WebCrypto throws when it does not know an algorithm at all. */
export function isAlgorithmUnsupported(err: unknown): boolean {
  if (err instanceof KashCryptoError) return err.code === "ALG_UNAVAILABLE";
  const name = typeof err === "object" && err !== null ? (err as { name?: unknown }).name : undefined;
  return name === "NotSupportedError";
}

/**
 * What each runtime says when it has no memory to give: JavaScriptCore, V8, Hermes, SpiderMonkey. JavaScriptCore says
 * the same of a number it will not hold at all, which is the input's doing, so that one is left out. The words are read
 * where a runtime puts them, at the start or after the name of its own function: in an error of the same class it may
 * repeat a caller's own text after its words, a time zone's name for one, and that text can say anything.
 */
const NO_ROOM = /^(?:\w+(?:\.\w+)+(?:\(\))?: )?(?:out of memory\b(?!.*\bBigInt\b)|(?:could not|cannot|can't|failed to|unable to) allocate\b|(?:array buffer )?allocation (?:failed|size overflow)\b)/i;

/** How far a chain of causes is followed. */
const MOST_CAUSES = 8;

/** The runtime's own failure to make room, in an error or in what caused it; or null. It is known by its class and its words together. */
function outOfRoomIn(err: unknown): { readonly error: unknown } | null {
  let e = err;
  for (let i = 0; i < MOST_CAUSES; i++) {
    if (e === "out of memory") return { error: e }; // SpiderMonkey throws the words alone
    if (typeof e !== "object" || e === null) return null;
    const { name, message, code, cause } = e as { readonly name?: unknown; readonly message?: unknown; readonly code?: unknown; readonly cause?: unknown };
    if (code === "ERR_MEMORY_ALLOCATION_FAILED" || code === "Z_MEM_ERROR" || code === "ENOMEM") return { error: e }; // Node; zlib, in Node and in Bun; the operating system, of a file
    if ((name === "RangeError" || name === "InternalError") && typeof message === "string" && NO_ROOM.test(message)) return { error: e };
    e = cause;
  }
  return null;
}

/**
 * True for the error a runtime raises when it has no memory for a buffer or a text, also where another error carries it
 * as its cause (KS-B2). False for a stack that ran out and for a size, a number or a date that no runtime takes: those
 * are the input's own. WebCrypto may hide its own shortage behind an `OperationError`, which says nothing of a cause.
 */
export function isOutOfRoom(err: unknown): boolean {
  return outOfRoomIn(err) !== null;
}

/** Let the runtime's own failure to make room through as itself, the very error; otherwise do nothing. The first line of a `catch` that would answer *no*. */
export function rethrowIfOutOfRoom(err: unknown): void {
  const found = outOfRoomIn(err);
  if (found !== null) throw found.error;
}

let ed25519Probe: Promise<boolean> | null = null;

async function probeEd25519(): Promise<boolean> {
  try {
    // RFC 8032 test 1's public key — any valid point works.
    const pub = Uint8Array.of(
      0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
      0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    );
    await crypto.subtle.importKey("raw", pub as unknown as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return true;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return false;
  }
}

/** Whether this runtime's WebCrypto can verify Ed25519. Probed once; a moment without memory settles nothing, and the next caller asks again. */
export function ed25519Available(): Promise<boolean> {
  if (ed25519Probe !== null) return ed25519Probe;
  const probe = probeEd25519();
  ed25519Probe = probe;
  probe.then(undefined, () => {
    if (ed25519Probe === probe) ed25519Probe = null;
  });
  return probe;
}

/** Re-throw an "algorithm unavailable" failure as the typed error; otherwise do nothing. */
export function rethrowIfUnavailable(err: unknown, alg: string): void {
  if (isAlgorithmUnsupported(err)) {
    if (err instanceof KashCryptoError) throw err;
    throw new KashCryptoError(`This runtime's WebCrypto cannot run ${alg}; nothing was judged.`, "ALG_UNAVAILABLE", err);
  }
}
