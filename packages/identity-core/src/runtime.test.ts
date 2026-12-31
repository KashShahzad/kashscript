/**
 * A runtime that has no memory for a moment has said nothing of what it was reading (KS-B2). Every reader here took any
 * error for a fault of the text, so a good name was *no key* and a good signature *false*. Now the runtime's own error
 * comes through as itself.
 *
 * One ask for room is refused at a time, by a seam: the makers of bytes and of JSON are wrapped for the length of one
 * call. Nothing of the machine's memory is used up.
 */

import { describe, expect, test } from "bun:test";
import { deriveDid, didKeyType, isKashDid, parseDidKey } from "./did";
import { anyKeyDidType, toDidKey } from "./did-key";
import { createDidDocument, decodeMultikey } from "./document";
import { KashCryptoError } from "./errors";
import { exportKey, generateKeyPair, importKey } from "./keys";
import { generateP256KeyPair, p256Jwk, p256PublicKeyFromScalar, p256PublicKeyOfJwk, signP256, verifyP256 } from "./p256";
import * as runtime from "./runtime";
import { signEvent, signEventEs256, verifyBatch, verifyEvent } from "./signatures";

const isOutOfRoom = (e: unknown): boolean | undefined => (runtime as { isOutOfRoom?: (e: unknown) => boolean }).isOutOfRoom?.(e);
const rethrowIfOutOfRoom = (e: unknown): void => (runtime as { rethrowIfOutOfRoom?: (e: unknown) => void }).rethrowIfOutOfRoom?.(e);

/** Run a call where the `nth` ask for room is refused with this error; 0 refuses none. */
async function refusing(nth: number, error: unknown, call: () => unknown): Promise<{ readonly asks: number; readonly said: string; readonly itself: boolean }> {
  const { Uint8Array: Bytes, atob: fromBase64 } = globalThis;
  const { parse, stringify } = JSON;
  let asks = 0;
  const room = (): void => {
    if (++asks === nth) throw error;
  };
  const asking = <T extends (...args: never[]) => unknown>(real: T): T => ((...args: never[]) => (room(), real(...args))) as T;
  globalThis.Uint8Array = new Proxy(Bytes, {
    construct(make, args, self) {
      room();
      return Reflect.construct(make, args, self === globalThis.Uint8Array ? make : self) as object;
    },
  });
  globalThis.atob = asking(fromBase64);
  JSON.parse = asking(parse);
  JSON.stringify = asking(stringify as never) as typeof stringify;
  let said: unknown;
  let itself = false;
  try {
    said = await call();
  } catch (e) {
    itself = e === error;
    said = `threw ${e instanceof KashCryptoError ? e.code : String(e)}`;
  } finally {
    globalThis.Uint8Array = Bytes;
    globalThis.atob = fromBase64;
    JSON.parse = parse;
    JSON.stringify = stringify;
  }
  return { asks, said: JSON.stringify(said) ?? "nothing", itself };
}

describe("a moment without memory", () => {
  test("each reader answers as it does with room, or lets the runtime's own error through", async () => {
    const [ed, p256] = [await generateKeyPair(), await generateP256KeyPair()];
    const did = deriveDid(ed.publicKey);
    const doc = createDidDocument({ did, publicKey: ed.publicKey, pdsEndpoint: "https://pds.example" });
    const event = { header: { t: 1 }, body: { v: 1 } };
    const signed = { ...event, signature: await signEvent(event.header, event.body, ed.privateKey) };
    const signedUrl = { ...event, signature: await signEvent(event.header, event.body, ed.privateKey, { encoding: "base64url" }) };
    const signedP256 = { ...event, signature: await signEventEs256(event.header, event.body, p256.privateKey, p256.publicKey) };
    const jwk = exportKey(ed);
    const pub = p256Jwk(p256.publicKey);
    const readers: Record<string, () => unknown> = {
      isKashDid: () => isKashDid(did),
      didKeyType: () => didKeyType(did),
      anyKeyDidType: () => anyKeyDidType(toDidKey(did)),
      parseDidKey: () => parseDidKey(did).type,
      decodeMultikey: () => decodeMultikey(doc.verificationMethod[0]!.publicKeyMultibase).type,
      p256PublicKeyOfJwk: () => p256PublicKeyOfJwk(pub) !== null,
      "verifyEvent, ed25519": () => verifyEvent(signed, ed.publicKey),
      "verifyEvent, ed25519, base64url": () => verifyEvent(signedUrl, ed.publicKey),
      "verifyEvent, es256": () => verifyEvent(signedP256, p256.publicKey),
      verifyBatch: () => verifyBatch([signed, signedP256], [ed.publicKey, p256.publicKey]),
      importKey: async () => (await importKey(jwk)).publicKey.length,
    };
    const untrue: Record<string, readonly string[]> = {};
    for (const [name, call] of Object.entries(readers)) {
      const error = new RangeError("Out of memory");
      const { asks, said: truth } = await refusing(0, error, call);
      expect([name, asks > 0, truth.startsWith('"threw')]).toEqual([name, true, false]);
      const other = new Set<string>();
      let through = 0;
      for (let nth = 1; nth <= asks; nth++) {
        const r = await refusing(nth, error, call);
        if (r.itself) through++;
        else if (r.said !== truth) other.add(r.said);
      }
      if (other.size > 0 || through === 0) untrue[name] = [...other];
    }
    expect(untrue).toEqual({});
  });

  test("whether the runtime knows Ed25519 is not settled by a moment without memory", async () => {
    // Asked in a process of its own, since the answer is kept for as long as the process lives.
    const entry = `
      import { ed25519Available } from ${JSON.stringify(Bun.pathToFileURL(`${import.meta.dir}/runtime.ts`).href)};
      const real = crypto.subtle.importKey;
      const error = new RangeError("Out of memory");
      crypto.subtle.importKey = () => Promise.reject(error);
      const first = await ed25519Available().then((v) => v, (e) => (e === error ? "the runtime's own error" : String(e)));
      crypto.subtle.importKey = real;
      console.log(JSON.stringify([first, await ed25519Available()]));
    `;
    const { stdout } = Bun.spawnSync([process.execPath, "-e", entry]);
    expect(JSON.parse(stdout.toString())).toEqual(["the runtime's own error", true]);
  });
});

describe("an algorithm the runtime does not have", () => {
  /** What a call says where WebCrypto reads no key of this algorithm, as an older browser reads no Ed25519: its answer, or the code of its error. */
  async function without(alg: "Ed25519" | "P-256", call: () => Promise<unknown>): Promise<unknown> {
    const subtle = crypto.subtle as unknown as { importKey: (...args: unknown[]) => Promise<unknown> };
    const real = subtle.importKey;
    subtle.importKey = (...args) => (JSON.stringify(args[2]).includes(alg) ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : real.apply(crypto.subtle, args));
    try {
      return await call();
    } catch (e) {
      return (e as { readonly code?: unknown }).code ?? String(e);
    } finally {
      subtle.importKey = real;
    }
  }

  test("is said of the runtime by every reader of a key or a signature, and never of the key or the signature (KS-B3)", async () => {
    const [ed, p256] = [await generateKeyPair(), await generateP256KeyPair()];
    const message = new TextEncoder().encode("work");
    const raw = await signP256(message, p256.privateKey, p256.publicKey);
    const event = { header: { t: 1 }, body: { v: 1 } };
    const signed = { ...event, signature: await signEventEs256(event.header, event.body, p256.privateKey, p256.publicKey) };
    const jwk = exportKey(ed);
    const readers: Readonly<Record<string, readonly ["Ed25519" | "P-256", () => Promise<unknown>]>> = {
      verifyP256: ["P-256", () => verifyP256(raw, message, p256.publicKey)],
      "verifyEvent, es256": ["P-256", () => verifyEvent(signed, p256.publicKey)],
      "verifyBatch, es256": ["P-256", () => verifyBatch([signed], [p256.publicKey])],
      "signP256, whose key is read first": ["P-256", () => signP256(message, p256.privateKey, p256.publicKey)],
      p256PublicKeyFromScalar: ["P-256", () => p256PublicKeyFromScalar(p256.privateKey)],
      importKey: ["Ed25519", () => importKey(jwk)],
    };
    const said: Record<string, unknown> = {};
    for (const [name, [alg, call]] of Object.entries(readers)) said[name] = await without(alg, call);
    expect(said).toEqual(Object.fromEntries(Object.keys(readers).map((name) => [name, "ALG_UNAVAILABLE"])));
    // Of a key that is none, the word is still the key's, here too: a coordinate out of the field's range.
    expect(await without("P-256", () => verifyP256(raw, message, Uint8Array.of(2, ...new Uint8Array(32).fill(255))))).toBe("INVALID_KEY_BYTES");
  });

  test("is no verdict in a batch either: the batch says so, as one signature does", async () => {
    const kp = await generateKeyPair();
    const event = { header: { t: 1 }, body: { v: 1 } };
    const signed = { ...event, signature: await signEvent(event.header, event.body, kp.privateKey) };
    const subtle = crypto.subtle as unknown as { importKey: unknown };
    const real = subtle.importKey;
    const codeOf = (e: { readonly code?: unknown }): unknown => e.code;
    subtle.importKey = () => Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"));
    try {
      expect([await verifyEvent(signed, kp.publicKey).catch(codeOf), await verifyBatch([signed], [kp.publicKey]).catch(codeOf)]).toEqual(["ALG_UNAVAILABLE", "ALG_UNAVAILABLE"]);
    } finally {
      subtle.importKey = real;
    }
    // One that does not read still ends nobody else's.
    expect(await verifyBatch([null as never, signed], [kp.publicKey, kp.publicKey])).toEqual([false, true]);
  });
});

describe("which errors are the runtime's own", () => {
  const named = (name: string, message: string, more: object = {}): Error => Object.assign(new Error(message), { name, ...more });
  /** What each runtime says when it has no memory. SpiderMonkey throws the words alone, with no error round them. */
  const OWN: Readonly<Record<string, unknown>> = {
    JavaScriptCore: new RangeError("Out of memory"),
    "V8, a buffer": new RangeError("Array buffer allocation failed"),
    "V8, WebAssembly": new RangeError("WebAssembly.Memory(): could not allocate memory"),
    "V8, a buffer that grows": new RangeError("ArrayBuffer.prototype.resize: Out of memory"),
    "V8, an instance": new RangeError("WebAssembly.Instance(): Out of memory: Cannot allocate Wasm memory for new instance"),
    Hermes: new RangeError("Cannot allocate a data block for the ArrayBuffer"),
    "SpiderMonkey, a size": named("InternalError", "allocation size overflow"),
    "SpiderMonkey, the words alone": "out of memory",
    Node: named("Error", "Failed to allocate memory", { code: "ERR_MEMORY_ALLOCATION_FAILED" }),
    "zlib, in Node and in Bun": named("Error", "Zlib error", { code: "Z_MEM_ERROR", errno: -4 }),
    "the operating system, of a file": named("Error", "ENOMEM: not enough memory, read", { code: "ENOMEM", errno: -12, syscall: "read" }),
  };
  /** What says something else: of the input, of the stack, or of nothing in particular. */
  const NOT: Readonly<Record<string, unknown>> = {
    "a stack that ran out": new RangeError("Maximum call stack size exceeded"),
    "a date no date can hold": new RangeError("Invalid time value"),
    "a length no array has": new RangeError("Invalid array length"),
    "a text no string holds": new RangeError("Invalid string length"),
    "a number too large to hold at all, in JavaScriptCore's words": new RangeError("Out of memory: BigInt generated from this operation is too big"),
    "the same in V8's": new RangeError("Maximum BigInt size exceeded"),
    "a text that says the words": new SyntaxError('Unexpected token, "out of memory" is not valid JSON'),
    "another class that says them": new TypeError("out of memory"),
    "a plain error that says them": new Error("Out of memory"),
    "WebCrypto's own": new DOMException("The operation failed for an operation-specific reason", "OperationError"),
    "a text of its own that says them": "the record is out of memory of any kind",
    // A runtime repeats a caller's own text after its words, in an error of the very class: a zone, a language, an encoding.
    "a time zone that says them, in JavaScriptCore": new RangeError("invalid time zone: out of memory"),
    "the same in V8": new RangeError("Invalid time zone specified: could not allocate memory"),
    "a language that says others": new RangeError("invalid language tag: cannot allocate"),
    "an encoding that says others, in Node": named("RangeError", 'The "allocation failed" encoding is not supported', { code: "ERR_ENCODING_NOT_SUPPORTED" }),
    "bytes that are no gzip, in zlib's words": named("Error", "incorrect header check", { code: "Z_DATA_ERROR", errno: -3 }),
    "a gzip cut short": named("Error", "unexpected end of file", { code: "Z_BUF_ERROR", errno: -5 }),
    "more than was asked for, in Node": named("RangeError", "Cannot create a Buffer larger than 1048576 bytes", { code: "ERR_BUFFER_TOO_LARGE" }),
    "a disk with no room, in the operating system's words": named("Error", "ENOSPC: no space left on device, write", { code: "ENOSPC", errno: -28, syscall: "write" }),
    "a file that is not there": named("Error", "ENOENT: no such file or directory, open", { code: "ENOENT", errno: -2, syscall: "open" }),
    nothing: undefined,
    null: null,
    "a number": 7,
  };

  test("are known by their class and their words together", () => {
    for (const [name, e] of Object.entries(OWN)) expect([name, isOutOfRoom(e)]).toEqual([name, true]);
    for (const [name, e] of Object.entries(NOT)) expect([name, isOutOfRoom(e)]).toEqual([name, false]);
  });

  test("come through as themselves, also where another error carries them", () => {
    for (const [name, e] of Object.entries(OWN)) {
      const twice = new KashCryptoError("outer", "SIGN_FAILED", new KashCryptoError("inner", "INVALID_ENCODING", e));
      for (const [how, given] of [["alone", e], ["as a cause", new KashCryptoError("outer", "SIGN_FAILED", e)], ["as a cause's cause", twice]] as const) {
        let thrown: unknown = "nothing was thrown";
        try {
          rethrowIfOutOfRoom(given);
        } catch (x) {
          thrown = x;
        }
        expect([name, how, thrown === e]).toEqual([name, how, true]);
      }
    }
    for (const [name, e] of Object.entries(NOT)) expect([name, (() => (rethrowIfOutOfRoom(e), rethrowIfOutOfRoom(new KashCryptoError("outer", "SIGN_FAILED", e)), "went on"))()]).toEqual([name, "went on"]);
  });

  test("a caller's own text, which this runtime repeats in its error, is not the runtime's word", () => {
    for (const words of ["out of memory", "could not allocate memory", "allocation failed"]) {
      let said: unknown = "nothing was thrown";
      try {
        new Intl.DateTimeFormat("en", { timeZone: words });
      } catch (e) {
        said = e;
      }
      expect([words, said instanceof RangeError && said.message.includes(words), isOutOfRoom(said)]).toEqual([words, true, false]);
    }
  });

  test("a cause that leads back to itself ends", () => {
    const round = new KashCryptoError("round", "SIGN_FAILED");
    (round as { cause?: unknown }).cause = round;
    expect(isOutOfRoom(round)).toBe(false);
  });
});

describe("the source", () => {
  test("no `catch` in this package's source takes any error for a fault of what it reads", async () => {
    const untold: string[] = [];
    for await (const file of new Bun.Glob("**/*.ts").scan(import.meta.dir)) {
      if (file.endsWith(".test.ts")) continue;
      const source = (await Bun.file(`${import.meta.dir}/${file}`).text()).replaceAll("\r\n", "\n").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
      for (const m of source.matchAll(/\bcatch\b\s*(?:\(\s*(\w+)[^)]*\)\s*)?\{\s*([^\n]*)/g)) {
        if (m[1] === undefined || m[2]!.trim() !== `rethrowIfOutOfRoom(${m[1]});`) untold.push(`${file.replaceAll("\\", "/")}: ${m[2]!.trim()}`);
      }
      for (const m of source.matchAll(/\.catch\(\s*\(?(\w*)\)?\s*=>\s*\{?\s*([^\n]*)/g)) {
        if (m[2]!.trim() !== `rethrowIfOutOfRoom(${m[1]});`) untold.push(`${file.replaceAll("\\", "/")}: .catch ${m[2]!.trim()}`);
      }
    }
    expect(untold).toEqual([]);
  });

  /** Each `catch` round an `await` that does not ask whether the runtime has the algorithm, by its file and what stands first in it, and why it need not (KS-B3). */
  const LEFT: Readonly<Record<string, string>> = {
    "keys.ts: throw new KashCryptoError(\"WebCrypto rejected Ed25519 key generation (host may not support Ed25519).\"": "makes a key, and says that the host may not support it",
    "keys.ts: throw new KashCryptoError(\"Failed to export freshly generated Ed25519 key material.\"": "writes out a key made a moment before, so the runtime has its algorithm",
    'p256.ts: throw new KashCryptoError("WebCrypto rejected P-256 key generation."': "makes a key: it says what WebCrypto refused, with the error as its cause",
    'p256.ts: throw new KashCryptoError("WebCrypto ECDSA sign() failed."': "signs, with a key this runtime has read",
    "runtime.ts: return false;": "the question itself: whether the runtime has Ed25519",
    'signatures.ts: throw new KashCryptoError("WebCrypto Ed25519 sign() failed."': "signs, with a key this runtime has read",
    'signatures.ts: throw new KashCryptoError("The external ES256 signer failed."': "somebody else's signer, whose error is the cause",
    'signatures.ts: throw new KashCryptoError("The external Ed25519 signer failed."': "somebody else's signer, whose error is the cause",
  };

  test("nor an algorithm the runtime does not have, but the ones named here with their reason", async () => {
    const untold: string[] = [];
    for await (const file of new Bun.Glob("**/*.ts").scan(import.meta.dir)) {
      if (file.endsWith(".test.ts")) continue;
      const source = (await Bun.file(`${import.meta.dir}/${file}`).text()).replaceAll("\r\n", "\n");
      // Each `try` of this package ends at the indent it began at; what it holds and what catches it stand between.
      const read = [...source.matchAll(/^( *)(?:return |const \w+ = )?try \{\n([\s\S]*?)^\1\} catch \((\w+)\) \{\n([\s\S]*?)^\1\}/gm)];
      if (read.length !== [...source.matchAll(/^ *\} catch \(/gm)].length) untold.push(`${file}: a catch this guard cannot read`);
      for (const [, , tried, , caught] of read) {
        if (!/\bawait\b/.test(tried!) || /\b(?:isAlgorithmUnsupported|rethrowIfUnavailable)\(/.test(caught!)) continue;
        const said = caught!.split("\n").filter((l) => l.trim() !== "" && !/rethrowIfOutOfRoom\(|instanceof KashCryptoError\) throw|^ *\/\//.test(l)).join(" ").replace(/\s+/g, " ").trim();
        untold.push(`${file.replaceAll("\\", "/")}: ${/^throw new KashCryptoError\( ?"[^"]*"/.exec(said)?.[0].replace("( ", "(") ?? said}`);
      }
    }
    expect(untold.sort()).toEqual(Object.keys(LEFT).sort());
  });
});
