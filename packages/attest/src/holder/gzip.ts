/**
 * GZIP for status lists. The web-standard streams where the runtime has them
 * (browsers, Node ≥ 18); an injected decompressor where the runtime lacks them
 * (React Native via the wallet's Expo adapter); `node:zlib` otherwise (Bun 1.2
 * has no `DecompressionStream`). Both produce and accept RFC 1952 gzip.
 *
 * What is unpacked has a size (KS-A1e; ADR-0050's note of 2026-12-24): packed bytes can hold hundreds of times their own
 * length, and a list may be anybody's. So each of the three ways is held to {@link STATUS_LIST_MAX_BYTES}, and none is
 * begun for a list that says of itself that it is longer.
 */

import { AttestError } from "../errors";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/**
 * The most a status list may come to once unpacked: 1 MiB, which is 8,388,608 entries of one bit. It is this reader's
 * bound and not the format's, which names a least size and no greatest. A hypothesis, and this line is the one edit.
 */
export const STATUS_LIST_MAX_BYTES = 1_048_576;

/**
 * Unpacks gzip. `mostBytes` is the most it may give back. attest measures what it gives, and cannot stop it while it
 * runs, so one that can stop there should.
 */
export type InflateFunction = (bytes: Uint8Array, mostBytes?: number) => Uint8Array | Promise<Uint8Array>;

let injectedInflate: InflateFunction | null = null;

/**
 * Supply an inflate implementation for environments without DecompressionStream
 * or node:zlib (e.g. React Native / Hermes).
 */
export function setInflate(fn: InflateFunction | null): void {
  injectedInflate = fn;
}

export function getInflate(): InflateFunction | null {
  return injectedInflate;
}

export type ZlibProvider = () => Promise<{
  gzipSync(bytes: Uint8Array): Uint8Array | Buffer;
  gunzipSync(bytes: Uint8Array, opts?: { maxOutputLength?: number }): Uint8Array | Buffer;
}>;

let zlibProvider: ZlibProvider = () => import("node:zlib");

/** Hook for tests to simulate an environment lacking node:zlib. */
export function setZlibProvider(provider: ZlibProvider): void {
  zlibProvider = provider;
}

type StreamCtor = new (format: "gzip") => TransformStream<Uint8Array, Uint8Array>;

function streamCtor(name: "CompressionStream" | "DecompressionStream"): StreamCtor | null {
  const ctor = (globalThis as Record<string, unknown>)[name];
  return typeof ctor === "function" ? (ctor as StreamCtor) : null;
}

async function throughStream(bytes: Uint8Array, stream: TransformStream<Uint8Array, Uint8Array>): Promise<Uint8Array> {
  const piped = new Blob([bytes as unknown as BlobPart]).stream().pipeThrough(stream);
  return new Uint8Array(await new Response(piped).arrayBuffer());
}

export async function gzip(bytes: Uint8Array): Promise<Uint8Array> {
  const Ctor = streamCtor("CompressionStream");
  if (Ctor !== null) return throughStream(bytes, new Ctor("gzip"));
  const zlib = await zlibProvider();
  return new Uint8Array(zlib.gzipSync(bytes));
}

/** Thrown by all three ways, and told apart from what is no gzip at all: that is the unpacker's own error. */
const tooLong = (): AttestError => new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`more than ${STATUS_LIST_MAX_BYTES} bytes once unpacked`) : "");

/** What gzip says of its own length, in its last four bytes (RFC 1952 §2.3.1). A list may be refused by it, and is never believed by it. */
const saidLength = (gz: Uint8Array): number => (gz.length < 4 ? 0 : new DataView(gz.buffer, gz.byteOffset + gz.length - 4, 4).getUint32(0, true));

/** How much a stream is fed at a time. Some give all that a part holds at once, which for this much is about 1 MiB at the most. */
const PART_BYTES = 1_024;

/** Through the platform's own stream, a part at a time, and no further than the bound. */
async function unpackedInParts(bytes: Uint8Array, stream: TransformStream<Uint8Array, Uint8Array>): Promise<Uint8Array> {
  let fed = 0;
  const source = new ReadableStream<Uint8Array>({
    pull(to) {
      if (fed >= bytes.length) return to.close();
      to.enqueue(bytes.slice(fed, fed + PART_BYTES));
      fed += PART_BYTES;
    },
  });
  const reader = source.pipeThrough(stream).getReader();
  const parts: Uint8Array[] = [];
  let length = 0;
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    length += next.value.length;
    if (length > STATUS_LIST_MAX_BYTES) {
      reader.cancel().catch(() => {}); // the refusal is the answer, however the stream takes being let go
      throw tooLong();
    }
    parts.push(next.value);
  }
  const whole = new Uint8Array(length);
  let at = 0;
  for (const part of parts) {
    whole.set(part, at);
    at += part.length;
  }
  return whole;
}

async function unpacked(bytes: Uint8Array, custom: InflateFunction | null): Promise<Uint8Array> {
  if (custom !== null) return custom(bytes, STATUS_LIST_MAX_BYTES);
  const Ctor = streamCtor("DecompressionStream");
  if (Ctor !== null) return unpackedInParts(bytes, new Ctor("gzip"));
  const zlib = await zlibProvider();
  try {
    return new Uint8Array(zlib.gunzipSync(bytes, { maxOutputLength: STATUS_LIST_MAX_BYTES }));
  } catch (err) {
    throw (err as { code?: unknown } | null)?.code === "ERR_BUFFER_TOO_LARGE" ? tooLong() : err;
  }
}

/** Unpacks a status list, to {@link STATUS_LIST_MAX_BYTES} at the most. Throws for a longer one, as for what is no gzip. */
export async function gunzip(bytes: Uint8Array, inflate?: InflateFunction | undefined): Promise<Uint8Array> {
  if (saidLength(bytes) > STATUS_LIST_MAX_BYTES) throw tooLong();
  const out = await unpacked(bytes, inflate ?? injectedInflate);
  if (out.length > STATUS_LIST_MAX_BYTES) throw tooLong();
  return out;
}
