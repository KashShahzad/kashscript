/**
 * OpenTimestamps, read and written offline (KS-Q4; ECOSYSTEM d5, d89(a);
 * `anchors/anchor.py` in A-List does the same in Python for the decision log).
 *
 * A detached `.ots` proof is a tree of operations from a digest to one or more
 * attestations: `pending` (a calendar's URI, before the calendar committed it to
 * Bitcoin) or `bitcoin` (a block height; the operations lead from the digest to
 * that block's Merkle root). This file is the standard format, byte for byte —
 * the same `ots` tooling reads what it writes — and it never contacts a
 * calendar unless given a `fetch`.
 *
 * What verifying offline can and cannot do: the operations are recomputed from
 * the digest; a Bitcoin attestation is **final** only against a block header
 * the checker supplies (80 bytes; its proof-of-work checked, its Merkle root
 * compared); without one it is **unchecked**, with the height named. A pending
 * attestation is **pending**. An operation this file does not implement
 * (keccak256) leaves its branch **unchecked**, never invalid.
 *
 * Whoever hands a proof over chose its bytes, a calendar included, so what they
 * can make this file compute, keep or ask is limited (OS-3h): see *the limits*.
 */

import { rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { bytesToHex, hexToBytes } from "../chain";
import { AttestError } from "../errors";
import { utf8 } from "../utf8";
import { ripemd160 } from "./ripemd160";
import type { WitnessVerdict } from "./verdict";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/* ── the format ────────────────────────────────────────────────────────── */

const dec = new TextDecoder("utf-8", { ignoreBOM: true });

export const OTS_MAGIC: Uint8Array = Uint8Array.from([0x00, ...utf8("OpenTimestamps"), 0x00, 0x00, ...utf8("Proof"), 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]);
export const OTS_MAJOR_VERSION = 1;

const TAG_SHA1 = 0x02;
const TAG_RIPEMD160 = 0x03;
const TAG_SHA256 = 0x08;
const TAG_KECCAK256 = 0x67;
const TAG_APPEND = 0xf0;
const TAG_PREPEND = 0xf1;
const TAG_REVERSE = 0xf2;
const TAG_HEXLIFY = 0xf3;

const ATTESTATION_TAG_PENDING = "83dfe30d2ef90c8e";
const ATTESTATION_TAG_BITCOIN = "0588960d73d71901";
const ATTESTATION_TAG_LITECOIN = "06869a0d73d71b45";
const ATTESTATION_TAG_ETHEREUM = "30fe8087b5c7ead7";

const MAX_MSG_LENGTH = 4096;
const MAX_ATTESTATION_PAYLOAD = 8192;
const MAX_URI_LENGTH = 1000;
/** As deep as the reference client reads: its recursion limit of 256 counts the digest too. */
const MAX_DEPTH = 255;
/** The highest block the reference client reads. */
const MAX_HEIGHT = 2 ** 32 - 1;

export type OtsOp =
  | { readonly op: "sha1" }
  | { readonly op: "ripemd160" }
  | { readonly op: "sha256" }
  | { readonly op: "keccak256" }
  | { readonly op: "reverse" }
  | { readonly op: "hexlify" }
  | { readonly op: "append"; readonly arg: Uint8Array }
  | { readonly op: "prepend"; readonly arg: Uint8Array };

export type OtsAttestation =
  | { readonly kind: "pending"; readonly uri: string }
  | { readonly kind: "bitcoin"; readonly height: number }
  | { readonly kind: "litecoin"; readonly height: number }
  | { readonly kind: "ethereum"; readonly payload: Uint8Array }
  | { readonly kind: "unknown"; readonly tagHex: string; readonly payload: Uint8Array };

/** A node of the proof: the attestations over this node's message, and the operations leading on from it. */
export interface OtsTimestamp {
  readonly msg: Uint8Array;
  readonly attestations: OtsAttestation[];
  readonly ops: { readonly op: OtsOp; readonly next: OtsTimestamp }[];
}

export interface OtsFile {
  /** The file digest's algorithm — SHA-256 for everything this ecosystem stamps. */
  readonly hashOp: "sha256" | "sha1" | "ripemd160" | "keccak256";
  readonly digest: Uint8Array;
  readonly timestamp: OtsTimestamp;
}

/* ── the limits ────────────────────────────────────────────────────────── */

interface OtsLimits {
  readonly bytes: number;
  readonly ops: number;
  /** Attestations, of any kind. */
  readonly marks: number;
  /** Bytes the operations are computed over, all of them together. */
  readonly work: number;
}

/**
 * What one calendar answers. The bytes are the reference client's limit on an answer. The largest of the 88 real
 * answers in the decision log's anchors has 1,106 bytes, 74 operations, one mark and 3,458 bytes of work [v 11-30].
 */
const ANSWER: OtsLimits = { bytes: 10_000, ops: 256, marks: 4, work: 64 * 1024 };
/**
 * A whole proof. The largest real one has 5,265 bytes, 337 operations, eight marks and 15,608 bytes of work [v 11-30].
 * A proof stamped here has room, in all but depth, for the four default calendars each to answer the most an answer may
 * hold, and for each of their promises to be answered as fully, as often as it can be: what one adds takes no other's place.
 * One stamped elsewhere may hold too much before it is read.
 */
const PROOF: OtsLimits = { bytes: 256 * 1024, ops: 8192, marks: 128, work: 2 * 1024 * 1024 };
/**
 * What a byte through the two operations that are plain JavaScript here counts for beside a byte through SHA-256. Once warm,
 * under Bun, RIPEMD-160 costs 37 times as much, and hexlify 10 to 13 [v 12-01]; before that, more.
 */
const RIPEMD160_WEIGHT = 64;
const HEXLIFY_WEIGHT = 16;
/** The longest message a calendar is asked about: a hash, or the few dozen bytes it made of one. */
const MAX_ASKED = 128;
/** The promises one answer to a stamp may hold: every real one holds one. Each is a question, and up to two answers kept. */
const MAX_PROMISES = 2;

/** How long a message is after an operation. One this file does not compute is read past, with an empty message. */
function lengthAfter(op: OtsOp, length: number): number {
  switch (op.op) {
    case "sha256": return 32;
    case "sha1":
    case "ripemd160": return 20;
    case "keccak256": return 0;
    case "reverse": return length;
    case "hexlify": return 2 * length;
    case "append":
    case "prepend": return length + op.arg.length;
  }
}

/** What an operation on a message of so many bytes counts for. RIPEMD-160 is counted by its blocks of 64. */
function workOf(op: OtsOp, length: number): number {
  if (op.op === "ripemd160") return RIPEMD160_WEIGHT * 64 * Math.ceil((length + 9) / 64);
  return op.op === "hexlify" ? HEXLIFY_WEIGHT * length : length;
}

/** Counts what a proof asks for against its limits, and throws before any of it is done. */
class Meter {
  private size = 0;
  private ops = 0;
  private marks = 0;
  private work = 0;
  constructor(
    private readonly limits: OtsLimits,
    private readonly code: "MALFORMED_PAYLOAD" | "INVALID_INPUT",
  ) {}
  private over(what: string): never {
    throw new AttestError(this.code, what);
  }
  bytes(n: number): void {
    this.size += n;
    if (this.size > this.limits.bytes) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the proof is longer than ${this.limits.bytes} bytes`) : "");
  }
  nest(depth: number): void {
    if (depth > MAX_DEPTH) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the proof is nested too deep") : "");
  }
  mark(): void {
    this.marks += 1;
    if (this.marks > this.limits.marks) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the proof carries more than ${this.limits.marks} attestations`) : "");
  }
  /** One operation on a message of so many bytes. Returns how long its result is. */
  op(op: OtsOp, length: number): number {
    this.ops += 1;
    if (this.ops > this.limits.ops) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the proof has more than ${this.limits.ops} operations`) : "");
    this.work += workOf(op, length);
    if (this.work > this.limits.work) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the proof asks for too much to be computed") : "");
    const after = lengthAfter(op, length);
    if (after > MAX_MSG_LENGTH) this.over((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a message grew past the format's limit") : "");
    return after;
  }
}

function varuintLength(n: number): number {
  if (!Number.isSafeInteger(n) || n < 0) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a varuint is a non-negative integer") : "");
  let bytes = 1;
  for (let v = n; v >= 128; v = Math.floor(v / 128)) bytes += 1;
  return bytes;
}
const varbytesLength = (n: number): number => varuintLength(n) + n;

/** How many bytes an attestation's payload is, without writing it. */
function payloadLength(a: OtsAttestation): number {
  switch (a.kind) {
    case "pending": return varbytesLength(utf8(a.uri).length);
    case "bitcoin":
    case "litecoin": return varuintLength(a.height);
    case "ethereum":
    case "unknown": return a.payload.length;
  }
}

/** Counts a proof as it would be written, and as the reader would count it: by its operations, never by its messages. */
function measure(t: OtsTimestamp, length: number, meter: Meter, depth = 0): void {
  meter.nest(depth);
  meter.bytes(Math.max(0, t.attestations.length + t.ops.length - 1));
  for (const a of t.attestations) {
    meter.mark();
    meter.bytes(9 + varbytesLength(payloadLength(a)));
  }
  for (const { op, next } of t.ops) {
    const after = meter.op(op, length);
    meter.bytes(op.op === "append" || op.op === "prepend" ? 1 + varbytesLength(op.arg.length) : 1);
    measure(next, after, meter, depth + 1);
  }
}

/** Throws for a file past the limits above, as the reader would count it once it is written. */
function measureFile(file: OtsFile): void {
  const meter = new Meter(PROOF, "INVALID_INPUT");
  meter.bytes(OTS_MAGIC.length + 2 + file.digest.length);
  measure(file.timestamp, file.digest.length, meter);
}

/* ── bytes in, bytes out ───────────────────────────────────────────────── */

class Writer {
  private parts: number[] = [];
  byte(b: number): void {
    this.parts.push(b & 0xff);
  }
  bytes(b: Uint8Array): void {
    for (let i = 0; i < b.length; i++) this.parts.push(b[i]!);
  }
  varuint(value: number): void {
    if (!Number.isSafeInteger(value) || value < 0) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a varuint is a non-negative integer") : "");
    if (value === 0) {
      this.byte(0);
      return;
    }
    let v = value;
    while (v !== 0) {
      let b = v % 128;
      if (v > 127) b |= 0x80;
      this.byte(b);
      if (v <= 127) break;
      v = Math.floor(v / 128);
    }
  }
  varbytes(b: Uint8Array): void {
    this.varuint(b.length);
    this.bytes(b);
  }
  out(): Uint8Array {
    return Uint8Array.from(this.parts);
  }
}

class Reader {
  private pos = 0;
  private readonly buf: Uint8Array;
  /** Read from a plain Uint8Array over the same bytes: a Buffer's slices are views, and what is read here is a copy. */
  constructor(bytes: Uint8Array) {
    this.buf = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  get offset(): number {
    return this.pos;
  }
  eof(): boolean {
    return this.pos >= this.buf.length;
  }
  byte(): number {
    if (this.pos >= this.buf.length) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the proof ends early") : "");
    return this.buf[this.pos++]!;
  }
  bytes(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the proof ends early") : "");
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  varuint(): number {
    let value = 0;
    let shift = 1;
    for (;;) {
      const b = this.byte();
      value += (b & 0x7f) * shift;
      if ((b & 0x80) === 0) break;
      shift *= 128;
      if (shift > 2 ** 56) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a varuint is too long") : "");
    }
    if (!Number.isSafeInteger(value)) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a varuint is too large") : "");
    return value;
  }
  varbytes(max: number): Uint8Array {
    const n = this.varuint();
    if (n > max) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a length of ${n} exceeds ${max}`) : "");
    return this.bytes(n);
  }
}

function opTag(op: OtsOp): number {
  switch (op.op) {
    case "sha1": return TAG_SHA1;
    case "ripemd160": return TAG_RIPEMD160;
    case "sha256": return TAG_SHA256;
    case "keccak256": return TAG_KECCAK256;
    case "reverse": return TAG_REVERSE;
    case "hexlify": return TAG_HEXLIFY;
    case "append": return TAG_APPEND;
    case "prepend": return TAG_PREPEND;
  }
}

function opFromTag(tag: number, r: Reader): OtsOp {
  switch (tag) {
    case TAG_SHA1: return { op: "sha1" };
    case TAG_RIPEMD160: return { op: "ripemd160" };
    case TAG_SHA256: return { op: "sha256" };
    case TAG_KECCAK256: return { op: "keccak256" };
    case TAG_REVERSE: return { op: "reverse" };
    case TAG_HEXLIFY: return { op: "hexlify" };
    case TAG_APPEND: return { op: "append", arg: r.varbytes(MAX_MSG_LENGTH) };
    case TAG_PREPEND: return { op: "prepend", arg: r.varbytes(MAX_MSG_LENGTH) };
    default: throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`unknown operation tag 0x${tag.toString(16)}`) : "");
  }
}

const opArg = (op: OtsOp): Uint8Array => (op.op === "append" || op.op === "prepend" ? op.arg : new Uint8Array(0));

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}
/** The reference client's order: by tag, then by argument. */
const compareOps = (a: OtsOp, b: OtsOp): number => opTag(a) - opTag(b) || compareBytes(opArg(a), opArg(b));

function attestationTag(a: OtsAttestation): string {
  switch (a.kind) {
    case "pending": return ATTESTATION_TAG_PENDING;
    case "bitcoin": return ATTESTATION_TAG_BITCOIN;
    case "litecoin": return ATTESTATION_TAG_LITECOIN;
    case "ethereum": return ATTESTATION_TAG_ETHEREUM;
    case "unknown": return a.tagHex;
  }
}
function attestationPayload(a: OtsAttestation): Uint8Array {
  const w = new Writer();
  switch (a.kind) {
    case "pending": w.varbytes(utf8(a.uri)); break;
    case "bitcoin":
    case "litecoin": w.varuint(a.height); break;
    case "ethereum":
    case "unknown": w.bytes(a.payload); break;
  }
  return w.out();
}
/** The reference client's order: by tag bytes, then by the attestation's own order (uri, height, payload). */
function compareAttestations(a: OtsAttestation, b: OtsAttestation): number {
  const byTag = compareBytes(hexToBytes(attestationTag(a)), hexToBytes(attestationTag(b)));
  if (byTag !== 0) return byTag;
  if (a.kind === "pending" && b.kind === "pending") return compareBytes(utf8(a.uri), utf8(b.uri));
  if ((a.kind === "bitcoin" || a.kind === "litecoin") && (b.kind === "bitcoin" || b.kind === "litecoin")) return a.height - b.height;
  return compareBytes(attestationPayload(a), attestationPayload(b));
}

function writeAttestation(w: Writer, a: OtsAttestation): void {
  w.bytes(hexToBytes(attestationTag(a)));
  w.varbytes(attestationPayload(a));
}

function readAttestation(r: Reader): OtsAttestation {
  const tagHex = bytesToHex(r.bytes(8));
  const payload = r.varbytes(MAX_ATTESTATION_PAYLOAD);
  const p = new Reader(payload);
  if (tagHex === ATTESTATION_TAG_PENDING) {
    const uri = dec.decode(p.varbytes(MAX_URI_LENGTH));
    if (!p.eof()) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a pending attestation carries only its URI") : "");
    if (!/^[A-Za-z0-9._/:-]+$/.test(uri)) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a calendar URI holds only letters, digits and ._/:-") : "");
    return { kind: "pending", uri };
  }
  if (tagHex === ATTESTATION_TAG_BITCOIN || tagHex === ATTESTATION_TAG_LITECOIN) {
    const height = p.varuint();
    if (!p.eof()) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a block attestation carries only its height") : "");
    return { kind: tagHex === ATTESTATION_TAG_BITCOIN ? "bitcoin" : "litecoin", height };
  }
  if (tagHex === ATTESTATION_TAG_ETHEREUM) return { kind: "ethereum", payload };
  return { kind: "unknown", tagHex, payload };
}

function writeTimestamp(w: Writer, t: OtsTimestamp): void {
  if (t.attestations.length === 0 && t.ops.length === 0) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an empty timestamp cannot be written") : "");
  const atts = [...t.attestations].sort(compareAttestations);
  for (const a of atts.slice(0, -1)) {
    w.byte(0xff);
    w.byte(0x00);
    writeAttestation(w, a);
  }
  if (t.ops.length === 0) {
    w.byte(0x00);
    writeAttestation(w, atts[atts.length - 1]!);
    return;
  }
  if (atts.length > 0) {
    w.byte(0xff);
    w.byte(0x00);
    writeAttestation(w, atts[atts.length - 1]!);
  }
  const ops = [...t.ops].sort((a, b) => compareOps(a.op, b.op));
  for (const { op, next } of ops.slice(0, -1)) {
    w.byte(0xff);
    writeOp(w, op);
    writeTimestamp(w, next);
  }
  const last = ops[ops.length - 1]!;
  writeOp(w, last.op);
  writeTimestamp(w, last.next);
}

function writeOp(w: Writer, op: OtsOp): void {
  w.byte(opTag(op));
  if (op.op === "append" || op.op === "prepend") w.varbytes(op.arg);
}

/** Apply one operation. Null for an operation this file does not implement. */
export async function applyOtsOp(op: OtsOp, msg: Uint8Array): Promise<Uint8Array | null> {
  switch (op.op) {
    case "sha256": return new Uint8Array(await crypto.subtle.digest("SHA-256", msg as unknown as BufferSource));
    case "sha1": return new Uint8Array(await crypto.subtle.digest("SHA-1", msg as unknown as BufferSource));
    case "ripemd160": return ripemd160(msg);
    case "keccak256": return null;
    case "reverse": return Uint8Array.from(msg).reverse();
    case "hexlify":
      if (2 * msg.length > MAX_MSG_LENGTH) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a message grew past the format's limit") : "");
      return utf8(bytesToHex(msg));
    case "append": return concat(msg, op.arg);
    case "prepend": return concat(op.arg, msg);
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  if (out.length > MAX_MSG_LENGTH) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a message grew past the format's limit") : "");
  return out;
}

async function readTimestamp(r: Reader, msg: Uint8Array, meter: Meter, depth: number): Promise<OtsTimestamp> {
  meter.nest(depth);
  const t: OtsTimestamp = { msg, attestations: [], ops: [] };
  const tagOrAttestation = async (tag: number): Promise<void> => {
    if (tag === 0x00) {
      meter.mark();
      t.attestations.push(readAttestation(r));
      return;
    }
    const op = opFromTag(tag, r);
    meter.op(op, msg.length);
    // An unimplemented operation still has to be read past: its branch is kept with a sentinel message.
    const result = (await applyOtsOp(op, msg)) ?? new Uint8Array(0);
    t.ops.push({ op, next: await readTimestamp(r, result, meter, depth + 1) });
  };
  let tag = r.byte();
  while (tag === 0xff) {
    await tagOrAttestation(r.byte());
    tag = r.byte();
  }
  await tagOrAttestation(tag);
  return t;
}

/** Write a detached proof in the standard format. Throws for one past the limits: the reader would not read it back. */
export function serializeOts(file: OtsFile): Uint8Array {
  measureFile(file);
  const w = new Writer();
  w.bytes(OTS_MAGIC);
  w.varuint(OTS_MAJOR_VERSION);
  w.byte(opTag({ op: file.hashOp }));
  w.bytes(file.digest);
  writeTimestamp(w, file.timestamp);
  return w.out();
}

/** What a detached proof is over: its first bytes, read without computing anything. */
function readHead(r: Reader): Pick<OtsFile, "hashOp" | "digest"> {
  if (compareBytes(r.bytes(OTS_MAGIC.length), OTS_MAGIC) !== 0) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("not an OpenTimestamps proof (bad magic)") : "");
  const version = r.varuint();
  if (version !== OTS_MAJOR_VERSION) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`OpenTimestamps major version ${version} is not read here`) : "");
  const tag = r.byte();
  const hashOp = tag === TAG_SHA256 ? "sha256" : tag === TAG_SHA1 ? "sha1" : tag === TAG_RIPEMD160 ? "ripemd160" : tag === TAG_KECCAK256 ? "keccak256" : null;
  if (hashOp === null) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the file hash operation is not a hash") : "");
  return { hashOp, digest: r.bytes(hashOp === "sha256" || hashOp === "keccak256" ? 32 : 20) };
}

/** Read a detached proof. Throws `AttestError` for anything that is not one, or is past the limits. */
export async function parseOts(bytes: Uint8Array): Promise<OtsFile> {
  const meter = new Meter(PROOF, "MALFORMED_PAYLOAD");
  meter.bytes(bytes.length);
  const r = new Reader(bytes);
  const { hashOp, digest } = readHead(r);
  const timestamp = await readTimestamp(r, digest, meter, 0);
  if (!r.eof()) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("trailing bytes after the proof") : "");
  return { hashOp, digest, timestamp };
}

/**
 * Read a bare timestamp (what a calendar answers), starting from `msg`. Throws as `parseOts` does, and for what the
 * reference client would not read: an answer is kept in a proof that others check with their own tools.
 */
export async function parseOtsTimestamp(bytes: Uint8Array, msg: Uint8Array): Promise<OtsTimestamp> {
  return readBare(bytes, msg, PROOF);
}

async function readBare(bytes: Uint8Array, msg: Uint8Array, limits: OtsLimits): Promise<OtsTimestamp> {
  const meter = new Meter(limits, "MALFORMED_PAYLOAD");
  meter.bytes(bytes.length);
  const r = new Reader(bytes);
  const t = await readTimestamp(r, msg, meter, 0);
  if (!r.eof()) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("trailing bytes after the timestamp") : "");
  assertStandard(t, msg.length);
  return t;
}

/** The block an attestation names, of whichever chain: past any there can be when it is no number, and null when it names none. */
function heightOf(a: OtsAttestation): number | null {
  if (a.kind === "bitcoin" || a.kind === "litecoin") return a.height;
  if (a.kind !== "ethereum") return null;
  try {
    const r = new Reader(a.payload);
    const height = r.varuint();
    return r.eof() ? height : Number.POSITIVE_INFINITY;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return Number.POSITIVE_INFINITY;
  }
}

/**
 * Throws for what this file reads and the reference client does not. It refuses a whole proof for one such part, so one
 * calendar's answer would take every other calendar's with it, for everybody who checks with the standard's own tool.
 */
function assertStandard(t: OtsTimestamp, length: number): void {
  const refuse = (why: string): never => {
    throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the reference client would not read this: ${why}`) : "");
  };
  for (const a of t.attestations) if ((heightOf(a) ?? 0) > MAX_HEIGHT) refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an attestation names no block there can be") : "");
  const seen = new Set<string>();
  for (const { op, next } of t.ops) {
    const key = opKey(op);
    if (seen.has(key)) refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an operation is repeated") : "");
    seen.add(key);
    if ((op.op === "append" || op.op === "prepend") && op.arg.length === 0) refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an argument is empty") : "");
    const after = op.op === "keccak256" ? 32 : lengthAfter(op, length);
    if (after > MAX_MSG_LENGTH) refuse((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a message grew past the format's limit") : "");
    assertStandard(next, after);
  }
}

/* ── merging ───────────────────────────────────────────────────────────── */

const attestationKey = (a: OtsAttestation): string => `${attestationTag(a)} ${bytesToHex(attestationPayload(a))}`;
const opKey = (op: OtsOp): string => `${opTag(op)} ${bytesToHex(opArg(op))}`;

/** What a node holds, to be looked up: its attestations, and where each of its operations leads. */
interface NodeIndex {
  readonly attestations: Set<string>;
  readonly ops: Map<string, OtsTimestamp>;
}
function indexOf(t: OtsTimestamp): NodeIndex {
  const ops = new Map<string, OtsTimestamp>();
  for (const { op, next } of t.ops) {
    const key = opKey(op);
    if (!ops.has(key)) ops.set(key, next);
  }
  return { attestations: new Set(t.attestations.map(attestationKey)), ops };
}

/**
 * Unite `other` into `into`, whole or not at all: when the messages differ anywhere, or `fits` throws once it is done,
 * everything added is taken off again. Each thing is looked up, never compared with every other.
 */
function graft(into: OtsTimestamp, other: OtsTimestamp, fits: () => void): void {
  const added: { pop(): unknown }[] = [];
  const indexes = new Map<OtsTimestamp, NodeIndex>();
  const unite = (mine: OtsTimestamp, theirs: OtsTimestamp): void => {
    if (compareBytes(mine.msg, theirs.msg) !== 0) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("timestamps over different messages cannot be merged") : "");
    let index = indexes.get(mine);
    if (index === undefined) indexes.set(mine, (index = indexOf(mine)));
    for (const a of theirs.attestations) {
      const key = attestationKey(a);
      if (index.attestations.has(key)) continue;
      index.attestations.add(key);
      mine.attestations.push(a);
      added.push(mine.attestations);
    }
    for (const { op, next } of theirs.ops) {
      const key = opKey(op);
      const at = index.ops.get(key);
      if (at !== undefined) {
        unite(at, next);
        continue;
      }
      index.ops.set(key, next);
      mine.ops.push({ op, next });
      added.push(mine.ops);
    }
  };
  try {
    unite(into, other);
    fits();
  } catch (e) {
    for (const list of added.reverse()) list.pop();
    throw e;
  }
}

/**
 * Merge `other` into `into` (the same message): attestations united, operations shared. Throws, and leaves both as they
 * were, when the two are over different messages or the result would be past what one proof may hold.
 */
export function mergeOtsTimestamps(into: OtsTimestamp, other: OtsTimestamp): void {
  measure(other, other.msg.length, new Meter(PROOF, "INVALID_INPUT"));
  graft(into, other, () => measure(into, into.msg.length, new Meter(PROOF, "INVALID_INPUT")));
}

/* ── walking a proof ───────────────────────────────────────────────────── */

export interface OtsLeaf {
  readonly attestation: OtsAttestation;
  /** The message the attestation is over — for Bitcoin, the block's Merkle root the operations reach. */
  readonly msg: Uint8Array;
  /** An operation on the way this file could not compute; the message is then not known. */
  readonly unsupportedOp: OtsOp["op"] | null;
}

/** Every attestation in the proof, with the message it is over. */
export function otsLeaves(t: OtsTimestamp, unsupported: OtsOp["op"] | null = null): OtsLeaf[] {
  const out: OtsLeaf[] = [];
  for (const a of t.attestations) out.push({ attestation: a, msg: t.msg, unsupportedOp: unsupported });
  for (const { op, next } of t.ops) out.push(...otsLeaves(next, unsupported ?? (op.op === "keccak256" ? "keccak256" : null)));
  return out;
}

/* ── Bitcoin headers ───────────────────────────────────────────────────── */

export interface BitcoinHeader {
  readonly height: number;
  /** The 80 header bytes, hex. */
  readonly headerHex: string;
}

/** Headers claiming less work than this could be mined cheaply by a forger (the decision log's anchors use the same floor). */
export const MIN_BLOCK_WORK_BITS = 64;

export interface CheckedBitcoinHeader {
  readonly hashHex: string;
  readonly merkleRoot: Uint8Array;
  readonly timeUnix: number;
}

async function sha256d(bytes: Uint8Array): Promise<Uint8Array> {
  const once = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", once));
}

/** Proof-of-work and field extraction for an 80-byte block header. Throws when the header does not stand on its own. */
export async function checkBitcoinHeader(headerHex: string, minWorkBits: number = MIN_BLOCK_WORK_BITS): Promise<CheckedBitcoinHeader> {
  if (typeof headerHex !== "string" || !/^[0-9a-f]{160}$/.test(headerHex)) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a block header is 80 bytes, as 160 lowercase hex characters") : "");
  const raw = hexToBytes(headerHex);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const bits = view.getUint32(72, true);
  const exp = bits >>> 24;
  const mant = bits & 0x7fffff;
  if ((bits & 0x800000) !== 0 || mant === 0) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("invalid difficulty field") : "");
  const target = exp >= 3 ? BigInt(mant) << BigInt(8 * (exp - 3)) : BigInt(mant) >> BigInt(8 * (3 - exp));
  // Judge the work the header CLAIMS (its target), not its hash, which can be lucky.
  if (target >= 1n << BigInt(256 - minWorkBits)) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the header claims less than ${minWorkBits} bits of work — a forger could mine it cheaply`) : "");
  const hash = await sha256d(raw);
  const asNumber = BigInt("0x" + bytesToHex(hash.slice().reverse()));
  if (asNumber > target) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the header does not meet its own proof-of-work target") : "");
  return { hashHex: bytesToHex(hash.slice().reverse()), merkleRoot: raw.slice(36, 68), timeUnix: view.getUint32(68, true) };
}

/* ── the verdict ───────────────────────────────────────────────────────── */

/**
 * Verify a proof over `digestHex` offline. `final` needs a supplied, valid block
 * header whose Merkle root the operations reach; `pending` means the calendars
 * only; `unchecked` names the block whose header was not supplied, or the
 * operation this file cannot compute. Throws nothing but the runtime's own failure to make room (KS-B2).
 */
export async function verifyOpenTimestamps(bytes: Uint8Array, digestHex: string, opts: { readonly headers?: readonly BitcoinHeader[] } = {}): Promise<WitnessVerdict> {
  const verdict = (state: WitnessVerdict["state"], digestOk: boolean, by: string, detail: string, timeUnix: number | null = null): WitnessVerdict => ({
    kind: "opentimestamps",
    state,
    timeUnix,
    digestOk,
    by,
    detail,
  });
  let file: OtsFile;
  try {
    // A proof over something else is not computed at all.
    const { hashOp, digest } = readHead(new Reader(bytes));
    if (hashOp !== "sha256") return verdict("invalid", false, "nobody", "the proof is not over a SHA-256 digest");
    if (bytesToHex(digest) !== digestHex) return verdict("invalid", false, "nobody", `the proof is over ${bytesToHex(digest).slice(0, 16)}…, not ${digestHex.slice(0, 16)}…`);
    file = await parseOts(bytes);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return verdict("invalid", false, "nobody", `cannot read the proof: ${e instanceof Error ? e.message : String(e)}`);
  }

  const leaves = otsLeaves(file.timestamp);
  const pending: string[] = [];
  const waiting: number[] = [];
  const good: { timeUnix: number; height: number }[] = [];
  const problems: string[] = [];
  let unsupported: string | null = null;
  for (const leaf of leaves) {
    const a = leaf.attestation;
    if (leaf.unsupportedOp !== null) {
      unsupported = leaf.unsupportedOp;
      continue;
    }
    if (a.kind === "pending") {
      pending.push(a.uri.replace(/^https?:\/\//, ""));
      continue;
    }
    if (a.kind !== "bitcoin") continue; // other chains are not witnesses here (d89: Bitcoin through OpenTimestamps)
    const header = (opts.headers ?? []).find((h) => h.height === a.height);
    if (header === undefined) {
      waiting.push(a.height);
      continue;
    }
    try {
      const checked = await checkBitcoinHeader(header.headerHex);
      if (leaf.msg.length !== 32 || compareBytes(leaf.msg, checked.merkleRoot) !== 0) {
        problems.push(`block ${a.height}: the operations do not reach the header's Merkle root`);
        continue;
      }
      good.push({ timeUnix: checked.timeUnix, height: a.height });
    } catch (e) {
      rethrowIfOutOfRoom(e);
      problems.push(`block ${a.height}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (good.length > 0) {
    const best = good.reduce((x, y) => (y.timeUnix < x.timeUnix ? y : x));
    const note = problems.length > 0 ? ` (also failed: ${problems.join("; ")})` : "";
    return verdict("final", true, `Bitcoin block ${best.height}`, `the operations reach block ${best.height}'s Merkle root; the block's time is ${new Date(best.timeUnix * 1000).toISOString()} — a block's time can be off by up to about two hours${note}`, best.timeUnix);
  }
  if (problems.length > 0) return verdict("invalid", true, "nobody", problems.join("; "));
  if (waiting.length > 0) return verdict("unchecked", true, `Bitcoin block ${Math.min(...waiting)}`, `attested in Bitcoin block ${Math.min(...waiting)}, whose header was not supplied — give the checker the 80-byte header to finish`);
  if (unsupported !== null) return verdict("unchecked", true, "nobody", `the proof uses an operation this checker does not compute (${unsupported})`);
  if (pending.length > 0) return verdict("pending", true, `calendars ${[...new Set(pending)].sort().join(", ")}`, "waiting for a Bitcoin confirmation; upgrade the proof once a block has it");
  return verdict("invalid", true, "nobody", "the proof carries no attestation");
}

/* ── the calendars (the only networked functions here; `fetch` is injected) ── */

/** The reference client's defaults: aggregators run by independent operators. */
export const DEFAULT_OTS_CALENDARS: readonly string[] = [
  "https://a.pool.opentimestamps.org",
  "https://b.pool.opentimestamps.org",
  "https://a.pool.eternitywall.com",
  "https://ots.btc.catallaxy.com",
];
/** The calendars a proof may be upgraded from. */
export const KNOWN_OTS_CALENDARS: readonly string[] = [
  "https://alice.btc.calendar.opentimestamps.org",
  "https://bob.btc.calendar.opentimestamps.org",
  "https://finney.calendar.eternitywall.com",
  "https://btc.calendar.catallaxy.com",
];
export const DEFAULT_MIN_OTS_CALENDARS = 2;

export type FetchBytes = (url: string, init: { method: "GET" | "POST"; body?: Uint8Array; headers: Record<string, string> }) => Promise<{ ok: boolean; status: number; bytes(): Promise<Uint8Array> }>;

export interface StampOpenTimestampsOptions {
  readonly fetch: FetchBytes;
  readonly calendars?: readonly string[];
  readonly minCalendars?: number;
  /** 16 bytes; random when omitted. Tests pass one so the file is reproducible. */
  readonly nonce?: Uint8Array;
}

export interface StampedOpenTimestamps {
  readonly ots: Uint8Array;
  readonly file: OtsFile;
  readonly accepted: readonly string[];
  readonly problems: readonly string[];
}

const baseOf = (uri: string): string => {
  let end = uri.length;
  while (end > 0 && uri[end - 1] === "/") end -= 1;
  return uri.slice(0, end);
};
const wordsOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/**
 * What of an answer leads to attestations of one kind, by operations this file computes, and nothing else of it. Null when
 * nothing does. A stamp keeps promises and an upgrade keeps blocks: whatever else an answer holds would be in the way of
 * somebody who reads the proof, or asks about it.
 */
function leadingTo(t: OtsTimestamp, kind: OtsAttestation["kind"]): OtsTimestamp | null {
  const attestations = t.attestations.filter((a) => a.kind === kind);
  const ops = t.ops.flatMap(({ op, next }) => {
    const kept = op.op === "keccak256" ? null : leadingTo(next, kind);
    return kept === null ? [] : [{ op, next: kept }];
  });
  return attestations.length + ops.length === 0 ? null : { msg: t.msg, attestations, ops };
}

/**
 * Commit a SHA-256 digest to the calendars, as `ots stamp` does: a random nonce
 * appended so the calendars learn nothing about neighbouring digests, SHA-256 of
 * that, and the result submitted to each calendar. At least `minCalendars`
 * must accept, each with a promise of a block. The calendars receive 32 bytes
 * and nothing else (d27). An answer past the limits, one that promises nothing
 * or too much, or one that names a block a moment after it was asked, is a
 * problem of that calendar's and spoils no other's. How long a calendar may
 * take, how much it may send and where it may send you on to is the `fetch`'s
 * to say.
 */
export async function stampOpenTimestamps(digestHex: string, opts: StampOpenTimestampsOptions): Promise<StampedOpenTimestamps> {
  if (!/^[0-9a-f]{64}$/.test(digestHex)) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a digest is 64 lowercase hex characters") : "");
  const digest = hexToBytes(digestHex);
  const nonce = opts.nonce ?? crypto.getRandomValues(new Uint8Array(16));
  if (nonce.length !== 16) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the nonce is 16 bytes") : "");
  const appended: OtsTimestamp = { msg: concat(digest, nonce), attestations: [], ops: [] };
  const commitmentMsg = (await applyOtsOp({ op: "sha256" }, appended.msg))!;
  const commitment: OtsTimestamp = { msg: commitmentMsg, attestations: [], ops: [] };
  appended.ops.push({ op: { op: "sha256" }, next: commitment });
  const root: OtsTimestamp = { msg: digest, attestations: [], ops: [{ op: { op: "append", arg: nonce }, next: appended }] };

  const calendars = opts.calendars ?? DEFAULT_OTS_CALENDARS;
  const accepted: string[] = [];
  const problems: string[] = [];
  const results = await Promise.all(
    calendars.map(async (cal) => {
      const base = baseOf(cal);
      try {
        const res = await opts.fetch(`${base}/digest`, { method: "POST", body: commitmentMsg, headers: { Accept: "application/vnd.opentimestamps.v1", "Content-Type": "application/x-www-form-urlencoded" } });
        if (!res.ok) return { base, error: `HTTP ${res.status}` };
        const given = await readBare(await res.bytes(), commitmentMsg, ANSWER);
        // No block can hold what was made up a moment ago, and a proof that names one reads as if it were finished.
        if (otsLeaves(given).some((l) => l.attestation.kind === "bitcoin")) return { base, error: "it named a block a moment after it was asked" };
        const stamp = leadingTo(given, "pending");
        if (stamp === null) return { base, error: "it promised nothing" };
        if (otsLeaves(stamp).length > MAX_PROMISES) return { base, error: `it made more than ${MAX_PROMISES} promises` };
        return { base, stamp };
      } catch (e) {
        return { base, error: wordsOf(e) };
      }
    }),
  );
  const file: OtsFile = { hashOp: "sha256", digest, timestamp: root };
  for (const r of results) {
    if (!("stamp" in r) || r.stamp === undefined) {
      problems.push(`${r.base}: ${"error" in r ? r.error : "no answer"}`);
      continue;
    }
    try {
      graft(commitment, r.stamp, () => measureFile(file));
      accepted.push(r.base);
    } catch (e) {
      problems.push(`${r.base}: ${wordsOf(e)}`);
    }
  }
  const min = opts.minCalendars ?? DEFAULT_MIN_OTS_CALENDARS;
  if (accepted.length < min) throw new AttestError("IO_ERROR", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`only ${accepted.length} calendar(s) accepted the digest, need ${min}: ${problems.join("; ")}`) : "");
  return { ots: serializeOts(file), file, accepted, problems };
}

export interface UpgradedOpenTimestamps {
  readonly ots: Uint8Array;
  readonly changed: boolean;
  readonly notes: readonly string[];
}

/** A calendar's promise of a block, where it is in the proof. */
interface Promised {
  readonly at: OtsTimestamp;
  readonly base: string;
  /** An operation on the way that this file could not compute: the message is then not known. */
  readonly unsupportedOp: OtsOp["op"] | null;
  /** Whether the place leads to a block already. */
  readonly answered: boolean;
}

function promisesOf(t: OtsTimestamp, unsupported: OtsOp["op"] | null = null): Promised[] {
  const marks = t.attestations.filter((a) => a.kind === "pending");
  const answered = marks.length > 0 && otsLeaves(t).some((l) => l.attestation.kind === "bitcoin");
  const here = marks.map((a) => ({ at: t, base: baseOf(a.uri), unsupportedOp: unsupported, answered }));
  return [...here, ...t.ops.flatMap(({ op, next }) => promisesOf(next, unsupported ?? (op.op === "keccak256" ? "keccak256" : null)))];
}

/**
 * Put a calendar's block into the proof, whole or not at all. Nothing in a proof says whose a block is, so that a calendar
 * has answered is known only by what it no longer promises: when the place led to a block before, the promise is taken off.
 * So a first answer that does not stand can be put right once, and a calendar that answers differently each time cannot go
 * on. Nobody else's promise is touched, whatever the answer holds.
 */
function settle({ at, base, answered }: Promised, block: OtsTimestamp, fits: () => void): void {
  const before = [...at.attestations];
  if (answered) at.attestations.splice(0, before.length, ...before.filter((a) => a.kind !== "pending" || baseOf(a.uri) !== base));
  try {
    graft(at, block, fits);
  } catch (e) {
    at.attestations.splice(0, at.attestations.length, ...before);
    throw e;
  }
}

/**
 * Ask the calendars a pending proof names for their Bitcoin attestation; keep the proof as it was when none has one yet.
 * What is asked is fixed before anything is: the promises the proof came with, each question once, and nothing an answer
 * brought. Of an answer, what leads to a block is kept, one answer of each calendar's a time. An answer past the limits, or
 * one that would put the proof past them, is named in `notes` and changes nothing.
 */
export async function upgradeOpenTimestamps(bytes: Uint8Array, opts: { readonly fetch: FetchBytes; readonly knownCalendars?: readonly string[] }): Promise<UpgradedOpenTimestamps> {
  const file = await parseOts(bytes);
  const known = opts.knownCalendars ?? KNOWN_OTS_CALENDARS;
  const notes: string[] = [];
  const asked = new Set<string>();
  const kept = new Set<string>();
  for (const promise of promisesOf(file.timestamp)) {
    const { at, base, unsupportedOp } = promise;
    if (kept.has(base)) continue;
    if (!known.includes(base)) {
      notes.push(`skipped ${base} (not a known calendar)`);
      continue;
    }
    const name = base.replace(/^https?:\/\//, "");
    if (unsupportedOp !== null) {
      notes.push(`${name}: not asked (the proof uses ${unsupportedOp}, so what it was given is not known here)`);
      continue;
    }
    if (at.msg.length > MAX_ASKED) {
      notes.push(`${name}: not asked (${at.msg.length} bytes are not a calendar's commitment)`);
      continue;
    }
    const url = `${base}/timestamp/${bytesToHex(at.msg)}`;
    if (asked.has(url)) continue;
    asked.add(url);
    try {
      const res = await opts.fetch(url, { method: "GET", headers: { Accept: "application/vnd.opentimestamps.v1" } });
      if (!res.ok) {
        notes.push(`${name}: HTTP ${res.status}`);
        continue;
      }
      const block = leadingTo(await readBare(await res.bytes(), at.msg, ANSWER), "bitcoin");
      if (block === null) {
        notes.push(`${name}: not in a block yet`);
        continue;
      }
      settle(promise, block, () => measureFile(file));
      kept.add(base);
    } catch (e) {
      notes.push(`${name}: ${wordsOf(e)}`);
    }
  }
  const changed = kept.size > 0;
  return { ots: changed ? serializeOts(file) : bytes, changed, notes };
}
