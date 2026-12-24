/**
 * The phone's unzipper (KS-W1; ADR-0049's note of 2026-12-24). React Native has no `DecompressionStream`, so the wallet
 * hands attest this one for the status lists it reads. A list may be anybody's, so:
 *
 * - **It stops.** What the file says of its own length is all the room there is, and that is refused past `mostBytes`,
 *   before anything is unpacked. What a block costs is in proportion to its own bytes and to what it gives.
 * - **It gives a whole list or none.** One gzip member and nothing after it; the header's own sum where it has one; and
 *   at the end the CRC-32 and the length, which are what tell a list cut short from a whole one.
 * - **It refuses what zlib refuses,** so a phone reads no list another reader says is broken (`test/ks-w1-unzip.test.ts`
 *   holds the two to each other).
 *
 * RFC 1952 for the file, RFC 1951 for what is packed in it. The codes are read a bit at a time by their counts, as
 * RFC 1951 §3.2.2 builds them, so no table is made that a hostile block could ask for again and again.
 */

const NOT_WHOLE = "the packed bytes end before the list does";

/** Codes by length, and their symbols in the order the codes come (RFC 1951 §3.2.2). */
interface Codes {
  readonly count: Uint16Array;
  readonly symbol: Uint16Array;
}
const codes = (most: number): Codes => ({ count: new Uint16Array(16), symbol: new Uint16Array(most) });

const starts = new Uint16Array(16);

/** Build from the lengths in `lens[from … from + n)`. What it gives is how many codes are left over: 0 is all given, below 0 is too many. */
function build(into: Codes, lens: Uint8Array, from: number, n: number): number {
  into.count.fill(0);
  for (let i = 0; i < n; i++) into.count[lens[from + i]!]!++;
  let left = 1;
  for (let len = 1; len <= 15; len++) {
    left = left * 2 - into.count[len]!;
    if (left < 0) return left;
  }
  starts[1] = 0;
  for (let len = 1; len < 15; len++) starts[len + 1] = starts[len]! + into.count[len]!;
  for (let i = 0; i < n; i++) if (lens[from + i] !== 0) into.symbol[starts[lens[from + i]!]!++] = i;
  // No code at all is a set nothing can be read by, and no fault until something is.
  return into.count[0] === n ? 0 : left;
}

const LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DISTANCE_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/** The order the lengths of the lengths' own codes come in (RFC 1951 §3.2.7). */
const LENGTHS_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

let fixed: { readonly literal: Codes; readonly distance: Codes } | null = null;
/** The codes RFC 1951 §3.2.6 fixes. */
function fixedCodes(): { readonly literal: Codes; readonly distance: Codes } {
  if (fixed === null) {
    const lens = new Uint8Array(288).fill(8, 0, 144).fill(9, 144, 256).fill(7, 256, 280).fill(8, 280, 288);
    fixed = { literal: codes(288), distance: codes(32) };
    build(fixed.literal, lens, 0, 288);
    build(fixed.distance, new Uint8Array(32).fill(5), 0, 32);
  }
  return fixed;
}

let crcTable: Uint32Array | null = null;
function crc32(bytes: Uint8Array): number {
  if (crcTable === null) {
    crcTable = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[i] = c;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = crcTable[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const uint32At = (b: Uint8Array, at: number): number => (b[at]! | (b[at + 1]! << 8) | (b[at + 2]! << 16) | (b[at + 3]! << 24)) >>> 0;

/** Where what is packed begins: past the header and whatever it carries (RFC 1952 §2.3). `end` is where the sums begin. */
function pastHeader(gz: Uint8Array, end: number): number {
  if (gz[0] !== 0x1f || gz[1] !== 0x8b || gz[2] !== 8) throw new Error("not gzip");
  const flags = gz[3]!;
  if ((flags & 0xe0) !== 0) throw new Error("a gzip header with a flag that is not defined");
  let at = 10;
  if (flags & 4) at += 2 + (gz[at]! | (gz[at + 1]! << 8));
  // A name, then a comment: each ends with a zero byte.
  for (const flag of [8, 16]) {
    if (!(flags & flag)) continue;
    while (at < end && gz[at] !== 0) at++;
    at++;
  }
  if (flags & 2) {
    if (at + 2 > end) throw new Error(NOT_WHOLE);
    if ((gz[at]! | (gz[at + 1]! << 8)) !== (crc32(gz.subarray(0, at)) & 0xffff)) throw new Error("the gzip header's sum is not its own");
    at += 2;
  }
  if (at > end) throw new Error(NOT_WHOLE);
  return at;
}

/** What is packed in `packed[at … end)`, into `out`, which it must fill. Gives where it ended. */
function inflateInto(out: Uint8Array, packed: Uint8Array, start: number, end: number): number {
  let at = start;
  let hold = 0; // bits taken from the bytes and not yet used, the next one lowest
  let held = 0;
  let filled = 0;

  const bits = (n: number): number => {
    while (held < n) {
      if (at >= end) throw new Error(NOT_WHOLE);
      hold |= packed[at++]! << held;
      held += 8;
    }
    const v = hold & ((1 << n) - 1);
    hold >>>= n;
    held -= n;
    return v;
  };
  const symbol = (by: Codes): number => {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= 15; len++) {
      if (held === 0) {
        if (at >= end) throw new Error(NOT_WHOLE);
        hold = packed[at++]!;
        held = 8;
      }
      code |= hold & 1;
      hold >>>= 1;
      held--;
      const count = by.count[len]!;
      if (code - count < first) return by.symbol[index + (code - first)]!;
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new Error("a code that stands for nothing");
  };
  const room = (n: number): void => {
    if (n > out.length - filled) throw new Error("longer than it says it is");
  };

  const lens = new Uint8Array(286 + 30 + 138);
  const own = { literal: codes(286), distance: codes(30), lengths: codes(19) };
  const readCodes = (): void => {
    const literals = bits(5) + 257;
    const distances = bits(5) + 1;
    const lengths = bits(4) + 4;
    if (literals > 286 || distances > 30) throw new Error("more codes than there are");
    lens.fill(0, 0, 19);
    for (let i = 0; i < lengths; i++) lens[LENGTHS_ORDER[i]!] = bits(3);
    if (build(own.lengths, lens, 0, 19) !== 0) throw new Error("the lengths' own codes are not a whole set");
    const all = literals + distances;
    for (let i = 0; i < all; ) {
      const s = symbol(own.lengths);
      if (s < 16) {
        lens[i++] = s;
        continue;
      }
      if (s === 16 && i === 0) throw new Error("a length again, with none before it");
      const again = s === 16 ? lens[i - 1]! : 0;
      const times = s === 16 ? 3 + bits(2) : s === 17 ? 3 + bits(3) : 11 + bits(7);
      if (i + times > all) throw new Error("more lengths than there are codes");
      lens.fill(again, i, i + times);
      i += times;
    }
    if (lens[256] === 0) throw new Error("a block with no end");
    // Codes may be left over only where there is one code, of one bit (RFC 1951 §3.2.7), as zlib has it.
    for (const [into, from, n] of [[own.literal, 0, literals], [own.distance, literals, distances]] as const) {
      const left = build(into, lens, from, n);
      if (left < 0 || (left > 0 && n - into.count[0]! !== into.count[1]!)) throw new Error("not a whole set of codes");
    }
  };

  for (let last = false; !last; ) {
    last = bits(1) === 1;
    const kind = bits(2);
    if (kind === 3) throw new Error("a kind of block there is not");
    if (kind === 0) {
      // Plain bytes, from the next whole byte. Never more than 7 bits are held here, so none is given back.
      hold = 0;
      held = 0;
      if (at + 4 > end) throw new Error(NOT_WHOLE);
      const length = packed[at]! | (packed[at + 1]! << 8);
      if ((length ^ 0xffff) !== (packed[at + 2]! | (packed[at + 3]! << 8))) throw new Error("a plain block whose length is not its own");
      at += 4;
      if (at + length > end) throw new Error(NOT_WHOLE);
      room(length);
      out.set(packed.subarray(at, at + length), filled);
      at += length;
      filled += length;
      continue;
    }
    if (kind === 2) readCodes();
    const { literal, distance } = kind === 1 ? fixedCodes() : own;
    for (;;) {
      const s = symbol(literal);
      if (s < 256) {
        room(1);
        out[filled++] = s;
        continue;
      }
      if (s === 256) break;
      if (s > 285) throw new Error("a length there is not");
      const length = LENGTH_BASE[s - 257]! + bits(LENGTH_EXTRA[s - 257]!);
      const d = symbol(distance);
      if (d > 29) throw new Error("a distance there is not");
      const back = DISTANCE_BASE[d]! + bits(DISTANCE_EXTRA[d]!);
      if (back > filled) throw new Error("a copy from before the start");
      room(length);
      // A byte at a time: a copy may reach into what it has just written.
      for (const stop = filled + length; filled < stop; filled++) out[filled] = out[filled - back]!;
    }
  }
  if (filled !== out.length) throw new Error("shorter than it says it is");
  return at;
}

/** Unpack one gzip file, to `mostBytes` at the most. Throws for one that is longer, or is not whole. */
export function gunzipWithin(gz: Uint8Array, mostBytes: number): Uint8Array {
  const end = gz.length - 8; // where the CRC-32 and the length begin
  if (end < 10) throw new Error(NOT_WHOLE);
  const says = uint32At(gz, end + 4);
  if (says > mostBytes) throw new Error(`more than ${mostBytes} bytes once unpacked`);
  const start = pastHeader(gz, end);
  const out = new Uint8Array(says);
  if (inflateInto(out, gz, start, end) !== end) throw new Error("something after the end of what is packed");
  if (crc32(out) !== uint32At(gz, end)) throw new Error("the sum at its end is not the list's");
  return out;
}
