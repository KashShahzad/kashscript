/**
 * KS-W1, step 6: the phone's unzipper stops at the bound. `expoInflate` is what the wallet hands attest on a phone, which
 * has no `DecompressionStream`. It is held here to zlib: the same bytes for a gzip zlib reads whole, a refusal for one it
 * refuses, and a refusal for one that says of itself what it does not hold.
 */

import { describe, expect, test } from "bun:test";
import { constants, crc32, createDeflateRaw, deflateRawSync, gunzipSync, gzipSync } from "node:zlib";
import { decodeStatusList, STATUS_LIST_MAX_BYTES } from "@kashscript/attest/holder";
import { expoInflate } from "../src/expo";

const LEAST = 16_384; // the least a status list may be: 131,072 entries of one bit
const GREATEST = STATUS_LIST_MAX_BYTES;
/** The time a hostile list may take here, in milliseconds. An honest list of the greatest size is held to it too. */
const WITHIN_MS = 2_000;

const HEADER = Uint8Array.from([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]);
const le32 = (n: number): Uint8Array => Uint8Array.from([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
function join(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
/** A gzip around these deflate bytes, whose end says what it is told to. */
const wrap = (deflate: Uint8Array, crc: number, length: number): Uint8Array => join(HEADER, deflate, le32(crc), le32(length));
const wrapHonest = (deflate: Uint8Array, holds: Uint8Array): Uint8Array => wrap(deflate, crc32(holds), holds.length);

/** `mib` MiB of zeros, packed a MiB at a time, so the test itself never holds them. */
async function zeros(mib: number): Promise<Uint8Array> {
  const one = new Uint8Array(1_048_576);
  const packer = createDeflateRaw();
  const parts: Uint8Array[] = [];
  packer.on("data", (part: Uint8Array) => parts.push(new Uint8Array(part)));
  const done = new Promise<void>((resolve, reject) => packer.on("end", resolve).on("error", reject));
  for (let i = 0; i < mib; i++) await new Promise<void>((next) => packer.write(one, () => next()));
  packer.end();
  await done;
  return join(...parts);
}

class Bits {
  readonly out: number[] = [];
  private byte = 0;
  private n = 0;
  put(value: number, bits: number): this {
    for (let i = 0; i < bits; i++) {
      this.byte |= ((value >>> i) & 1) << this.n;
      if (++this.n === 8) {
        this.out.push(this.byte);
        this.byte = 0;
        this.n = 0;
      }
    }
    return this;
  }
  end(): Uint8Array {
    while (this.n !== 0) this.put(0, 1);
    return Uint8Array.from(this.out);
  }
}
const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
/**
 * A dynamic block that holds nothing: its one symbol is its own end, `endBits` long. With 1 zlib reads it; with 15 zlib
 * refuses it, since the codes that length leaves are not all given.
 */
function emptyBlock(w: Bits, final: boolean, endBits: 1 | 15): void {
  w.put(final ? 1 : 0, 1).put(2, 2).put(0, 5).put(0, 5).put(14, 4);
  // Two lengths are used, 18 (a run of zeros) and `endBits`, and 0 for the distance: 18 in one bit, the others in two.
  const rest = [endBits, 0].sort((a, b) => a - b);
  for (const s of ORDER.slice(0, 18)) w.put(s === 18 ? 1 : rest.includes(s) ? 2 : 0, 3);
  const code = (s: number): void => void (s === 18 ? w.put(0, 1) : w.put(rest[0] === s ? 0b01 : 0b11, 2));
  code(18), w.put(127, 7), code(18), w.put(118 - 11, 7), code(endBits), code(0);
  w.put(0, endBits);
}
function emptyBlocks(bytes: number, endBits: 1 | 15): Uint8Array {
  const w = new Bits();
  while (w.out.length < bytes) emptyBlock(w, false, endBits);
  emptyBlock(w, true, endBits);
  return w.end();
}

function refused(gz: Uint8Array, most?: number): string {
  try {
    const out = expoInflate(gz, most) as Uint8Array;
    return `read, ${out.length} bytes`;
  } catch {
    return "refused";
  }
}
function timed<T>(what: () => T): { readonly answer: T; readonly ms: number } {
  const from = performance.now();
  const answer = what();
  return { answer, ms: performance.now() - from };
}

/** Bytes that do not pack, the same every run. */
function noise(length: number, seed = 1): Uint8Array {
  const out = new Uint8Array(length);
  let x = seed;
  for (let i = 0; i < length; i++) {
    x = (Math.imul(x, 1_103_515_245) + 12_345) >>> 0;
    out[i] = x >>> 16;
  }
  return out;
}
/** A list with every hundredth entry or so set, as a real one is. */
function sparse(length: number): Uint8Array {
  const out = new Uint8Array(length);
  const at = noise(length, 7);
  for (let i = 0; i < length; i++) if (at[i]! < 3) out[i] = 1 << (at[(i + 1) % length]! & 7);
  return out;
}

describe("KS-W1 step 6: a hostile list is refused, soon", () => {
  test("a long one that says it is of the least size", async () => {
    const gz = wrap(await zeros(40), 0, LEAST);
    const r = timed(() => refused(gz, GREATEST));
    expect(r.answer).toBe("refused");
    expect(r.ms).toBeLessThan(WITHIN_MS);
  });

  test("a long one that says it is of the greatest", async () => {
    const gz = wrap(await zeros(200), 0, GREATEST);
    const r = timed(() => refused(gz, GREATEST));
    expect(r.answer).toBe("refused");
    expect(r.ms).toBeLessThan(WITHIN_MS);
  });

  test("one longer than it says is left where it passes what it says, and not read on to its end", async () => {
    const least = (what: () => unknown): number => Math.min(...[1, 2, 3, 4, 5].map(() => timed(what).ms));
    const honest = wrapHonest(new Uint8Array(deflateRawSync(new Uint8Array(GREATEST))), new Uint8Array(GREATEST));
    const long = wrap(await zeros(100), 0, LEAST);
    expect(least(() => refused(long, GREATEST))).toBeLessThan(least(() => refused(honest, GREATEST)));
  });

  test("one of blocks that hold nothing, as long as attest takes one packed: refused where it says it holds something, and either way soon", () => {
    // attest reads 2,097,152 characters of base64url at the most, which are 1,572,864 bytes.
    for (const endBits of [1, 15] as const) {
      const gz = wrap(emptyBlocks(1_572_000, endBits), 0, LEAST);
      const r = timed(() => refused(gz, GREATEST));
      expect(r.answer).toBe("refused");
      expect(r.ms).toBeLessThan(WITHIN_MS);
    }
  });

  test("through attest's own reader, each is a list that does not decode", async () => {
    for (const gz of [wrap(await zeros(4), 0, LEAST), wrap(await zeros(4), 0, GREATEST)]) {
      const encoded = `u${Buffer.from(gz).toString("base64url")}`;
      expect(await decodeStatusList(encoded, { inflate: expoInflate }).then(() => "read", () => "refused")).toBe("refused");
    }
  });

  test("it stops at the bound it is given, and at attest's own when it is given none", () => {
    const list = sparse(LEAST);
    const gz = new Uint8Array(gzipSync(list));
    expect(refused(gz, LEAST)).toBe(`read, ${LEAST} bytes`);
    expect(refused(gz, LEAST - 1)).toBe("refused");
    expect(refused(new Uint8Array(gzipSync(new Uint8Array(GREATEST))))).toBe(`read, ${GREATEST} bytes`);
    expect(refused(new Uint8Array(gzipSync(new Uint8Array(GREATEST + 1))))).toBe("refused");
  });
});

describe("KS-W1 step 6: an honest list is read byte for byte", () => {
  const kinds: readonly (readonly [string, (n: number) => Uint8Array])[] = [
    ["empty", (n) => new Uint8Array(n)],
    ["with a few entries set", sparse],
    ["that does not pack", (n) => noise(n)],
  ];
  for (const [what, make] of kinds) {
    test(`a list ${what}, of the least size and of the greatest, at every level zlib has`, () => {
      for (const size of [LEAST, GREATEST]) {
        const list = make(size);
        for (const level of size === LEAST ? [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] : [0, 1, 6, 9]) {
          const gz = new Uint8Array(gzipSync(list, { level }));
          const r = timed(() => expoInflate(gz, GREATEST) as Uint8Array);
          expect(Buffer.compare(r.answer, list)).toBe(0);
          expect(r.ms).toBeLessThan(WITHIN_MS);
        }
      }
    });
  }

  test("each kind of block, and a file with a name, a comment, an extra field and a sum of its own in its header", () => {
    const text = new TextEncoder().encode("one text, one text, and one text again: ".repeat(40));
    for (const strategy of [constants.Z_DEFAULT_STRATEGY, constants.Z_FIXED, constants.Z_HUFFMAN_ONLY, constants.Z_RLE, constants.Z_FILTERED]) {
      const deflate = new Uint8Array(deflateRawSync(text, { strategy }));
      expect(Buffer.compare(expoInflate(wrapHonest(deflate, text)) as Uint8Array, text)).toBe(0);
    }
    const deflate = new Uint8Array(deflateRawSync(text));
    const head = Uint8Array.from([0x1f, 0x8b, 8, 0x1e, 0, 0, 0, 0, 0, 3, 2, 0, 9, 9, 0x61, 0, 0x62, 0]); // extra, name, comment, and the sum
    const sum = crc32(head) & 0xffff;
    const named = join(head, Uint8Array.from([sum & 255, sum >>> 8]), deflate, le32(crc32(text)), le32(text.length));
    expect(Buffer.compare(new Uint8Array(gunzipSync(named)), text)).toBe(0); // zlib reads it
    expect(Buffer.compare(expoInflate(named) as Uint8Array, text)).toBe(0);
    const wrongSum = named.slice();
    wrongSum[18]! ^= 1;
    expect(refused(wrongSum)).toBe("refused");
    expect(refused(join(Uint8Array.from([0x1f, 0x8b, 8, 0x20, 0, 0, 0, 0, 0, 3]), deflate, le32(crc32(text)), le32(text.length)))).toBe("refused"); // a flag nobody defined
  });

  test("nothing at all, packed, is nothing", () => {
    expect((expoInflate(new Uint8Array(gzipSync(new Uint8Array(0)))) as Uint8Array).length).toBe(0);
  });
});

describe("KS-W1 step 6: a list that is not whole is refused", () => {
  const list = sparse(LEAST);
  const gz = new Uint8Array(gzipSync(list));

  test("cut short anywhere, its last bytes too", () => {
    const cuts = [0, 1, 5, 9, 10, 11, 40, gz.length >> 1, gz.length - 9, gz.length - 8, gz.length - 5, gz.length - 4, gz.length - 1];
    for (const at of cuts) expect([at, refused(gz.subarray(0, at))]).toEqual([at, "refused"]);
  });

  test("whose end says another sum, or another length, than it holds", () => {
    const holds = new Uint8Array(deflateRawSync(list));
    expect(refused(wrap(holds, crc32(list) ^ 1, LEAST))).toBe("refused");
    expect(refused(wrap(holds, crc32(list), LEAST + 1))).toBe("refused");
    expect(refused(wrap(holds, crc32(list), LEAST - 1))).toBe("refused");
    expect(refused(wrap(holds, crc32(list), LEAST))).toBe(`read, ${LEAST} bytes`);
  });

  test("with anything after its end, a second gzip too, as a browser's own reader refuses it", () => {
    expect(refused(join(gz, Uint8Array.from([0])))).toBe("refused");
    expect(refused(join(gz, gz))).toBe("refused");
  });

  test("of codes zlib refuses: a block with no end, more codes than there are, fewer than there must be, a copy from before the start", () => {
    const cases: Record<string, Uint8Array> = {
      "blocks that hold nothing, whose one code is 15 bits long": emptyBlocks(200, 15),
      "a kind of block that is none": Uint8Array.from([7]),
      "a plain block whose length and its complement differ": Uint8Array.from([1, 1, 0, 0, 0, 65]),
      "a copy from before the start": new Bits().put(1, 1).put(1, 2).put(0b1000000, 7).put(0, 5).put(0, 7).end(),
      "a length no code names": new Bits().put(1, 1).put(1, 2).put(0b01100011, 8).put(0, 13).end(),
    };
    for (const [what, deflate] of Object.entries(cases)) {
      const it = wrap(deflate, 0, 0);
      expect([what, (() => { try { return `zlib reads ${gunzipSync(it).length}`; } catch { return "refused"; } })()]).toEqual([what, "refused"]);
      expect([what, refused(it)]).toEqual([what, "refused"]);
    }
  });

  test("each fault zlib refuses, in a file whose sums are right for what a reader that let it pass would give", () => {
    // The sums would refuse most of the faults above by themselves. Here they fit, so each is refused for what it is.
    const A = Uint8Array.of(65);
    const none = new Uint8Array(0);
    /** The codes a set of lengths gives (RFC 1951 §3.2.2), each written its first bit first. */
    const codesOf = (lens: Readonly<Record<number, number>>): ((w: Bits, s: number) => void) => {
      const of = new Map<number, string>();
      let next = 0;
      for (let len = 1; len <= 15; len++) {
        for (const s of Object.keys(lens).map(Number).sort((a, b) => a - b)) if (lens[s] === len) of.set(s, (next++).toString(2).padStart(len, "0"));
        next <<= 1;
      }
      return (w, s) => void [...of.get(s)!].forEach((bit) => w.put(Number(bit), 1));
    };
    /** A block with codes of its own: how many of each kind it says, its lengths' own lengths, and what stands for the lengths. */
    const dynamic = (w: Bits, final: boolean, says: { literals?: number; distances?: number }, own: Readonly<Record<number, number>>, lengths: (code: (s: number, extra?: number) => void) => void): void => {
      w.put(final ? 1 : 0, 1).put(2, 2).put((says.literals ?? 257) - 257, 5).put((says.distances ?? 1) - 1, 5).put(15, 4);
      for (const s of ORDER) w.put(own[s] ?? 0, 3);
      const code = codesOf(own);
      lengths((s, extra) => {
        code(w, s);
        if (extra !== undefined) w.put(extra - (s === 16 ? 3 : s === 17 ? 3 : 11), s === 16 ? 2 : s === 17 ? 3 : 7);
      });
    };
    const read = codesOf({ 65: 1, 256: 1 }); // the two codes each of these blocks reads by
    const body = (w: Bits): Uint8Array => (read(w, 65), read(w, 256), w.end());
    const OWN = { 0: 2, 1: 2, 16: 2, 18: 2 }; // a whole set
    type Say = (s: number, extra?: number) => void;
    const toA = (say: Say): void => (say(18, 65), say(1), say(18, 138), say(18, 52)); // 65 zeros, `A`, then 190 to the end's own
    const usual = (say: Say): void => (toA(say), say(1), say(0));

    const whole = new Bits();
    dynamic(whole, true, {}, OWN, usual);
    expect(refused(wrapHonest(body(whole), A))).toBe("read, 1 bytes"); // the same block with no fault in it

    const cases: Record<string, readonly [Uint8Array, Uint8Array]> = {
      "codes left over": [((w) => (dynamic(w, true, {}, { 0: 2, 2: 2, 1: 2, 18: 2 }, (say) => (say(18, 65), say(2), say(18, 138), say(18, 52), say(2), say(0))), w.put(0, 2).put(0b10, 2), w.end()))(new Bits()), A],
      "lengths' own codes left over": [((w) => (dynamic(w, true, {}, { 0: 2, 1: 2, 18: 2 }, usual), body(w)))(new Bits()), A],
      "more literals than there are": [((w) => (dynamic(w, true, { literals: 287 }, OWN, (say) => (toA(say), say(1), say(18, 30), say(0))), body(w)))(new Bits()), A],
      "more distances than there are": [((w) => (dynamic(w, true, { distances: 31 }, OWN, (say) => (toA(say), say(1), say(18, 31))), body(w)))(new Bits()), A],
      "a length again, with none before it": [((w) => (dynamic(w, true, {}, OWN, (say) => (say(16, 3), say(18, 62), say(1), say(18, 138), say(18, 52), say(1), say(0))), body(w)))(new Bits()), A],
      "more lengths than codes": [((w) => (dynamic(w, true, {}, OWN, (say) => (toA(say), say(1), say(18, 11))), body(w)))(new Bits()), A],
      "a third kind's block, after one with codes of its own": [((w) => (dynamic(w, false, {}, OWN, usual), read(w, 256), w.put(1, 1).put(3, 2), body(w)))(new Bits()), A],
      "a plain block whose length and its complement differ": [Uint8Array.from([1, 1, 0, 0, 0, 65]), A],
      "a length there is not": [new Bits().put(1, 1).put(1, 2).put(0b10001110, 8).put(0b01100011, 8).end(), A],
      "a distance there is not": [new Bits().put(1, 1).put(1, 2).put(0b10001110, 8).put(0b1000000, 7).put(0b01111, 5).end(), Uint8Array.of(65, 0, 0, 0)],
      "a plain block past the end": [Uint8Array.from([1, 4, 0, 0xfb, 0xff, 65]), Uint8Array.of(65, 0, 0, 0)],
      "a list shorter than it says": [new Uint8Array(deflateRawSync(new Uint8Array(LEAST - 1))), new Uint8Array(LEAST)],
      "nothing where a block should be": [none, none],
    };
    for (const [what, [deflate, gives]] of Object.entries(cases)) {
      const it = wrapHonest(deflate, gives);
      expect([what, (() => { try { return `zlib reads ${gunzipSync(it).length}`; } catch { return "refused"; } })()]).toEqual([what, "refused"]);
      expect([what, refused(it)]).toEqual([what, "refused"]);
    }
  });

  test("ten thousand lists spoiled by one byte: read only where zlib reads the same bytes", () => {
    const small = new Uint8Array(gzipSync(sparse(600), { level: 9 }));
    const at = noise(20_000, 3);
    let read = 0;
    for (let i = 0; i < 10_000; i++) {
      const spoiled = small.slice();
      spoiled[((at[i]! << 8) | at[i + 10_000]!) % small.length] = at[(i * 7) % 20_000]!;
      let zlib: Uint8Array | null = null;
      try {
        zlib = new Uint8Array(gunzipSync(spoiled));
      } catch {
        // zlib refuses it
      }
      let ours: Uint8Array | null = null;
      try {
        ours = expoInflate(spoiled) as Uint8Array;
      } catch {
        // so do we
      }
      if (zlib === null ? ours !== null : ours === null || Buffer.compare(ours, zlib) !== 0) throw new Error(`list ${i}: zlib ${zlib?.length ?? "refuses"}, ours ${ours?.length ?? "refuses"}`);
      if (ours !== null) read++;
    }
    expect(read).toBeGreaterThan(0); // a byte of the header no reader judges, or the byte it was
  });

  test("the packed codes alone, spoiled, with their end made to fit: the same bytes as zlib, or a refusal from both", () => {
    // The sums at the end would hide a wrong code, so here each is made again for what zlib read.
    const holds = new Uint8Array(deflateRawSync(sparse(600), { level: 9 }));
    const at = noise(12_000, 11);
    let read = 0;
    for (let i = 0; i < 4_000; i++) {
      const spoiled = holds.slice();
      spoiled[((at[i]! << 8) | at[i + 4_000]!) % holds.length] = at[i + 8_000]!;
      let zlib: Uint8Array | null = null;
      try {
        const r = require("node:zlib").inflateRawSync(spoiled, { info: true }) as { buffer: Buffer; engine: { bytesWritten: number } };
        if (r.engine === undefined || r.engine.bytesWritten === spoiled.length) zlib = new Uint8Array(r.buffer ?? (r as unknown as Buffer));
      } catch {
        // zlib refuses it
      }
      const gzOf = wrapHonest(spoiled, zlib ?? new Uint8Array(0));
      const ours = refused(gzOf);
      if (zlib !== null) {
        expect([i, ours]).toEqual([i, `read, ${zlib.length} bytes`]);
        read++;
      } else if (ours !== "refused") throw new Error(`list ${i}: zlib refuses, ours ${ours}`);
    }
    expect(read).toBeGreaterThan(100);
  });
});
