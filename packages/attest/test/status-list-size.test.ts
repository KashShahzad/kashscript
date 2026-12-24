/**
 * A status list has a size (KS-A1e, step 3; ADR-0050's note of 2026-12-24).
 *
 * What is packed can hold hundreds of times its own size, and anyone can sign a list with a key of their own. So a list
 * is unpacked in parts and stopped at 1 MiB, whichever of the three ways unpacks it. The bound is this reader's, and
 * not the format's: the W3C's Bitstring Status List names a least size and no greatest.
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { gunzipSync, gzipSync, type ZlibOptions } from "node:zlib";
import { signEnvelope, type DsseEnvelope } from "../src/dsse";
import * as holder from "../src/holder";
import {
  DST_STATUS_LIST,
  HOLDER_EXPORT_FORMAT,
  STATUS_LIST_FORMAT,
  STATUS_LIST_MIN_ENTRIES,
  createStatusBitstring,
  decodeStatusList,
  encodeStatusList,
  makeKeyResolver,
  setInflate,
  setZlibProvider,
  signStatusList,
  verifyHolderExport,
  verifyStatusList,
  type StatusListPayload,
} from "../src/holder";

const T = 1_798_200_000;
/** 1 MiB: the ruling of 2026-12-24. 8,388,608 entries of one bit. */
const MOST = 1_048_576;
/** 64 MiB: what the lists of one file may come to together. */
const MOST_IN_ONE_FILE = 64 * MOST;

const kp = await generateKeyPair();
const signer = { keyid: deriveDid(kp.publicKey), privateKey: kp.privateKey, publicKey: kp.publicKey };
const resolveKey = makeKeyResolver(new Map(), new Map());

/* ── lists of the test's own ───────────────────────────────────────────── */

const encoded = (gz: Uint8Array): string => `u${Buffer.from(gz).toString("base64url")}`;
const packed = (bytes: number): Uint8Array => new Uint8Array(gzipSync(new Uint8Array(bytes)));
/** Packed, with its last four bytes, where gzip writes how long it was, saying something else (RFC 1952 §2.3.1). */
function saying(gz: Uint8Array, length: number): Uint8Array {
  const out = gz.slice();
  new DataView(out.buffer).setUint32(out.length - 4, length, true);
  return out;
}
const payloadOf = (encodedList: string): StatusListPayload => ({
  format: STATUS_LIST_FORMAT,
  type: "BitstringStatusList",
  id: "https://host.practice.invalid/status/size",
  issuer: signer.keyid,
  statusPurpose: "revocation",
  encodedList,
  issuedAtUnix: T,
  validUntilUnix: null,
});
const signed = (gz: Uint8Array): Promise<DsseEnvelope> => signEnvelope(payloadOf(encoded(gz)), DST_STATUS_LIST, signer, { canonical: true });
const read = async (gz: Uint8Array) => verifyStatusList(await signed(gz), { resolveKey, nowSec: T });
const answer = async (gz: Uint8Array): Promise<string> => {
  const r = await read(gz);
  return r.ok ? `read, ${r.entries} entries` : `${r.reason}, ${r.bits === null ? "nothing kept" : `${r.bits.length} bytes kept`}`;
};

/* ── the three ways to unpack ──────────────────────────────────────────── */

type Part = Uint8Array;

const here = globalThis as Record<string, unknown>;
/** The platform's own stream, if this runtime has one. Bun 1.2.5 has none, and Node's is tried in `bin-node-smoke.test.ts`. */
const own = here.DecompressionStream;
const withoutOne = (): void => void delete here.DecompressionStream;

/** Stands in for the platform's own stream, and says what it was fed and how often it was let go. `stubborn`: it answers that with an error. */
function platformStream(each: (part: Part) => Part[], atEnd: () => Part[] = () => [], stubborn = false): { readonly took: number[]; readonly letGo: () => number } {
  const took: number[] = [];
  let gone = 0;
  class StandIn {
    readonly readable: ReadableStream<Part>;
    readonly writable: WritableStream<Part>;
    constructor() {
      const t = new TransformStream<Part, Part>({
        transform(part, to) {
          took.push(part.length);
          for (const out of each(part)) to.enqueue(out);
        },
        flush(to) {
          for (const out of atEnd()) to.enqueue(out);
        },
      });
      const from = t.readable.getReader();
      this.readable = new ReadableStream<Part>(
        {
          async pull(to) {
            const next = await from.read();
            if (next.done) to.close();
            else to.enqueue(next.value);
          },
          cancel(why) {
            gone++;
            return stubborn ? Promise.reject(new Error("not let go")) : from.cancel(why);
          },
        },
        { highWaterMark: 0 },
      );
      this.writable = t.writable;
    }
  }
  here.DecompressionStream = StandIn;
  return { took, letGo: () => gone };
}

/** One that really unpacks: it keeps what it is fed and gives it back unpacked, 64 KiB at a time. */
function unpackingStream(): void {
  const kept: Part[] = [];
  platformStream(
    (part) => (kept.push(part.slice()), []),
    () => {
      const whole = new Uint8Array(gunzipSync(Buffer.concat(kept.splice(0))));
      return Array.from({ length: Math.ceil(whole.length / 65_536) }, (_, i) => whole.slice(i * 65_536, (i + 1) * 65_536));
    },
  );
}

const WAYS: readonly (readonly [string, () => void])[] = [
  ["the runtime's zlib", () => {}],
  ["the platform's own stream", unpackingStream],
  ["an unzipper the caller hands in", () => setInflate((bytes) => new Uint8Array(gunzipSync(bytes)))],
];

beforeEach(withoutOne);
afterEach(() => {
  setInflate(null);
  setZlibProvider(() => import("node:zlib"));
  if (own === undefined) withoutOne();
  else here.DecompressionStream = own;
});

describe("the greatest list there may be", () => {
  test.each(WAYS)("by %s: 1 MiB reads, and one byte more does not", async (_way, use) => {
    use();
    expect(await answer(packed(MOST))).toBe(`read, ${MOST * 8} entries`);
    expect(await answer(packed(MOST + 1))).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    expect(await answer(packed(32 * MOST))).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    // The least size reads as it did.
    expect(await answer(packed(STATUS_LIST_MIN_ENTRIES / 8))).toBe(`read, ${STATUS_LIST_MIN_ENTRIES} entries`);
  });

  test("the report says that it was the size, and still which list it was", async () => {
    const r = await read(packed(MOST + 1));
    expect(r.notes).toEqual([`encodedList does not decode as multibase base64url GZIP: more than ${MOST} bytes once unpacked`]);
    expect({ ok: r.ok, id: r.id, issuer: r.issuer, issuedAtUnix: r.issuedAtUnix, entries: r.entries }).toEqual({
      ok: false,
      id: payloadOf("").id,
      issuer: signer.keyid,
      issuedAtUnix: T,
      entries: 0,
    });
    // One that is no gzip at all says no size.
    expect((await read(new Uint8Array(64))).notes).toEqual(["encodedList does not decode as multibase base64url GZIP"]);
  });

  test("one that saves nothing by being packed reads too: its text is within the bound on what is packed", async () => {
    const bits = new Uint8Array(MOST);
    for (let i = 0; i < MOST; i += 65_536) crypto.getRandomValues(bits.subarray(i, i + 65_536));
    const text = await encodeStatusList(bits);
    expect(text.length).toBeGreaterThan(MOST);
    expect(Buffer.from(await decodeStatusList(text)).equals(Buffer.from(bits))).toBe(true);
  });

  test("the number is exported, one constant in bytes and in entries", () => {
    const names = holder as Record<string, unknown>;
    expect({ bytes: names.STATUS_LIST_MAX_BYTES, entries: names.STATUS_LIST_MAX_ENTRIES }).toEqual({ bytes: MOST, entries: 8 * MOST });
  });
});

describe("it is stopped at the bound, and not measured once it is whole", () => {
  test("what a list says of its own length is not believed: one that says it is short, and one in two members", async () => {
    const two = new Uint8Array([...packed(MOST), ...packed(MOST)]);
    for (const gz of [saying(packed(8 * MOST), 16_384), two]) {
      const r = await read(gz);
      expect({ reason: r.reason, size: r.notes.join(" ").includes(`more than ${MOST} bytes`) }).toEqual({ reason: "STATUS_LIST_UNDECODABLE", size: true });
    }
  });

  test("one that says it is longer is not unpacked at all, whichever way would", async () => {
    let asked = 0;
    const gz = packed(MOST + 1);
    setInflate((bytes) => (asked++, new Uint8Array(gunzipSync(bytes))));
    expect(await answer(gz)).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    setInflate(null);
    setZlibProvider(async () => (asked++, await import("node:zlib")));
    expect(await answer(gz)).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    const { took } = platformStream((part) => [part]);
    expect(await answer(gz)).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    expect({ asked, took }).toEqual({ asked: 0, took: [] });
  });

  test("the runtime's zlib is told the most it may give", async () => {
    const told: unknown[] = [];
    setZlibProvider(async () => ({
      gzipSync: (b: Uint8Array) => gzipSync(b),
      gunzipSync: (b: Uint8Array, opts?: ZlibOptions) => (told.push(opts?.maxOutputLength), gunzipSync(b, opts)),
    }));
    expect(await answer(packed(16_384))).toBe("read, 131072 entries");
    expect(await answer(saying(packed(8 * MOST), 16_384))).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    expect(told).toEqual([MOST, MOST]);
  });

  test("the platform's own stream is fed a little at a time, and is fed no more once the bound is passed", async () => {
    // Each part it is fed comes out as 64 KiB, so the seventeenth is one too many. 200,000 bytes are waiting.
    const { took, letGo } = platformStream(() => [new Uint8Array(65_536)]);
    expect(await answer(saying(new Uint8Array(200_000), 16_384))).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
    await new Promise((later) => setTimeout(later, 20));
    // One or two parts may be under way when it is stopped.
    expect({ parts: took.length >= 17 && took.length <= 20, longest: Math.max(...took), letGo: letGo() }).toEqual({ parts: true, longest: 1_024, letGo: 1 });
  });

  test("the refusal is the answer, however the stream takes being let go, and nothing is thrown later", async () => {
    const later: unknown[] = [];
    const heard = (why: unknown): void => void later.push(why);
    process.on("unhandledRejection", heard);
    try {
      const { letGo } = platformStream(() => [new Uint8Array(65_536)], undefined, true);
      expect(await answer(saying(new Uint8Array(200_000), 16_384))).toBe("STATUS_LIST_UNDECODABLE, nothing kept");
      await new Promise((soon) => setTimeout(soon, 20));
      expect({ letGo: letGo(), later }).toEqual({ letGo: 1, later: [] });
    } finally {
      process.off("unhandledRejection", heard);
    }
  });

  test("one too short to say how long it was is left to what would unpack it", async () => {
    const asked: number[] = [];
    setInflate((bytes) => (asked.push(bytes.length), new Uint8Array(16_384)));
    for (const bytes of [0, 1, 3, 4]) expect(await answer(new Uint8Array(bytes))).toBe("read, 131072 entries");
    expect(asked).toEqual([0, 1, 3, 4]);
  });

  test("an unzipper the caller hands in is told the bound, and what it gives back is measured", async () => {
    const told: unknown[] = [];
    const giving = (bytes: number) => (_packed: Uint8Array, ...more: unknown[]) => (told.push(...more), new Uint8Array(bytes));
    for (const inflate of [giving(MOST), async (b: Uint8Array, ...more: unknown[]) => giving(MOST)(b, ...more)]) {
      expect((await verifyStatusList(await signed(packed(16_384)), { resolveKey, nowSec: T, inflate })).entries).toBe(8 * MOST);
    }
    for (const inflate of [giving(MOST + 1), async (b: Uint8Array, ...more: unknown[]) => giving(MOST + 1)(b, ...more)]) {
      const r = await verifyStatusList(await signed(packed(16_384)), { resolveKey, nowSec: T, inflate });
      expect({ reason: r.reason, bits: r.bits }).toEqual({ reason: "STATUS_LIST_UNDECODABLE", bits: null });
    }
    expect(told).toEqual([MOST, MOST, MOST, MOST]);
  });

  test("what is packed has a bound of its own, and past it nothing is decoded: 2,097,152 characters", async () => {
    let asked = 0;
    setInflate(() => (asked++, new Uint8Array(16_384)));
    // Zeros all the way: whatever it says of itself, it says it is short.
    const text = (characters: number): string => `u${"A".repeat(characters - 1)}`;
    expect((await decodeStatusList(text(2_097_152))).length).toBe(16_384);
    await expect(decodeStatusList(text(2_097_153))).rejects.toThrow("2097152 characters");
    expect(asked).toBe(1);
  });
});

describe("our own writer makes no list our reader refuses", () => {
  test("a longer one is neither made nor signed", async () => {
    expect(createStatusBitstring(8 * MOST).length).toBe(MOST);
    expect(() => createStatusBitstring(8 * MOST + 8)).toThrow(String(8 * MOST));
    const most = await encodeStatusList(new Uint8Array(MOST));
    expect((await verifyStatusList(await signStatusList(payloadOf(most), signer), { resolveKey, nowSec: T })).ok).toBe(true);
    await expect(signStatusList(payloadOf(await encodeStatusList(new Uint8Array(MOST + 1))), signer)).rejects.toThrow(`more than ${MOST} bytes`);
  });
});

describe("the lists of one file, together", () => {
  const file = (statusLists: readonly DsseEnvelope[]) => ({
    formatVersion: HOLDER_EXPORT_FORMAT,
    exportedAtUnix: T,
    records: [],
    keySuccession: [],
    trustLists: [],
    statusLists,
    revocations: [],
    heldKeys: [],
    encryptedKeyBackup: null,
  });

  test("they come to 64 MiB at the most, carried and fetched alike; the one past that is not read, and the report says why", async () => {
    // The unzipper gives one block again and again, so that the test itself holds no 64 MiB.
    const block = new Uint8Array(MOST);
    let asked = 0;
    const inflate = () => (asked++, block);
    const list = await signed(packed(16_384));
    const all = await verifyHolderExport(file(Array<DsseEnvelope>(64).fill(list)), { nowSec: T, inflate });
    expect({ ok: all.ok, read: all.statusLists.filter((l) => l.ok).length, asked }).toEqual({ ok: true, read: MOST_IN_ONE_FILE / MOST, asked: 64 });

    asked = 0;
    const more = await verifyHolderExport(file(Array<DsseEnvelope>(40).fill(list)), { nowSec: T, inflate, fetchedStatusLists: Array<DsseEnvelope>(25).fill(list) });
    expect({ ok: more.ok, reasons: more.reasons, read: more.statusLists.filter((l) => l.ok).length, asked }).toEqual({ ok: false, reasons: ["STATUS_LIST_INVALID"], read: 64, asked: 64 });
    const last = more.statusLists[64]!;
    expect({ source: last.source, id: last.id, current: last.current, entries: last.entries, bits: last.bits, reason: last.reason }).toEqual({
      source: "fetched",
      id: payloadOf("").id,
      current: false,
      entries: 0,
      bits: null,
      reason: "STATUS_LIST_UNDECODABLE",
    });
    expect(last.notes.join(" ")).toContain(`${MOST_IN_ONE_FILE} bytes`);
    expect(more.notes.join(" ")).toContain(`${MOST_IN_ONE_FILE} bytes`);
  });

  test("once they have come to that, nothing more is unpacked, whatever became of what was", async () => {
    const list = await signed(packed(16_384));
    const tried = async (inflate: () => Uint8Array): Promise<{ read: number; asked: number }> => {
      let asked = 0;
      const r = await verifyHolderExport(file(Array<DsseEnvelope>(70).fill(list)), { nowSec: T, inflate: () => (asked++, inflate()) });
      return { read: r.statusLists.filter((l) => l.ok).length, asked };
    };
    // Sixty-five of these fit. The next takes the total past it, so it is unpacked and not kept, and it is the last.
    const block = new Uint8Array(MOST - 16_384);
    expect(await tried(() => block)).toEqual({ read: 65, asked: 66 });
    // One that is refused may have been unpacked to the bound first, so it counts as the greatest there may be.
    expect(await tried(() => new Uint8Array(MOST + 1))).toEqual({ read: 0, asked: 64 });
    const cutShort = (): never => {
      throw new Error("cut short");
    };
    expect(await tried(cutShort)).toEqual({ read: 0, asked: 64 });
  });

  test("one that says of itself that it is past its own size is not unpacked, so it takes nothing from the rest", async () => {
    const [long, good] = [await signed(packed(MOST + 1)), await signed(packed(MOST))];
    const r = await verifyHolderExport(file([long, long, good]), { nowSec: T });
    expect(r.statusLists.map((l) => l.reason ?? "read")).toEqual(["STATUS_LIST_UNDECODABLE", "STATUS_LIST_UNDECODABLE", "read"]);
    // The list's own report says it was its size. The file's says nothing of the total, which was not reached.
    expect(r.notes.join(" ")).not.toContain(String(MOST_IN_ONE_FILE));
  });
});
