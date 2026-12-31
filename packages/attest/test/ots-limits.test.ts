/**
 * OS-3h (attest) — what OpenTimestamps bytes may make this package do. A proof comes from whoever hands one over (a
 * calendar, a log's witness file, the stamp inside a batch's record), so the reader, the merge and the upgrade each
 * have limits, and every caller meets them through the functions already here.
 *
 * Every hostile proof is built as raw bytes, never by the writer under test, and each is sized so that a missing limit
 * fails a test within seconds and never takes the machine: eighteen doublings, not forty. Nothing here goes online.
 */

import { describe, expect, it, spyOn } from "bun:test";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { checkDrawBlocks } from "../src/batch";
import { bytesToBase64 } from "../src/ed25519";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { InMemoryLogStore, auditLog, checkpointHash, checkpointPayloadOf, describeLog, openTrustLog, signCheckpoint } from "../src/log";
import { readLogDirectory } from "../src/log/files";
import {
  KNOWN_OTS_CALENDARS,
  OTS_MAGIC,
  applyOtsOp,
  mergeOtsTimestamps,
  otsLeaves,
  parseOts,
  parseOtsTimestamp,
  serializeOts,
  stampOpenTimestamps,
  upgradeOpenTimestamps,
  verifyOpenTimestamps,
  witnessVerdictsFor,
  type FetchBytes,
  type OtsAttestation,
  type OtsOp,
  type OtsTimestamp,
} from "../src/witness";
import { TEST_FLOOR, syntheticDraw } from "./helpers/batch";

/* ── the limits, as numbers: one more than each is refused ─────────────── */

/** A whole proof. It nests as deep as the reference client reads. */
const PROOF = { bytes: 256 * 1024, ops: 8192, marks: 128, depth: 255, message: 4096, work: 2 * 1024 * 1024 };
/** What one calendar answers. The bytes are the reference client's own limit. */
const ANSWER = { bytes: 10_000, ops: 256, marks: 4, work: 64 * 1024 };
/** The longest message a calendar is asked about. */
const ASKED = 128;

/* ── raw bytes ─────────────────────────────────────────────────────────── */

type Bytes = readonly number[];
const SHA1 = 0x02;
const RIPEMD160 = 0x03;
const SHA256 = 0x08;
const KECCAK256 = 0x67;
const REVERSE = 0xf2;
const HEXLIFY = 0xf3;
const LITECOIN: Bytes = [0x06, 0x86, 0x9a, 0x0d, 0x73, 0xd7, 0x1b, 0x45];
const ETHEREUM: Bytes = [0x30, 0xfe, 0x80, 0x87, 0xb5, 0xc7, 0xea, 0xd7];
const [ALICE, BOB, FINNEY, CATALLAXY] = KNOWN_OTS_CALENDARS as readonly [string, string, string, string];

const varuint = (n: number): number[] => (n < 128 ? [n] : [(n & 0x7f) | 0x80, ...varuint(Math.floor(n / 128))]);
const times = (n: number, piece: Bytes): number[] => Array.from({ length: n }, () => piece).flat();
/** `n` more branches at this place, each `piece`. */
const forks = (n: number, piece: Bytes): number[] => times(n, [0xff, ...piece]);
const append = (arg: Bytes): number[] => [0xf0, ...varuint(arg.length), ...arg];
const pending = (uri: string): number[] => {
  const u = [...new TextEncoder().encode(uri)];
  const payload = [...varuint(u.length), ...u];
  return [0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, ...varuint(payload.length), ...payload];
};
const block = (height: number): number[] => {
  const payload = varuint(height);
  return [0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, ...varuint(payload.length), ...payload];
};
/** A mark this file does not know, with so many bytes in it. */
const other = (n: number, at = 0): number[] => [0x00, 1, 2, 3, 4, 5, 6, (at >> 8) & 0xff, at & 0xff, ...varuint(n), ...times(n, [0x2a])];
const DIGEST = "ab".repeat(32);
const W = join(import.meta.dir, "vectors", "witness");
/** A whole proof file over a digest. */
const detached = (after: Bytes, digest: Bytes = times(32, [0xab])): Uint8Array => Uint8Array.from([...OTS_MAGIC, 1, SHA256, ...digest, ...after]);
const u8 = (b: Bytes): Uint8Array => Uint8Array.from(b);
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const MSG = new Uint8Array(32).fill(0xab);

const ok = (b: Bytes | Uint8Array) => ({ ok: true, status: 200, bytes: async () => Uint8Array.from(b) });
const gone = { ok: false, status: 404, bytes: async () => new Uint8Array(0) };
/** What it took, in milliseconds: a refusal is made before anything is computed. */
const timed = async <T>(f: () => Promise<T> | T): Promise<{ readonly got: T | Error; readonly ms: number }> => {
  const t = performance.now();
  try {
    const got = await f();
    return { got, ms: performance.now() - t };
  } catch (e) {
    return { got: e as Error, ms: performance.now() - t };
  }
};
const MOMENT = 1_000;

/** Every way in, over the same bytes after the digest: each refuses, at once. */
async function refusedEverywhere(label: string, after: Bytes): Promise<void> {
  const file = detached(after);
  for (const [name, f] of [
    ["parseOts", () => parseOts(file)],
    ["parseOtsTimestamp", () => parseOtsTimestamp(u8(after), MSG)],
    ["upgradeOpenTimestamps", () => upgradeOpenTimestamps(file, { fetch: async () => gone })],
  ] as const) {
    const { got, ms } = await timed<unknown>(f);
    expect(`${label}, ${name}: ${got instanceof Error ? "refused" : "read"}`).toBe(`${label}, ${name}: refused`);
    expect((got as Error).message).toContain("MALFORMED_PAYLOAD");
    expect(ms).toBeLessThan(MOMENT);
  }
  const v = await timed(() => verifyOpenTimestamps(file, DIGEST));
  expect(v.got).toMatchObject({ state: "invalid", digestOk: false, timeUnix: null });
  expect(v.ms).toBeLessThan(MOMENT);
}

const asSet = (t: OtsTimestamp): string[] => otsLeaves(t).map((l) => `${JSON.stringify(l.attestation)} ${hex(l.msg)}`).sort();
const snapshot = (t: OtsTimestamp): string => JSON.stringify(t, (_k, v: unknown) => (v instanceof Uint8Array ? hex(v) : v));

/* ── the reader ────────────────────────────────────────────────────────── */

describe("OS-3h (attest) — the reader", () => {
  it("★ a message never grows past the format's limit: seven doublings of 32 bytes are read, eight and eighteen are not", async () => {
    const doubled = (n: number): number[] => [...times(n, [HEXLIFY]), ...pending(ALICE)];
    const seven = await parseOts(detached(doubled(7)));
    expect(otsLeaves(seven.timestamp)[0]!.msg.length).toBe(PROOF.message);
    for (const n of [8, 12, 18]) await refusedEverywhere(`${n} doublings`, doubled(n));
    // Reached by appending, then doubled; and by hand, one operation at a time.
    await refusedEverywhere("a long message doubled", [...append(times(2_020, [1])), HEXLIFY, ...pending(ALICE)]);
    expect((await applyOtsOp({ op: "hexlify" }, new Uint8Array(2_048)))!.length).toBe(4_096);
    await expect(applyOtsOp({ op: "hexlify" }, new Uint8Array(2_049))).rejects.toThrow("format's limit");
    await expect(applyOtsOp({ op: "append", arg: new Uint8Array(4_000) }, new Uint8Array(97))).rejects.toThrow("format's limit");
  }, 60_000);

  it("★ what is computed is limited, and the two operations that are plain JavaScript here weigh what they cost", async () => {
    const long = append(times(4_000, [7])); // 4,032 bytes to hash, again and again
    const hashed = (tag: number, n: number): number[] => [...long, ...forks(n - 1, [tag, ...other(0)]), tag, ...other(0)];
    // The bound is on the bytes computed over, not on the proof's own length: a block through RIPEMD-160 counts as 4,096.
    await refusedEverywhere("ripemd160 of a long message, 96 times", hashed(RIPEMD160, 96));
    await refusedEverywhere("ripemd160 of a short one, 630 times", [...forks(9, [...times(70, [RIPEMD160]), ...other(0)]), ...block(1)]);
    // Long messages hashed many times, with few marks: each branch is a chain of appends.
    const chain = [...append(times(3_800, [7])), ...times(120, append([1])), ...other(0)];
    await refusedEverywhere("long messages copied again and again", [...forks(9, chain), ...block(1)]);
    expect((await parseOts(detached([...forks(2, chain), ...block(1)]))).timestamp.ops.length).toBe(2);
    expect((await parseOts(detached(hashed(SHA256, 100)))).timestamp.ops.length).toBe(1);
    expect((await parseOts(detached([RIPEMD160, SHA1, ...hashed(SHA256, 3)]))).timestamp.ops[0]!.op.op).toBe("ripemd160");
    // Seven doublings and a hash, over and over: no message passes 4,096 bytes, and it is the sum of the work that ends it.
    const cycle = [...times(7, [HEXLIFY]), SHA256];
    const cycles = (n: number): number[] => [...forks(Math.ceil(n / 30) - 1, [...times(30, cycle), ...other(0)]), ...times(n - 30 * (Math.ceil(n / 30) - 1), cycle), ...other(0)];
    expect((await parseOts(detached(cycles(30)))).timestamp.ops.length).toBe(1);
    await refusedEverywhere("seven doublings and a hash, 31 times", cycles(31));
    await refusedEverywhere("seven doublings and a hash, 257 times", cycles(257));
    const ripemd = (n: number): number[] => [...forks(Math.ceil(n / 250) - 1, [...times(250, [RIPEMD160]), ...other(0)]), ...times(n - 250 * (Math.ceil(n / 250) - 1), [RIPEMD160]), ...other(0)];
    expect((await parseOts(detached(ripemd(512)))).timestamp.ops.length).toBe(3);
    await refusedEverywhere("ripemd160 of a short message, 513 times", ripemd(513));
    // What each operation counts for, by itself: 524 copies of 4,000 bytes leave 1,120, and one more of any kind is too much.
    const brim = (last: Bytes): number[] => [...append(times(3_968, [7])), 0xff, ...times(254, [REVERSE]), ...other(0, 1), 0xff, ...times(254, [REVERSE]), ...other(0, 2), ...times(16, [REVERSE]), ...last, ...other(0, 3)];
    expect((await parseOts(detached(brim([])))).timestamp.ops.length).toBe(1);
    for (const [label, op] of Object.entries({ sha256: [SHA256], sha1: [SHA1], keccak256: [KECCAK256], reverse: [REVERSE], append: append([1]), prepend: [0xf1, 1, 1], ripemd160: [RIPEMD160] })) {
      const { got } = await timed(() => parseOts(detached(brim(op))));
      expect(`${label}: ${got instanceof Error && got.message.includes("too much to be computed")}`).toBe(`${label}: true`);
    }
  }, 60_000);

  it("operations, marks, nesting and bytes each have an end: the last one allowed is read, one more is not", async () => {
    // Operations: 64 branches of 128.
    const branch = [...times(128, [SHA256]), ...other(0)];
    const ops = (extra: Bytes): number[] => [...forks(PROOF.ops / 128 - 1, branch), ...extra, ...branch];
    expect((await parseOts(detached(ops([])))).timestamp.ops.length).toBe(PROOF.ops / 128);
    await refusedEverywhere("one operation more", ops([0xff, REVERSE, ...other(1)]));
    // Marks.
    const marks = (n: number): number[] => [...forks(n - 1, block(1)), ...block(1)];
    expect((await parseOts(detached(marks(PROOF.marks)))).timestamp.attestations.length).toBe(PROOF.marks);
    await refusedEverywhere("one mark more", marks(PROOF.marks + 1));
    // Nesting.
    const deep = (n: number): number[] => [...times(n, [SHA256]), ...block(1)];
    expect(otsLeaves((await parseOts(detached(deep(PROOF.depth)))).timestamp).length).toBe(1);
    await refusedEverywhere("one deeper", deep(PROOF.depth + 1));
    // Bytes: 32 marks of eight kilobytes, less what their own frames take.
    const frame = other(8_000).length - 8_000 + 1;
    const whole = (n: number): number[] => {
      const room = n - detached([]).length;
      const each = 8_000 + frame;
      const full = Math.floor((room - 200) / each);
      const left = room - full * each;
      return [...forks(full, other(8_000)), ...other(left - (other(left - 12).length - (left - 12)))];
    };
    const longest = detached(whole(PROOF.bytes));
    expect(longest.length).toBe(PROOF.bytes);
    expect((await parseOts(longest)).timestamp.attestations.length).toBeGreaterThan(30);
    const over = detached(whole(PROOF.bytes + 1));
    expect(over.length).toBe(PROOF.bytes + 1);
    await expect(parseOts(over)).rejects.toThrow("longer than");
    expect((await verifyOpenTimestamps(over, DIGEST)).state).toBe("invalid");
    await expect(upgradeOpenTimestamps(over, { fetch: async () => gone })).rejects.toThrow("longer than");
    // A bare timestamp has no head before it, so the same limit is that much further on.
    const head = detached([]).length;
    expect((await parseOtsTimestamp(u8(whole(PROOF.bytes + head)), MSG)).attestations.length).toBeGreaterThan(30);
    await expect(parseOtsTimestamp(u8(whole(PROOF.bytes + head + 1)), MSG)).rejects.toThrow("longer than");
    for (const far of [new Uint8Array(64 * 1024 * 1024), Uint8Array.from([...OTS_MAGIC, ...new Uint8Array(1024 * 1024)])]) {
      const { got, ms } = await timed(() => parseOts(far));
      expect((got as Error).message).toContain("longer than");
      expect(ms).toBeLessThan(MOMENT);
    }
  }, 60_000);

  it("the most that is allowed is still read in a moment", async () => {
    const worst: Record<string, Bytes> = {
      operations: [...forks(63, [...times(128, [SHA256]), ...other(0)]), ...times(128, [SHA256]), ...other(0)],
      ripemd160: [...forks(7, [...times(64, [RIPEMD160]), ...other(0)]), ...times(63, [RIPEMD160]), ...other(0)],
      "long messages": [...append(times(4_000, [7])), ...forks(120, [SHA256, ...other(0)]), SHA256, ...other(0)],
    };
    for (const [label, after] of Object.entries(worst)) {
      const { got, ms } = await timed(() => parseOts(detached(after)));
      expect(`${label}: ${got instanceof Error ? got.message : "read"}`).toBe(`${label}: read`);
      expect(ms).toBeLessThan(5_000);
    }
  }, 60_000);

  it("every caller is covered: a witness's proof and the stamp inside a batch's record are read by the same limits", async () => {
    const bomb = [...times(18, [HEXLIFY]), ...pending(ALICE)];
    const { got, ms } = await timed(() => witnessVerdictsFor(times(20, [0]).map(() => ({ kind: "opentimestamps", proofBase64: bytesToBase64(detached(bomb)) })), DIGEST));
    expect((got as readonly { state: string }[]).map((v) => v.state)).toEqual(times(20, [0]).map(() => "invalid"));
    expect(ms).toBeLessThan(MOMENT);
    const draw = await syntheticDraw(DIGEST, { gap: 2 });
    const honest = await checkDrawBlocks({ stamp: draw.stamp, sealDigest: DIGEST, blocks: draw.blocks, coinbase: draw.coinbase, drawHeight: draw.drawHeight, minWorkBits: TEST_FLOOR });
    expect(honest).toMatchObject({ ok: true, problems: [] });
    const hostile = await timed(() => checkDrawBlocks({ stamp: bytesToBase64(detached(bomb)), sealDigest: DIGEST, blocks: draw.blocks, coinbase: draw.coinbase, drawHeight: draw.drawHeight, minWorkBits: TEST_FLOOR }));
    expect((hostile.got as { problems: readonly string[] }).problems.join()).toContain("the stamp cannot be read");
    expect(hostile.ms).toBeLessThan(MOMENT);
  }, 120_000);

  it("what is past a limit is refused before it is computed, not after", async () => {
    const hashing = spyOn(crypto.subtle, "digest");
    const hashes = async (f: () => Promise<unknown>): Promise<number> => {
      hashing.mockClear();
      await expect(f()).rejects.toThrow();
      return hashing.mock.calls.length;
    };
    try {
      // A calendar's answer: the stamp hashes once itself, and then as often as an answer may ask.
      const answered = (answer: Bytes) => () => stampOpenTimestamps(DIGEST, { calendars: CALENDARS.slice(0, 1), minCalendars: 1, fetch: async () => ok(answer) });
      expect(await hashes(answered([...times(ANSWER.ops + 40, [SHA256]), ...pending(ALICE)]))).toBe(1 + ANSWER.ops);
      // Marks: the fifth is what is refused, after the operation that leads to it.
      expect(await hashes(answered([...forks(30, [SHA256, ...other(0)]), SHA256, ...pending(ALICE)]))).toBe(1 + ANSWER.marks + 1);
      // Work: a long message is copied until there is none left for the hash after it.
      expect(await hashes(answered([...append(times(4_064, [1])), ...times(30, [REVERSE]), SHA256, ...pending(ALICE)]))).toBe(1);
      // Bytes, and a message that would grow: nothing is computed.
      expect(await hashes(answered([SHA256, ...padded(ANSWER.bytes, pending(ALICE))]))).toBe(1);
      expect(await hashes(() => parseOts(detached([...times(8, [HEXLIFY]), SHA256, ...pending(ALICE)])))).toBe(0);
      expect(await hashes(() => parseOts(detached([SHA256, ...forks(40, other(8_000)), ...other(8_000)])))).toBe(0);
      // A whole proof: as many as it may have, and not one more.
      expect(await hashes(() => parseOts(detached([...forks(80, [...times(128, [SHA256]), ...other(0)]), ...block(1)])))).toBe(PROOF.ops);
    } finally {
      hashing.mockRestore();
    }
  }, 60_000);

  it("whatever the reader reads, the writer writes again: each counts as the other does", async () => {
    const again = async (label: string, after: Bytes): Promise<void> => {
      const file = await parseOts(detached(after));
      const { got } = await timed(async () => serializeOts(file));
      expect(`${label}: ${got instanceof Error ? got.message : "written"}`).toBe(`${label}: written`);
      expect(asSet((await parseOts(got as Uint8Array)).timestamp)).toEqual(asSet(file.timestamp));
    };
    const long = append(times(4_064, [7])); // 4,096 bytes: the longest there is
    const reversed = (op: number): number[] => [...long, op, ...times(250, [REVERSE]), ...other(0)];
    await again("what follows a hash of a long message is short", [...forks(2, reversed(RIPEMD160)), ...forks(2, reversed(SHA1)), ...forks(2, reversed(SHA256)), ...block(1)]);
    await again("what follows an operation nobody computes here is nothing", [KECCAK256, ...append(times(4_096, [1])), ...block(1)]);
    await again("doubled to the last byte", [...times(7, [HEXLIFY]), ...block(1)]);
    await again("appended to the last byte", [...long, ...block(1)]);
    await again("the most work there is", [...long, ...forks(1, [...times(254, [REVERSE]), ...other(0)]), ...times(254, [REVERSE]), ...other(0)]);
    let seed = 0x3105;
    const rnd = (n: number): number => {
      seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
      return Math.floor((seed / 2 ** 32) * n);
    };
    let room = 0;
    const raw = (): number[] => {
      const leaf = (): number[] => [block(rnd(900_000)), pending(KNOWN_OTS_CALENDARS[rnd(4)]!), other(rnd(400), rnd(9)), [0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 2, 0x81, 0x00]][rnd(4)]!;
      const op = (): number[] => [[SHA256], [SHA1], [RIPEMD160], [REVERSE], [HEXLIFY], [KECCAK256], append(times(rnd(rnd(6) === 0 ? 4_000 : 40), [rnd(256)])), [0xf1, 3, 1, 2, rnd(256)], [0xf0, 0x81, 0x00, rnd(256)]][rnd(9)]!;
      const node = (): number[] => (room-- <= 0 || rnd(40) === 0 ? leaf() : [...op(), ...raw()]);
      return [...Array.from({ length: rnd(8) === 0 ? 2 : 0 }, () => [0xff, ...node()]).flat(), ...node()];
    };
    let read = 0;
    for (let i = 0; i < 300; i++) {
      room = [4, 12, 30, 120][i % 4]!;
      const after = raw();
      if ((await timed(() => parseOts(detached(after)))).got instanceof Error) continue;
      read++;
      await again(`random ${i}`, after);
    }
    expect(read).toBeGreaterThan(100);
    expect(read).toBeLessThan(290);
  }, 120_000);

  it("whatever the writer writes, the reader reads; and what the reader would refuse, the writer does not write", async () => {
    let seed = 0x05311;
    const rnd = (n: number): number => {
      seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
      return Math.floor((seed / 2 ** 32) * n);
    };
    const tree = async (msg: Uint8Array, room: { n: number }, depth: number, wide: number): Promise<OtsTimestamp> => {
      const t: OtsTimestamp = { msg, attestations: [], ops: [] };
      const kids = 1 + rnd(wide);
      for (let i = 0; i < kids; i++) {
        if (room.n-- > 0 && depth < 270 && rnd(40) !== 0) {
          const kind = rnd(8);
          const op: OtsOp = kind < 3 ? { op: "append", arg: new Uint8Array(1 + rnd(kind === 0 ? 900 : 4)).fill(rnd(256)) } : kind < 5 ? { op: "sha256" } : kind === 5 ? { op: "prepend", arg: new Uint8Array(1 + rnd(4)) } : kind === 6 ? { op: "reverse" } : { op: "hexlify" };
          const next = await applyOtsOp(op, msg).catch(() => null);
          if (next !== null) {
            t.ops.push({ op, next: await tree(next, room, depth + 1, wide) });
            continue;
          }
        }
        const kind = rnd(5);
        t.attestations.push(
          kind === 0 ? { kind: "bitcoin", height: rnd(900_000) } : kind === 1 ? { kind: "litecoin", height: rnd(300) } : kind === 2 ? { kind: "pending", uri: `https://calendar.example/${"x".repeat(rnd(200))}` } : kind === 3 ? { kind: "ethereum", payload: new Uint8Array(rnd(200)) } : { kind: "unknown", tagHex: "0102030405060708", payload: new Uint8Array(rnd(30)) },
        );
      }
      return t;
    };
    let wrote = 0;
    let refused = 0;
    for (let i = 0; i < 96; i++) {
      const timestamp = await tree(MSG, { n: [20, 150, 300, 1_200][i % 4]! }, 0, [1, 2, 3][i % 3]!);
      let bytes: Uint8Array;
      try {
        bytes = serializeOts({ hashOp: "sha256", digest: MSG, timestamp });
      } catch (e) {
        expect((e as Error).message).toContain("INVALID_INPUT");
        refused++;
        continue;
      }
      wrote++;
      const back = await parseOts(bytes);
      expect(asSet(back.timestamp)).toEqual(asSet(timestamp));
      expect(hex(serializeOts(back))).toBe(hex(bytes));
    }
    expect(wrote).toBeGreaterThan(16);
    expect(refused).toBeGreaterThan(16);
    const marks = (n: number): OtsAttestation[] => Array.from({ length: n }, (_, i) => ({ kind: "bitcoin", height: i }));
    expect((await parseOts(serializeOts({ hashOp: "sha256", digest: MSG, timestamp: { msg: MSG, attestations: marks(PROOF.marks), ops: [] } }))).timestamp.attestations.length).toBe(PROOF.marks);
    expect(() => serializeOts({ hashOp: "sha256", digest: MSG, timestamp: { msg: MSG, attestations: marks(PROOF.marks + 1), ops: [] } })).toThrow("INVALID_INPUT");
    // What is counted is what is written, byte for byte, whatever it is made of: one length is written, one more is not.
    const made: OtsAttestation[] = [
      { kind: "bitcoin", height: 974_281 },
      { kind: "bitcoin", height: 127 },
      { kind: "litecoin", height: 128 },
      { kind: "litecoin", height: 16_384 },
      { kind: "pending", uri: ALICE },
      { kind: "pending", uri: `https://calendar.example/${"x".repeat(900)}` },
      { kind: "ethereum", payload: new Uint8Array(127) },
      { kind: "ethereum", payload: new Uint8Array(128) },
      { kind: "ethereum", payload: new Uint8Array(5_500) },
      ...Array.from({ length: 31 }, (_, i): OtsAttestation => ({ kind: "unknown", tagHex: "01020304050607" + i.toString(16).padStart(2, "0"), payload: new Uint8Array(8_100) })),
    ];
    const long = (arg: number): OtsTimestamp => ({ msg: MSG, attestations: made, ops: [{ op: { op: "append", arg: new Uint8Array(arg) }, next: { msg: new Uint8Array(0), attestations: [{ kind: "bitcoin", height: 1 }], ops: [{ op: { op: "sha256" }, next: { msg: MSG, attestations: [{ kind: "bitcoin", height: 2 }], ops: [] } }] } }] });
    const written = (arg: number): Uint8Array => serializeOts({ hashOp: "sha256", digest: MSG, timestamp: long(arg) });
    const before = (arg: number): Uint8Array => {
      const t = long(arg);
      return serializeOts({ hashOp: "sha256", digest: MSG, timestamp: { ...t, ops: t.ops.map(({ next }) => ({ op: { op: "prepend" as const, arg: new Uint8Array(arg) }, next })) } });
    };
    const room = 3_000 + PROOF.bytes - written(3_000).length;
    expect(room).toBeGreaterThan(200);
    expect(room).toBeLessThan(4_000);
    expect(written(room).length).toBe(PROOF.bytes);
    expect((await parseOts(written(room))).timestamp.attestations.length).toBe(made.length);
    expect(() => written(room + 1)).toThrow("longer than");
    expect(before(room).length).toBe(PROOF.bytes);
    expect(() => before(room + 1)).toThrow("longer than");
    // A message that would grow past the format's limit, in a proof made by hand: one byte less is written.
    const grown = (...ops: readonly OtsOp[]): OtsTimestamp => ops.reduceRight<OtsTimestamp>((next, op) => ({ msg: MSG, attestations: [], ops: [{ op, next }] }), { msg: MSG, attestations: marks(1), ops: [] });
    for (const [label, last, over] of [
      ["append", [{ op: "append", arg: new Uint8Array(4_064) }], [{ op: "append", arg: new Uint8Array(4_065) }]],
      ["prepend", [{ op: "prepend", arg: new Uint8Array(4_064) }], [{ op: "prepend", arg: new Uint8Array(4_065) }]],
      ["hexlify", [{ op: "append", arg: new Uint8Array(2_016) }, { op: "hexlify" }], [{ op: "append", arg: new Uint8Array(2_017) }, { op: "hexlify" }]],
      ["both", [{ op: "append", arg: new Uint8Array(3_000) }, { op: "reverse" }, { op: "prepend", arg: new Uint8Array(1_064) }], [{ op: "append", arg: new Uint8Array(3_000) }, { op: "reverse" }, { op: "prepend", arg: new Uint8Array(1_065) }]],
    ] as readonly (readonly [string, readonly OtsOp[], readonly OtsOp[]])[]) {
      expect(otsLeaves((await parseOts(serializeOts({ hashOp: "sha256", digest: MSG, timestamp: grown(...last) }))).timestamp)[0]!.msg.length).toBe(PROOF.message);
      expect(`${label}: ${(await timed(() => serializeOts({ hashOp: "sha256", digest: MSG, timestamp: grown(...over) }))).got instanceof Error}`).toBe(`${label}: true`);
      expect(() => mergeOtsTimestamps(grown(...last), grown(...over))).toThrow("format's limit");
    }
    // A number no varuint holds is refused, and never walked.
    for (const height of [Number.POSITIVE_INFINITY, Number.NaN, 1.5, -1, 2 ** 60]) expect(() => serializeOts({ hashOp: "sha256", digest: MSG, timestamp: { msg: MSG, attestations: [{ kind: "bitcoin", height }], ops: [] } })).toThrow("INVALID_INPUT");
  }, 120_000);
});

/* ── the merge ─────────────────────────────────────────────────────────── */

/** The merge as it was: every mark against every mark, every operation against every operation. What it answers is the rule; how long it took is not. */
function oldMerge(into: OtsTimestamp, from: OtsTimestamp): void {
  const same = (a: unknown, b: unknown): boolean => snapshot(a as OtsTimestamp) === snapshot(b as OtsTimestamp);
  for (const a of from.attestations) if (!into.attestations.some((b) => same(a, b))) into.attestations.push(a);
  for (const { op, next } of from.ops) {
    const mine = into.ops.find((o) => same(o.op, op));
    if (mine === undefined) into.ops.push({ op, next });
    else oldMerge(mine.next, next);
  }
}

describe("OS-3h (attest) — the merge", () => {
  it("★ looks each thing up, and never compares each with each", () => {
    const N = 1_000;
    let reads = 0;
    const counted = (from: number): OtsTimestamp["ops"] =>
      Array.from({ length: N }, (_, i) => {
        const arg = u8([(from + i) >> 8, (from + i) & 0xff]);
        const op = {
          op: "append" as const,
          get arg(): Uint8Array {
            reads++;
            return arg;
          },
        };
        return { op, next: { msg: u8([...MSG, ...arg]), attestations: [], ops: [] } };
      });
    const into: OtsTimestamp = { msg: MSG, attestations: [], ops: counted(0) };
    mergeOtsTimestamps(into, { msg: MSG, attestations: [], ops: counted(N / 2) });
    expect(into.ops.length).toBe(1.5 * N);
    expect(reads).toBeLessThan(40 * N); // each with each read a million times and more
    // What is far past a limit is refused before it is looked up at all: no more of it is read than the limit is long.
    reads = 0;
    const far = Array.from({ length: 60 }, (_, i) => counted(i * N)).flat();
    expect(() => mergeOtsTimestamps({ msg: MSG, attestations: [], ops: [] }, { msg: MSG, attestations: [], ops: far })).toThrow("more than 8192 operations");
    expect(reads).toBeLessThan(4 * PROOF.ops);
  });

  it("unites what the old merge united, in the same order, over random proofs", async () => {
    let seed = 7;
    const rnd = (n: number): number => {
      seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
      return Math.floor((seed / 2 ** 32) * n);
    };
    const proof = (depth: number): number[] => {
      const leaf = (): number[] => [block(rnd(3)), pending([ALICE, BOB][rnd(2)]!), other(rnd(3), rnd(2))][rnd(3)]!;
      const node = (): number[] => (depth === 0 || rnd(4) === 0 ? leaf() : [...[[SHA256], append([rnd(2)]), [0xf1, 1, rnd(2)], [REVERSE]][rnd(4)]!, ...proof(depth - 1)]);
      return [...Array.from({ length: rnd(3) }, () => [0xff, ...node()]).flat(), ...node()];
    };
    for (let i = 0; i < 400; i++) {
      const [a, b] = [u8(proof(4)), u8(proof(4))];
      const read = async (after: Uint8Array): Promise<OtsTimestamp> => (await parseOts(detached([...after]))).timestamp;
      if (otsLeaves(await read(a)).length + otsLeaves(await read(b)).length > PROOF.marks) continue;
      const mine = await read(a);
      const theirs = await read(a);
      mergeOtsTimestamps(mine, await read(b));
      oldMerge(theirs, await read(b));
      expect(snapshot(mine)).toBe(snapshot(theirs));
      mergeOtsTimestamps(mine, await read(b));
      oldMerge(theirs, await read(b));
      expect(snapshot(mine)).toBe(snapshot(theirs));
    }
  }, 60_000);

  it("★ a merge that is refused leaves the proof as it was: too much of anything, or another message somewhere inside", async () => {
    const leaf = (msg: Uint8Array, heights: readonly number[]): OtsTimestamp => ({ msg, attestations: heights.map((height) => ({ kind: "bitcoin" as const, height })), ops: [] });
    const range = (from: number, n: number): number[] => Array.from({ length: n }, (_, i) => from + i);
    const chain = (n: number, msg = MSG): OtsTimestamp => (n === 0 ? leaf(msg, [1]) : { msg, attestations: [], ops: [{ op: { op: "sha256" }, next: chain(n - 1, MSG) }] });
    const wide = (n: number, from: number): OtsTimestamp => ({ msg: MSG, attestations: [], ops: range(from, n).map((i) => ({ op: { op: "append", arg: u8([i >> 8, i & 0xff]) }, next: leaf(u8([...MSG, i >> 8, i & 0xff]), i % 1_000 === 0 ? [i] : []) })) });
    const cases: readonly (readonly [string, OtsTimestamp, OtsTimestamp])[] = [
      ["marks", leaf(MSG, range(0, 100)), leaf(MSG, range(100, 29))],
      ["a thousand marks", leaf(MSG, [1]), leaf(MSG, range(0, 1_000))],
      ["operations", wide(5_000, 0), wide(4_000, 5_000)],
      ["nesting", { msg: MSG, attestations: [], ops: [{ op: { op: "sha256" }, next: leaf(MSG, [1]) }] }, { msg: MSG, attestations: [], ops: [{ op: { op: "sha256" }, next: chain(256) }] }],
      ["nesting by far", leaf(MSG, [1]), chain(2_000)],
      ["bytes", { msg: MSG, attestations: range(0, 20).map((i) => ({ kind: "unknown" as const, tagHex: "0102030405060708", payload: new Uint8Array(8_000).fill(i) })), ops: [] }, { msg: MSG, attestations: range(20, 20).map((i) => ({ kind: "unknown" as const, tagHex: "0102030405060708", payload: new Uint8Array(8_000).fill(i) })), ops: [] }],
      ["another message at the top", leaf(MSG, [1]), leaf(new Uint8Array(32), [2])],
      [
        "another message inside, after something that could be merged",
        { msg: MSG, attestations: [], ops: [{ op: { op: "sha256" }, next: leaf(MSG, [1]) }] },
        { msg: MSG, attestations: [{ kind: "bitcoin", height: 9 }], ops: [{ op: { op: "reverse" }, next: leaf(MSG, [2]) }, { op: { op: "sha256" }, next: leaf(new Uint8Array(32), [3]) }] },
      ],
    ];
    for (const [label, into, from] of cases) {
      const before = snapshot(into);
      const given = snapshot(from);
      const { got, ms } = await timed(() => mergeOtsTimestamps(into, from));
      expect(`${label}: ${got instanceof Error ? "refused" : "merged"}`).toBe(`${label}: refused`);
      expect(snapshot(into) === before).toBe(true);
      expect(snapshot(from) === given).toBe(true);
      expect(ms).toBeLessThan(MOMENT);
    }
    // The last that fits is merged.
    const into = leaf(MSG, range(0, 100));
    mergeOtsTimestamps(into, leaf(MSG, range(100, 28)));
    expect(into.attestations.length).toBe(PROOF.marks);
  }, 60_000);
});

/* ── stamping ──────────────────────────────────────────────────────────── */

const CALENDARS = ["https://a.example", "https://b.example", "https://c.example", "https://d.example"] as const;
/** What a real calendar answers: bytes of its own, a hash, and its promise. */
const promise = (i: number): number[] => [...append(times(8, [0x50 + i])), SHA256, ...pending(KNOWN_OTS_CALENDARS[i]!)];
const NONCE = new Uint8Array(16).fill(7);
const answering =
  (answers: readonly (Bytes | null)[]): FetchBytes =>
  async (url) => {
    const a = answers[CALENDARS.findIndex((c) => url.startsWith(c))];
    return a === null || a === undefined ? gone : ok(a);
  };
const stampWith = (answers: readonly (Bytes | null)[], minCalendars?: number) => stampOpenTimestamps(DIGEST, { calendars: CALENDARS, nonce: NONCE, fetch: answering(answers), ...(minCalendars === undefined ? {} : { minCalendars }) });

/** An unknown mark that makes the whole answer exactly so long. */
const padded = (n: number, end: Bytes): number[] => {
  const left = n - end.length - 1 - (other(8_000).length + 1);
  const pad = left - (other(left - 12).length - (left - 12));
  return [0xff, ...other(8_000, 1), 0xff, ...other(pad, 2), ...end];
};
/** Answers that would be too much, each by one thing alone, ending in what the caller chooses. */
const hostile = (end: Bytes): Record<string, number[]> => ({
  "doubled eight times": [...times(8, [HEXLIFY]), ...end],
  "doubled eighteen times": [...times(18, [HEXLIFY]), ...end],
  "257 operations": [0xff, ...times(129, [SHA256]), ...other(0), ...times(128, [REVERSE]), ...end],
  "five marks": [0xff, ...other(0, 1), 0xff, ...other(0, 2), 0xff, ...other(0, 3), 0xff, ...other(0, 4), ...end],
  "RIPEMD-160, seventeen times": [...times(17, [RIPEMD160]), ...end],
  "long messages copied": [...append(times(3_072, [1])), ...times(30, append([1])), ...end],
  "a byte too long": padded(ANSWER.bytes + 1, end),
  "255 deep": [...times(255, [SHA256]), ...end],
  "nested past any limit": [...times(400, [SHA256]), ...end],
  "bytes after it": [...end, 0],
  "seven doublings, twice over": [...times(7, [HEXLIFY]), SHA256, HEXLIFY, ...end],
});
const empty: Record<string, number[]> = { nothing: [] };
/** The same, one less of each: taken. */
const allowed = (end: Bytes): Record<string, number[]> => ({
  "doubled seven times": [...times(7, [HEXLIFY]), ...end],
  "256 operations": [0xff, ...times(128, [SHA256]), ...other(0), ...times(128, [REVERSE]), ...end],
  "four marks": [0xff, ...other(0, 1), 0xff, ...other(0, 2), 0xff, ...other(0, 3), ...end],
  "RIPEMD-160, sixteen times": [...times(16, [RIPEMD160]), ...end],
  "long messages copied": [...append(times(3_072, [1])), ...times(19, append([1])), ...end],
  "as long as may be": padded(ANSWER.bytes, end),
  "as deep as may be": [...times(251, [SHA256]), ...end],
});

describe("OS-3h (attest) — stamping", () => {
  it("★ an answer well inside its length, whose doublings pass a message's limit: refused at once, named, and the other calendars' proof stands", async () => {
    const answer = [...times(18, [HEXLIFY]), ...pending(ALICE)];
    expect(answer.length).toBeLessThan(ANSWER.bytes);
    const { got, ms } = await timed(() => stampOpenTimestamps(DIGEST, { calendars: CALENDARS.slice(0, 1), minCalendars: 1, fetch: async () => ok(answer) }));
    expect((got as Error).message).toContain("only 0 calendar(s) accepted");
    expect((got as Error).message).toContain("https://a.example: [MALFORMED_PAYLOAD]");
    expect(ms).toBeLessThan(MOMENT);
    const s = await stampWith([answer, promise(1), promise(2), promise(3)]);
    expect(s.accepted).toEqual(CALENDARS.slice(1));
    expect(s.problems.length).toBe(1);
  }, 60_000);

  it("★ what one calendar answers spoils nothing of another's: the proof is the one the others alone would have made, and it reads", async () => {
    const without = await stampWith([null, promise(1), promise(2), promise(3)]);
    for (const [label, answer] of Object.entries({ ...hostile(pending(ALICE)), ...empty })) {
      for (const at of [0, 3]) {
        const answers: (Bytes | null)[] = [promise(0), promise(1), promise(2), promise(3)];
        answers[at] = answer;
        const { got, ms } = await timed(() => stampWith(answers));
        if (got instanceof Error) throw new Error(`${label}: ${got.message}`);
        expect(`${label}: ${got.problems.length} ${got.problems[0]?.startsWith(CALENDARS[at]!)}`).toBe(`${label}: 1 true`);
        expect(got.accepted.length).toBe(3);
        expect(ms).toBeLessThan(MOMENT);
        if (at === 0) expect(hex(got.ots)).toBe(hex(without.ots));
        expect(asSet((await parseOts(got.ots)).timestamp)).toEqual(asSet(got.file.timestamp));
      }
      await expect(stampWith([answer, answer, answer, promise(3)])).rejects.toThrow("only 1 calendar(s) accepted");
    }
    // One that cannot be reached, or whose answer cannot be had, is no different.
    for (const broken of [async () => Promise.reject(new Error("unreachable")), async () => ({ ok: true, status: 200, bytes: async () => Promise.reject(new Error("cut off")) })] as const) {
      const s = await stampOpenTimestamps(DIGEST, { calendars: CALENDARS, nonce: NONCE, fetch: async (url, init) => (url.startsWith(CALENDARS[0]) ? broken() : answering([null, promise(1), promise(2), promise(3)])(url, init)) });
      expect(s.problems.length).toBe(1);
      expect(hex(s.ots)).toBe(hex(without.ots));
    }
  }, 60_000);

  it("★ a block named a moment after the calendar was asked is made up, and an answer that promises nothing is no answer: neither counts toward those that must accept", async () => {
    for (const [label, answer] of Object.entries({
      "a block alone": block(974_281),
      "a block beside its promise": [0xff, ...block(974_281), ...pending(ALICE)],
      "four blocks under its promise": [0xff, ...pending(ALICE), 0xff, SHA256, ...block(1), 0xff, REVERSE, ...block(2), ...append([1]), ...block(3)],
      "a block behind an operation nobody computes here": [0xff, ...pending(ALICE), KECCAK256, ...block(1)],
    })) {
      const s = await stampWith([answer, promise(1), promise(2), null]);
      expect(`${label}: ${s.accepted.join()}`).toBe(`${label}: ${CALENDARS.slice(1, 3).join()}`);
      expect(s.problems[0]).toBe("https://a.example: it named a block a moment after it was asked");
      expect((await verifyOpenTimestamps(s.ots, DIGEST)).state).toBe("pending");
    }
    // Every real answer makes one promise. Each is a question, and up to two answers kept.
    const promises = (n: number): number[] => [...Array.from({ length: n - 1 }, (_, i) => [0xff, ...append([i]), ...pending(ALICE)]).flat(), ...append([99]), ...pending(BOB)];
    expect((await stampWith([promises(2), promise(1), promise(2), null])).accepted).toEqual(CALENDARS.slice(0, 3));
    for (const n of [3, 4]) {
      const s = await stampWith([promises(n), promise(1), promise(2), null]);
      expect([s.accepted, s.problems[0]]).toEqual([CALENDARS.slice(1, 3), "https://a.example: it made more than 2 promises"]);
    }
    const nothing: Record<string, Bytes> = { "an unknown mark": other(3), "a litecoin block": [SHA256, 0x00, ...LITECOIN, 1, 7], "an ethereum block": [0x00, ...ETHEREUM, 1, 7], "a promise behind an operation nobody computes here": [KECCAK256, ...pending(ALICE)] };
    for (const [label, answer] of Object.entries(nothing)) {
      const s = await stampWith([answer, promise(1), promise(2), null]);
      expect(`${label}: ${s.problems[0]}`).toBe(`${label}: https://a.example: it promised nothing`);
      await expect(stampWith([answer, answer, answer, promise(3)])).rejects.toThrow("only 1 calendar(s) accepted");
    }
  });

  it("★ of an answer, what leads to a promise is kept and nothing else: nothing beside it is in the way of who reads the proof, or asks about it", async () => {
    const plain = await stampWith([promise(0), promise(1), promise(2), promise(3)]);
    for (const [label, beside] of Object.entries({
      // Twelve bytes that made the proof read `unchecked`, so that a client that upgrades what is `pending` never asked anybody.
      "keccak256, and an unknown mark behind it": [0xff, KECCAK256, ...other(0)],
      "keccak256, and a promise behind it": [0xff, KECCAK256, ...pending(ALICE)],
      // A mark on the commitment itself stops the reference client's own walk before it reaches anybody's promise.
      "an unknown mark on the commitment": [0xff, ...other(0)],
      "a litecoin block on the commitment": [0xff, 0x00, ...LITECOIN, 1, 7],
      "an ethereum block further on": [0xff, SHA256, REVERSE, 0x00, ...ETHEREUM, 1, 7],
      "as much as an answer may hold": [0xff, ...other(4_000, 1), 0xff, ...other(4_000, 2)],
    })) {
      const s = await stampWith([[...beside, ...promise(0)], promise(1), promise(2), promise(3)]);
      expect(`${label}: ${s.problems.join()}`).toBe(`${label}: `);
      expect(`${label}: ${hex(s.ots) === hex(plain.ots)}`).toBe(`${label}: true`);
      expect((await verifyOpenTimestamps(s.ots, DIGEST)).state).toBe("pending");
    }
  });

  it("an answer within the limits is taken, up to the last of each", async () => {
    for (const [label, answer] of Object.entries(allowed(pending(ALICE)))) {
      const s = await stampWith([answer, promise(1), promise(2), promise(3)]);
      expect(`${label}: ${s.problems.join()}`).toBe(`${label}: `);
      const back = await parseOts(s.ots);
      expect(asSet(back.timestamp)).toEqual(asSet(s.file.timestamp));
      expect((await verifyOpenTimestamps(s.ots, DIGEST)).digestOk).toBe(true);
    }
  }, 60_000);

  it("a calendar is sent 32 bytes and nothing else: the digest with a nonce after it, hashed, and the nonce is another each time", async () => {
    const sent: { url: string; body: string }[] = [];
    const stamp = async (nonce?: Uint8Array) => stampOpenTimestamps(DIGEST, { calendars: ["https://a.example//", "https://b.example"], ...(nonce === undefined ? {} : { nonce }), fetch: async (url, init) => (sent.push({ url, body: hex(init.body!) }), ok(pending(ALICE))) });
    const s = await stamp(NONCE);
    const commitment = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", u8([...MSG, ...NONCE]) as unknown as BufferSource)));
    expect(sent).toEqual([
      { url: "https://a.example/digest", body: commitment },
      { url: "https://b.example/digest", body: commitment },
    ]);
    expect(otsLeaves(s.file.timestamp).map((l) => hex(l.msg))).toEqual([commitment]);
    // However many there are, each is asked, and each is counted.
    const many = times(9, [0]).map((_, i) => `https://${i}.example`);
    const all = await stampOpenTimestamps(DIGEST, { calendars: many, minCalendars: 9, fetch: async () => ok(pending(ALICE)) });
    expect([...all.accepted]).toEqual(many);
    await expect(stampOpenTimestamps(DIGEST, { calendars: many, minCalendars: 9, fetch: async (url) => (url.startsWith(many[8]!) ? { ok: false, status: 500, bytes: async () => u8(pending(ALICE)) } : ok(pending(ALICE))) })).rejects.toThrow("only 8 calendar(s) accepted the digest, need 9: https://8.example: HTTP 500");
    await expect(stampOpenTimestamps(DIGEST, { calendars: many.slice(0, 1), fetch: async () => ok(pending(ALICE)) })).rejects.toThrow("only 1 calendar(s) accepted the digest, need 2");
    sent.length = 0;
    const nonces = new Set<string>();
    for (let i = 0; i < 4; i++) nonces.add(hex(((await stamp()).file.timestamp.ops[0]!.op as { arg: Uint8Array }).arg));
    expect(nonces.size).toBe(4);
    expect(new Set(sent.map((x) => x.body)).size).toBe(4);
    expect([...nonces].every((n) => n !== "00".repeat(16) && n.length === 32)).toBe(true);
  });

  it("★ four calendars may each answer the most there is, and answer every promise with the most there is as often as they can, and none of it keeps another's out", async () => {
    // 256 operations, in as many bytes as an answer may have, under so many marks, each on a message of its own.
    const most = (i: number, marks: readonly Bytes[]): number[] => {
      const n = marks.length;
      const branch = (k: number, size: number): number[] => [...append([i & 0xff, i >> 8, k, ...times(size >> 1, [k])]), SHA256, ...append(times(size - (size >> 1), [k])), ...times(256 / n - 4, [SHA256]), ...append([i & 0xff]), ...marks[k]!];
      const body = (size: number, last: number): number[] => [...Array.from({ length: n - 1 }, (_, k) => [0xff, ...branch(k, size)]).flat(), ...branch(n - 1, last)];
      const each = Math.floor((ANSWER.bytes - body(200, 200).length) / n) + 200;
      return body(each, each + ANSWER.bytes - body(each, each).length);
    };
    const blocks = (n: number): number[][] => times(4, [0]).map((_, k) => block(n * 4 + k));
    expect([most(1, [pending(ALICE), pending(ALICE)]).length, most(1, blocks(1)).length]).toEqual([ANSWER.bytes, ANSWER.bytes]);
    expect(otsLeaves(await parseOtsTimestamp(u8(most(1, blocks(1))), MSG)).length).toBe(ANSWER.marks);
    // Each promises twice, in its own name; the last is the only honest one, and answers last of all.
    const s = await stampWith(CALENDARS.map((_, i) => most(i + 1, [pending(KNOWN_OTS_CALENDARS[i]!), pending(KNOWN_OTS_CALENDARS[i]!)])));
    expect(s.problems).toEqual([]);
    let ots = s.ots;
    let answers = 0;
    for (let call = 0; call < 12; call++) {
      const up = await upgradeOpenTimestamps(ots, { fetch: async (url) => (url.startsWith(CATALLAXY) ? gone : ok(most(++answers + 8, blocks(answers)))) });
      expect(up.notes.filter((n) => !n.endsWith("HTTP 404"))).toEqual([]);
      ots = up.ots;
    }
    // Two promises each, two answers to each, one a call.
    expect(answers).toBe(3 * 2 * 2);
    for (let call = 0; call < 6; call++) {
      const up = await upgradeOpenTimestamps(ots, { fetch: async () => ok(most(++answers + 8, blocks(answers))) });
      expect(up.notes).toEqual([]);
      ots = up.ots;
    }
    expect(answers).toBe(4 * 2 * 2);
    expect(ots.length).toBeGreaterThan(19 * ANSWER.bytes);
    const leaves = otsLeaves((await parseOts(ots)).timestamp).map((l) => l.attestation.kind);
    expect([leaves.filter((k) => k === "bitcoin").length, leaves.length]).toEqual([64, 64]);
  }, 60_000);
});

/* ── what the standard's own client would not read ─────────────────────── */

/**
 * What this package reads in a proof and the reference client does not: it refuses the whole file for one such part, so a
 * proof that kept it would be lost, every calendar's part of it, to everybody who checks with `ots`. Each was put to the
 * reference client (python-opentimestamps), which refused it [v 12-01].
 */
const unreadable = (end: Bytes): Record<string, number[]> => ({
  "an operation twice": [0xff, SHA256, ...other(0), SHA256, ...end],
  "an operation twice, one deep": [...append([7]), 0xff, SHA256, ...other(0), SHA256, ...end],
  "an operation twice, with the same argument": [REVERSE, 0xff, ...append([9]), ...other(0), ...append([9]), ...end],
  "an empty append": [SHA256, ...append([]), SHA256, ...end],
  "an empty prepend": [SHA256, 0xf1, 0, SHA256, ...end],
  "a litecoin block past 2^32": [0xff, 0x00, ...LITECOIN, 5, ...varuint(2 ** 32), SHA256, ...end],
  "an ethereum mark that is no number": [0xff, 0x00, ...ETHEREUM, 3, 1, 2, 3, SHA256, ...end],
  "an ethereum mark past 2^32": [0xff, 0x00, ...ETHEREUM, 5, ...varuint(2 ** 32), SHA256, ...end],
  "an ethereum mark cut short": [0xff, 0x00, ...ETHEREUM, 1, 0x80, SHA256, ...end],
  "a message that grows behind keccak256": [KECCAK256, ...times(8, [HEXLIFY]), ...end],
  "a message appended to behind keccak256": [KECCAK256, ...append(times(4_065, [1])), ...end],
});
/** The nearest to each that the reference client reads. */
const readable = (end: Bytes): Record<string, number[]> => ({
  "one operation, with two arguments": [REVERSE, 0xff, ...append([9]), ...other(0), ...append([8]), ...end],
  "the same operation in two places": [0xff, SHA256, SHA256, ...other(0), REVERSE, SHA256, ...end],
  "append and prepend, with one argument": [0xff, ...append([9]), ...other(0), 0xf1, 1, 9, ...end],
  "an attestation twice": [0xff, ...end, ...end],
  "a litecoin block of 2^32 - 1": [0xff, 0x00, ...LITECOIN, 5, ...varuint(2 ** 32 - 1), SHA256, ...end],
  "an ethereum block of 2^32 - 1": [0xff, 0x00, ...ETHEREUM, 5, ...varuint(2 ** 32 - 1), SHA256, ...end],
  "an unknown mark that looks like one": [0xff, ...other(5), SHA256, ...end],
});
/** And behind an operation that is not computed here, where nothing a calendar answers is kept. */
const behindKeccak = (end: Bytes): Record<string, number[]> => ({
  "doubled seven times behind keccak256": [KECCAK256, ...times(7, [HEXLIFY]), ...end],
  "appended to behind keccak256": [KECCAK256, ...append(times(4_064, [1])), ...end],
});

describe("OS-3h (attest) — an answer is kept only when the reference client would read it", () => {
  const WHY = "the reference client would not read this";

  it("★ stamping: what it would not read is refused and named, and the proof is the one the others alone would have made", async () => {
    const without = await stampWith([null, promise(1), promise(2), promise(3)]);
    for (const [label, answer] of Object.entries(unreadable(pending(ALICE)))) {
      const s = await stampWith([answer, promise(1), promise(2), promise(3)]);
      expect(`${label}: ${s.problems.length} ${s.problems[0]?.includes(WHY)}`).toBe(`${label}: 1 true`);
      expect(hex(s.ots)).toBe(hex(without.ots));
    }
    for (const [label, answer] of Object.entries(readable(pending(ALICE)))) {
      const s = await stampWith([answer, promise(1), promise(2), promise(3)]);
      expect(`${label}: ${s.problems.join()}`).toBe(`${label}: `);
    }
  });

  it("★ upgrading: the same, and a block that cannot be is no block", async () => {
    const ots = (await stampWith([promise(0), promise(1), promise(2), promise(3)])).ots;
    const answered = async (answer: Bytes) => upgradeOpenTimestamps(ots, { fetch: async (url) => (url.startsWith(ALICE) ? ok(answer) : url.startsWith(BOB) ? ok(block(700)) : gone) });
    const without = await upgradeOpenTimestamps(ots, { fetch: async (url) => (url.startsWith(BOB) ? ok(block(700)) : gone) });
    for (const [label, answer] of [...Object.entries(unreadable(block(1))), ["a bitcoin block past 2^32", [SHA256, ...block(2 ** 32)]], ["a bitcoin block of 2^50", block(2 ** 50)]] as const) {
      const up = await answered(answer);
      expect(`${label}: ${up.notes.filter((n) => n.includes(WHY)).length}`).toBe(`${label}: 1`);
      expect(hex(up.ots)).toBe(hex(without.ots));
    }
    for (const [label, answer] of [...Object.entries(readable(block(1))), ["a bitcoin block of 2^32 - 1", [SHA256, ...block(2 ** 32 - 1)]]] as const) {
      const up = await answered(answer);
      expect(`${label}: ${up.notes.filter((n) => n.includes("alice")).join()}`).toBe(`${label}: `);
    }
    for (const answer of Object.values(behindKeccak(block(1)))) expect((await answered(answer)).notes.filter((n) => n.includes("alice"))).toEqual(["alice.btc.calendar.opentimestamps.org: not in a block yet"]);
  });

  it("as deep as the reference client reads, and not one deeper: 255 operations from the digest to the mark", async () => {
    const at = (n: number, end: Bytes): number[] => [...times(n, [SHA256]), ...end];
    // The stamp's own nonce and its hash are the first two.
    expect((await stampWith([at(253, pending(ALICE)), promise(1), promise(2), null])).problems.length).toBe(1);
    expect((await stampWith([at(254, pending(ALICE)), promise(1), promise(2), null])).problems.length).toBe(2);
    const ots = (await stampWith([promise(0), null, null, null], 1)).ots;
    expect((await upgradeOpenTimestamps(ots, { fetch: async () => ok(at(251, block(1))) })).changed).toBe(true);
    const deeper = await upgradeOpenTimestamps(ots, { fetch: async () => ok(at(252, block(1))) });
    expect([deeper.changed, deeper.notes[0]?.includes("nested too deep")]).toEqual([false, true]);
  });

  it("whoever reads an answer alone is covered; a proof file is read as it always was, and only what a calendar adds is held to it", async () => {
    for (const [label, after] of Object.entries(unreadable(block(1)))) {
      const { got } = await timed(() => parseOtsTimestamp(u8(after), MSG));
      expect(`${label}: ${got instanceof Error && got.message.includes(WHY)}`).toBe(`${label}: true`);
      // Inside a file: read, written, verified and merged, as before.
      const file = await parseOts(detached(after));
      expect(asSet((await parseOts(serializeOts(file))).timestamp)).toEqual(asSet(file.timestamp));
      expect((await verifyOpenTimestamps(detached(after), DIGEST)).state).toBe("unchecked");
      mergeOtsTimestamps(file.timestamp, (await parseOts(detached(after))).timestamp);
    }
    for (const after of Object.values({ ...readable(block(1)), ...behindKeccak(block(1)) })) expect(otsLeaves(await parseOtsTimestamp(u8(after), MSG)).length).toBeGreaterThan(0);
    // A file that already holds one is still upgraded: nobody's block is refused for what was there before.
    const held = detached([0xff, SHA256, ...other(0), 0xff, SHA256, ...pending(ALICE), ...append([]), SHA256, ...pending(BOB)]);
    const up = await upgradeOpenTimestamps(held, { fetch: async () => ok(block(5)) });
    expect([up.changed, up.notes, otsLeaves((await parseOts(up.ots)).timestamp).filter((l) => l.attestation.kind === "bitcoin").length]).toEqual([true, [], 2]);
  });
});

/* ── upgrading ─────────────────────────────────────────────────────────── */

describe("OS-3h (attest) — upgrading", () => {
  const four = async (): Promise<Uint8Array> => (await stampWith([promise(0), promise(1), promise(2), promise(3)])).ots;
  const marksOf = async (ots: Uint8Array): Promise<{ readonly blocks: number[]; readonly pending: string[] }> => {
    const atts = otsLeaves((await parseOts(ots)).timestamp).map((l) => l.attestation);
    return { blocks: atts.flatMap((a) => (a.kind === "bitcoin" ? [a.height] : [])).sort((x, y) => x - y), pending: atts.flatMap((a) => (a.kind === "pending" ? [a.uri] : [])).sort() };
  };
  const ask = async (ots: Uint8Array, answer: (calendar: string, n: number, msg: Uint8Array) => Bytes | null): Promise<{ readonly up: Awaited<ReturnType<typeof upgradeOpenTimestamps>>; readonly asked: string[]; readonly names: string[] }> => {
    const asked: string[] = [];
    const up = await upgradeOpenTimestamps(ots, {
      fetch: async (url) => {
        asked.push(url);
        if (asked.length > 300) throw new Error("asked for ever");
        const a = answer(KNOWN_OTS_CALENDARS.find((c) => url.startsWith(`${c}/timestamp/`))!, asked.length, new Uint8Array(Buffer.from(url.split("/timestamp/")[1]!, "hex")));
        return a === null ? gone : ok(a);
      },
    });
    return { up, asked, names: asked.map((u) => u.split("/timestamp/")[0]!) };
  };

  it("★ asks about the promises the proof had when it was given, once each, and about nothing an answer brought", async () => {
    const ots = await four();
    const four_ = [ALICE, BOB, FINNEY, CATALLAXY].sort();
    for (const [label, answer] of Object.entries({
      "a block, and one more promise under it": [0xff, ...block(1), SHA256, ...pending(ALICE)],
      "a block, and the same promise beside it": [0xff, ...block(1), ...pending(ALICE)],
      "a block, and a promise of another calendar's": [0xff, ...pending(BOB), SHA256, ...block(1)],
      "a block, and a promise nobody knows": [0xff, ...pending("https://calendar.evil.example"), ...block(1)],
      "a block, and what is no promise": [0xff, ...other(500), 0xff, KECCAK256, ...other(1), SHA256, ...block(1)],
    })) {
      const { up, asked } = await ask(ots, () => answer);
      expect(`${label}: ${asked.length}`).toBe(`${label}: 4`);
      expect(new Set(asked).size).toBe(4);
      // Their blocks, beside their promises: nothing else was added, no promise and no mark of any other kind.
      expect(await marksOf(up.ots)).toEqual({ blocks: [1, 1, 1, 1], pending: four_ });
      expect(otsLeaves((await parseOts(up.ots)).timestamp).length).toBe(8);
      // Asked once more, they have answered: the promises are taken off, and that is all.
      const again = await ask(up.ots, () => answer);
      expect([again.asked.length, again.up.changed, again.up.notes]).toEqual([4, true, []]);
      expect(await marksOf(again.up.ots)).toEqual({ blocks: [1, 1, 1, 1], pending: [] });
      const done = await ask(again.up.ots, () => answer);
      expect([done.asked, done.up.changed, hex(done.up.ots)]).toEqual([[], false, hex(again.up.ots)]);
    }
    const only = await ask(ots, () => pending(ALICE));
    expect(only.asked.length).toBe(4);
    expect(only.up.changed).toBe(false);
    expect(only.up.notes.every((n) => n.endsWith("not in a block yet"))).toBe(true);
    expect(hex(only.up.ots)).toBe(hex(ots));
  }, 60_000);

  it("★ a first answer that does not stand can be put right once, and a calendar that answers differently each time cannot go on", async () => {
    // A block that was not deep, or a calendar's mistake: the true one comes later, and is taken.
    const ots = await four();
    const early = await ask(ots, (c) => [SHA256, ...block(c === ALICE ? 111 : 700)]);
    const right = await ask(early.up.ots, (c) => [SHA256, SHA256, ...block(c === ALICE ? 974_281 : 701)]);
    expect((await marksOf(right.up.ots)).blocks).toEqual([111, 700, 700, 700, 701, 701, 701, 974_281]);
    expect((await marksOf(right.up.ots)).pending).toEqual([]);
    // While a calendar is gone, or has nothing to say, it is asked again; its second answer is its last.
    let one = early.up.ots;
    for (let i = 0; i < 5; i++) one = (await ask(one, () => null)).up.ots;
    expect(hex(one)).toBe(hex(early.up.ots));
    for (let i = 0; i < 60; i++) one = (await ask(one, (c) => (c === ALICE ? [0xff, ...block(1_000 + i), REVERSE, ...block(2_000 + i)] : null))).up.ots;
    expect((await marksOf(one)).blocks).toEqual([111, 700, 700, 700, 1_000, 2_000]);
    expect((await marksOf(one)).pending).toEqual([BOB, FINNEY, CATALLAXY].sort());
    // A second answer that does not fit, or cannot be read, is not the second answer.
    const junk = await ask(early.up.ots, (c) => (c === ALICE ? times(300, [SHA256]) : null));
    expect([junk.up.changed, hex(junk.up.ots)]).toEqual([false, hex(early.up.ots)]);
    expect((await ask(early.up.ots, (c) => (c === ALICE ? [SHA256, ...block(111)] : null))).up.changed).toBe(true);
  }, 60_000);

  it("★ an answer that is too much leaves the proof as it was and is named; the others' blocks are kept, and it all reads back", async () => {
    const ots = await four();
    const without = (await ask(ots, (c) => (c === ALICE ? null : block(700)))).up;
    for (const [label, answer] of Object.entries({ ...hostile(block(1)), ...empty })) {
      const all = await timed(() => ask(ots, () => answer));
      if (all.got instanceof Error) throw all.got;
      expect(`${label}: ${all.got.up.changed}`).toBe(`${label}: false`);
      expect(hex(all.got.up.ots)).toBe(hex(ots));
      expect(all.got.up.notes.length).toBe(4);
      expect(all.ms).toBeLessThan(MOMENT);
      const one = await ask(ots, (c) => (c === ALICE ? answer : block(700)));
      expect(one.up.changed).toBe(true);
      expect(one.up.notes.length).toBe(1);
      expect(one.up.notes[0]).toContain("alice");
      expect(hex(one.up.ots)).toBe(hex(without.ots));
      expect(await marksOf(one.up.ots)).toEqual({ blocks: [700, 700, 700], pending: [ALICE, BOB, FINNEY, CATALLAXY].sort() });
      // The calendar that answered so is asked again another time, as the others are, and its block is then taken.
      const later = await ask(one.up.ots, (c) => block(c === ALICE ? 701 : 700));
      expect(later.names.length).toBe(4);
      expect(await marksOf(later.up.ots)).toEqual({ blocks: [700, 700, 700, 701], pending: [ALICE] });
    }
    // One that cannot be reached, or whose answer cannot be had, is no different.
    for (const broken of [async () => Promise.reject(new Error("unreachable")), async () => ({ ok: true, status: 200, bytes: async () => Promise.reject(new Error("cut off")) })] as const) {
      const up = await upgradeOpenTimestamps(ots, { fetch: async (url) => (url.startsWith(ALICE) ? broken() : ok(block(700))) });
      expect([hex(up.ots) === hex(without.ots), up.notes.length]).toEqual([true, 1]);
    }
  }, 60_000);

  it("an answer within the limits is taken, up to the last of each", async () => {
    const ots = await four();
    // Under what the stamp already did, an answer may go 251 deep: the proof's own nonce and the calendar's, two each.
    for (const [label, answer] of Object.entries(allowed(block(1)))) {
      const { up } = await ask(ots, (c) => (c === ALICE ? answer : null));
      expect(`${label}: ${up.changed}, ${up.notes.filter((n) => n.includes("alice")).join()}`).toBe(`${label}: true, `);
      expect((await marksOf(up.ots)).blocks).toContain(1);
    }
  }, 60_000);

  // The independent review's attacks (2026-12-01): each kept the other calendars' blocks out of the proof for good.
  it("★ a promise is taken off by its own calendar's answer and by nothing else, so nobody's question is ever put a stop to", async () => {
    // One pool promises bare, on the commitment itself. The waiting proof is public, so it reads the others' paths, and
    // its answers end every one of them in a block it made up, at their places, one operation above and one below.
    for (const deep of [[], [SHA256]]) {
      const theirs = (i: number): number[] => [...append(times(8, [0x50 + i])), SHA256, ...deep, ...pending(KNOWN_OTS_CALENDARS[i]!)];
      const ots = (await stampWith([pending(ALICE), theirs(1), theirs(2), theirs(3)])).ots;
      for (const steps of [[SHA256], [SHA256, ...deep], [SHA256, ...deep, SHA256]]) {
        const path = (i: number, h: number): number[] => [...append(times(8, [0x50 + i])), ...steps, ...block(h + i)];
        const fakes = (h: number): number[] => [0xff, ...path(1, h), 0xff, ...path(2, h), ...path(3, h)];
        const others = [BOB, FINNEY, CATALLAXY];
        const first = await ask(ots, (c) => (c === ALICE ? fakes(10) : null));
        expect([first.names.length, await marksOf(first.up.ots)]).toEqual([4, { blocks: [11, 12, 13], pending: [ALICE, ...others].sort() }]);
        const second = await ask(first.up.ots, (c) => (c === ALICE ? fakes(20) : null));
        expect([second.names.length, await marksOf(second.up.ots)]).toEqual([4, { blocks: [11, 12, 13, 21, 22, 23], pending: [...others].sort() }]);
        // Nobody is in a block yet, for a while; and then they are.
        const idle = await ask(second.up.ots, () => null);
        expect([idle.names, idle.up.changed]).toEqual([others, false]);
        const there = await ask(second.up.ots, () => [REVERSE, ...block(974_281)]);
        expect((await marksOf(there.up.ots)).blocks.filter((b) => b === 974_281).length).toBe(3);
        // Whoever's place did not lead to a block before is asked once more, and then nobody is.
        const last = await ask(there.up.ots, () => [REVERSE, ...block(974_281)]);
        expect([(await marksOf(last.up.ots)).pending, (await ask(last.up.ots, () => block(1))).asked]).toEqual([[], []]);
      }
    }
  });

  it("★ a calendar is answered for twice at most for a promise, and once a call, in whoever's name it promises: it cannot fill a proof stamped here", async () => {
    // Two places, each promising in the name of the calendar that answers and of one that never heard of it, is four promises.
    const places = [0xff, ...append([1]), SHA256, 0xff, ...pending(FINNEY), ...pending(ALICE), ...append([2]), SHA256, 0xff, ...pending(FINNEY), ...pending(ALICE)];
    expect((await stampWith([places, promise(0), promise(1), promise(3)])).problems).toEqual(["https://a.example: it made more than 2 promises"]);
    const two = [0xff, ...append([1]), SHA256, ...pending(FINNEY), ...append([2]), SHA256, ...pending(FINNEY)];
    let ots = (await stampWith([two, promise(0), promise(1), promise(3)])).ots;
    let taken = 0;
    for (let round = 0; round < 60; round++) {
      const { up } = await ask(ots, (c) => (c === FINNEY ? [0xff, ...other(3_000, round % 7), 0xff, ...other(3_000, 8), 0xff, SHA256, ...block(1 + round), REVERSE, ...block(100 + round)] : null));
      taken += up.changed ? 1 : 0;
      ots = up.ots;
    }
    expect(taken).toBe(4);
    expect(ots.length).toBeLessThan(1_000);
    const { up } = await ask(ots, (c) => (c === FINNEY ? null : block(700)));
    expect(up.notes).toEqual([]);
    expect((await marksOf(up.ots)).blocks.filter((b) => b === 700).length).toBe(3);
    // Stamped by another tool, a proof may hold any number of promises in one name: one answer a call is kept, the first that can be.
    const many = detached([...Array.from({ length: 60 }, (_, i) => [0xff, ...append([i]), SHA256, ...pending(FINNEY)]).flat(), ...append([99]), SHA256, ...pending(ALICE)]);
    const big = [...append(times(3_900, [1])), ...times(200, [SHA256]), ...block(7)];
    const call = await ask(many, (c, n) => (c === ALICE ? block(700) : n < 3 ? null : big));
    expect(call.names).toEqual([FINNEY, FINNEY, FINNEY, ALICE]);
    expect((await marksOf(call.up.ots)).blocks).toEqual([7, 700]);
    expect(call.up.ots.length).toBeLessThan(many.length + big.length + 100);
  }, 60_000);

  it("★ promises that share a place, or stand one above another, are each asked until their own calendar has answered", async () => {
    const shared = (await stampWith([pending(ALICE), pending(BOB), null, null])).ots;
    // Two blocks in one answer, and a block in each of two: they are alice's, and bob is still to be asked.
    const two = await ask(shared, (c) => (c === ALICE ? [0xff, SHA256, ...block(1), REVERSE, ...block(2)] : null));
    expect([two.names, await marksOf(two.up.ots)]).toEqual([[ALICE, BOB], { blocks: [1, 2], pending: [ALICE, BOB] }]);
    const more = await ask(two.up.ots, (c) => (c === ALICE ? [0xf1, 1, 1, ...block(3)] : null));
    expect([more.names, await marksOf(more.up.ots)]).toEqual([[ALICE, BOB], { blocks: [1, 2, 3], pending: [BOB] }]);
    const bobs = await ask(more.up.ots, () => [SHA256, ...block(4)]);
    expect([bobs.names, await marksOf(bobs.up.ots)]).toEqual([[BOB], { blocks: [1, 2, 3, 4], pending: [] }]);
    // One bare, and one below it whose block is there first: nobody is hostile here.
    const above = (await stampWith([pending(BOB), promise(2), null, null])).ots;
    const below = await ask(above, (c) => (c === FINNEY ? block(974_000) : null));
    expect([below.names, await marksOf(below.up.ots)]).toEqual([[BOB, FINNEY], { blocks: [974_000], pending: [BOB, FINNEY] }]);
    expect(await marksOf((await ask(below.up.ots, (c) => (c === BOB ? block(974_281) : null))).up.ots)).toEqual({ blocks: [974_000, 974_281], pending: [FINNEY] });
    // What else stands at a place stays there: an unknown mark, a calendar nobody knows, another's promise.
    const evil = "https://calendar.evil.example";
    const place = detached([SHA256, 0xff, ...other(5), 0xff, ...pending(ALICE), 0xff, ...pending(`${ALICE}/`), 0xff, ...pending(evil), 0xff, ...pending(BOB), REVERSE, ...block(1)]);
    const settled_ = await ask(place, (c) => (c === ALICE ? [HEXLIFY, ...block(2)] : null));
    expect([settled_.names, hex(settled_.up.ots)]).toEqual([[ALICE, BOB], hex(serializeOts(await parseOts(detached([SHA256, 0xff, ...other(5), 0xff, ...pending(evil), 0xff, ...pending(BOB), 0xff, REVERSE, ...block(1), HEXLIFY, ...block(2)]))))]);
    // And when an answer does not fit, everything at the place is as it was, for whoever answers next.
    const deep = times(252, [SHA256]);
    const tight = detached([SHA256, 0xff, ...other(5), 0xff, ...pending(ALICE), 0xff, ...pending(evil), 0xff, ...pending(BOB), REVERSE, ...block(1)]);
    const refused = await ask(tight, (c) => (c === ALICE ? [...deep, SHA256, SHA256, SHA256, ...block(2)] : [...deep, ...block(3)]));
    expect([refused.names, refused.up.notes.length]).toEqual([[ALICE, BOB], 2]);
    expect(hex(refused.up.ots)).toBe(hex(serializeOts(await parseOts(detached([SHA256, 0xff, ...other(5), 0xff, ...pending(ALICE), 0xff, ...pending(evil), 0xff, REVERSE, ...block(1), ...deep, ...block(3)])))));
    // One operation below, or several: whoever answers above takes off no promise but its own.
    for (const way of [[SHA256], [...append([1])], [SHA256, REVERSE]]) {
      const low = detached([0xff, ...pending(ALICE), ...way, 0xff, ...pending(BOB), SHA256, ...pending(FINNEY)]);
      const a1 = await ask(low, (c) => (c === ALICE ? [...way, ...block(1)] : null));
      const a2 = await ask(a1.up.ots, (c) => (c === ALICE ? [...way, SHA256, ...block(2)] : null));
      expect([await marksOf(a1.up.ots), await marksOf(a2.up.ots)]).toEqual([
        { blocks: [1], pending: [ALICE, BOB, FINNEY].sort() },
        { blocks: [1, 2], pending: [BOB, FINNEY].sort() },
      ]);
    }
    // A place is answered by a Bitcoin block alone: whatever else it leads to, its calendar's first answer is its first.
    for (const mark of [other(1), [0x00, ...LITECOIN, 1, 7], [0x00, ...ETHEREUM, 1, 7], pending(BOB)]) {
      for (const held of [detached([0xff, ...pending(ALICE), ...mark]), detached([0xff, ...pending(ALICE), SHA256, ...mark])]) {
        const f = await ask(held, (c) => (c === ALICE ? [REVERSE, ...block(1)] : null));
        expect((await marksOf(f.up.ots)).pending).toContain(ALICE);
        expect((await marksOf((await ask(f.up.ots, (c) => (c === ALICE ? [REVERSE, ...block(1)] : null))).up.ots)).pending).not.toContain(ALICE);
      }
    }
    // A proof that another tool upgraded keeps its promise beside the path: asked once more, nothing is added, and the promise is taken off.
    const kept = detached([0xff, ...pending(ALICE), SHA256, ...block(7)]);
    const same = await ask(kept, () => [SHA256, ...block(7)]);
    expect([same.names, same.up.changed, hex(same.up.ots)]).toEqual([[ALICE], true, hex(detached([SHA256, ...block(7)]))]);
    // Two places with one question: asked once a call, and each is answered in its turn.
    let twice = detached([0xff, REVERSE, REVERSE, ...pending(ALICE), ...pending(ALICE)]);
    const seen: unknown[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await ask(twice, () => block(9));
      twice = r.up.ots;
      seen.push([r.names.length, (await marksOf(twice)).blocks.length, (await marksOf(twice)).pending.length]);
    }
    expect(seen).toEqual([[1, 1, 2], [1, 1, 1], [1, 2, 1], [1, 2, 0], [0, 2, 0]]);
  });

  it("an answer that leads to no block is not an answer, whatever else it holds; a calendar is known by its address, however many slashes end it", async () => {
    const ots = await four();
    for (const answer of [other(3), [SHA256, ...other(3)], [0xff, ...other(1), ...pending(ALICE)], [0x00, ...LITECOIN, 1, 7], [SHA256, 0x00, ...ETHEREUM, 1, 7], [KECCAK256, ...block(7)]]) {
      const { up, asked } = await ask(ots, () => answer);
      expect([up.changed, hex(up.ots) === hex(ots), asked.length]).toEqual([false, true, 4]);
      expect(up.notes.every((n) => n.endsWith("not in a block yet"))).toBe(true);
    }
    // A proof nobody answers is given back as it came, and not as it would be written here; nor is an answer read that is not a good one.
    const odd = detached([0xf0, 0x81, 0x00, 7, 0xff, ...pending(BOB), SHA256, ...pending(ALICE)]);
    expect(hex(serializeOts(await parseOts(odd)))).not.toBe(hex(odd));
    const back = await ask(odd, () => null);
    expect([back.names, back.up.changed, hex(back.up.ots)]).toEqual([[BOB, ALICE], false, hex(odd)]);
    const refused = await upgradeOpenTimestamps(odd, { fetch: async () => ({ ok: false, status: 500, bytes: async () => u8(block(1)) }) });
    expect([refused.changed, refused.notes]).toEqual([false, [BOB, ALICE].map((c) => `${c.replace("https://", "")}: HTTP 500`)]);
    const slashed = (await stampWith([pending(`${ALICE}///`), null, null, null], 1)).ots;
    const { asked } = await ask(slashed, () => block(1));
    expect(asked.length).toBe(1);
    expect(asked[0]).toMatch(/^https:\/\/alice\.btc\.calendar\.opentimestamps\.org\/timestamp\/[0-9a-f]{64}$/);
    // The calendars that may be asked are the caller's to name.
    const mine = "https://mine.example";
    const both = detached([0xff, SHA256, ...pending(mine), REVERSE, ...pending(ALICE)]);
    const urls: string[] = [];
    const up = await upgradeOpenTimestamps(both, { knownCalendars: [mine], fetch: async (url) => (urls.push(url.split("/timestamp/")[0]!), ok(block(1))) });
    expect([urls, up.notes]).toEqual([[mine], [`skipped ${ALICE} (not a known calendar)`]]);
  });

  it("a calendar is asked about a commitment of its own, and about nothing else a proof can hold", async () => {
    const urls = async (after: Bytes): Promise<{ readonly asked: string[]; readonly notes: readonly string[] }> => {
      const { up, asked } = await ask(detached(after), () => null);
      return { asked, notes: up.notes };
    };
    // A message this package cannot compute is not known, so it is not asked about, however far behind it.
    for (const behind of [[KECCAK256], [KECCAK256, SHA256], [SHA256, KECCAK256, REVERSE, SHA256]]) {
      const unknown = await urls([0xff, ...behind, ...pending(ALICE), SHA256, ...pending(BOB)]);
      expect(unknown.asked.length).toBe(1);
      expect(unknown.asked[0]).toMatch(/^https:\/\/bob\.btc\.calendar\.opentimestamps\.org\/timestamp\/[0-9a-f]{64}$/);
      expect(unknown.notes.join("\n")).toContain("keccak256");
    }
    // Nor is one too long to be a calendar's.
    const long = await urls([0xff, ...append(times(ASKED - 31, [1])), ...pending(ALICE), ...append(times(ASKED - 32, [1])), ...pending(BOB)]);
    expect(long.asked.map((u) => u.split("/timestamp/")[1]!.length)).toEqual([2 * ASKED]);
    expect(long.asked[0]!.startsWith(BOB)).toBe(true);
    expect(long.notes.join("\n")).toContain("alice");
    // The same question is asked once, however often the proof holds it.
    expect((await urls([...forks(20, pending(ALICE)), 0xff, ...pending(`${ALICE}/`), ...pending(ALICE)])).asked.length).toBe(1);
    expect((await urls([...forks(3, [SHA256, ...pending(FINNEY)]), SHA256, ...pending(CATALLAXY)])).asked.length).toBe(2);
  });

  it("a proof that is full takes a block only where one fits, to the byte, and gives up nothing for it", async () => {
    // A proof of 31 marks of eight kilobytes, a promise, and as much more as is asked for.
    const held = (fill: number): Uint8Array => detached([...Array.from({ length: 31 }, (_, i) => [0xff, ...other(8_100, i)]).flat(), 0xff, ...other(6_000, 39), 0xff, ...other(fill, 40), SHA256, ...pending(ALICE)]);
    const answer = [...append(times(700, [5])), ...block(974_281)];
    const spare = PROOF.bytes - held(200).length;
    expect(spare).toBeGreaterThan(800);
    // What is added is the branch, and one byte to fork it from the promise.
    const grown = answer.length + 1;
    const exact = 200 + spare - grown;
    const fits = await ask(held(exact), () => answer);
    expect([fits.up.changed, fits.up.ots.length]).toEqual([true, PROOF.bytes]);
    expect(await marksOf(fits.up.ots)).toEqual({ blocks: [974_281], pending: [ALICE] });
    const full = held(exact + 1);
    const no = await ask(full, () => answer);
    expect([no.up.changed, hex(no.up.ots) === hex(full), no.up.notes]).toEqual([false, true, ["alice.btc.calendar.opentimestamps.org: [INVALID_INPUT] the proof is longer than 262144 bytes"]]);
    // At a second answer the promise is given up before the block is counted: a proof with as many marks as there may be can still be put right.
    const marks = detached([...forks(PROOF.marks - 2, block(1)), SHA256, 0xff, ...pending(ALICE), ...block(2)]);
    const done = await ask(marks, () => [REVERSE, ...block(2)]);
    expect([done.up.changed, (await marksOf(done.up.ots)).blocks.length, (await marksOf(done.up.ots)).pending]).toEqual([true, PROOF.marks, []]);
    const over = await ask(marks, () => [0xff, ...block(3), ...block(4)]);
    expect([over.up.changed, hex(over.up.ots) === hex(marks), over.up.notes[0]?.includes("more than 128 attestations")]).toEqual([false, true, true]);
  }, 60_000);
});

/* ── what is read is what was given ────────────────────────────────────── */

describe("OS-3h (attest) — bytes are read, and never changed or taken for others", () => {
  it("★ a Buffer is read as the bytes it holds: nothing in a proof, or in an answer, writes into the caller's own", async () => {
    const at = detached([0xff, REVERSE, ...pending(BOB), SHA256, ...pending(ALICE)], Array.from({ length: 32 }, (_, i) => i));
    const given = Buffer.from(at);
    const fromBuffer = await parseOts(given);
    const plain = await parseOts(at);
    expect(hex(given)).toBe(hex(at));
    expect(snapshot(fromBuffer.timestamp)).toBe(snapshot(plain.timestamp));
    expect([hex(fromBuffer.digest), fromBuffer.digest instanceof Buffer]).toEqual([hex(plain.digest), false]);
    expect((await verifyOpenTimestamps(given, hex(plain.digest))).state).toBe("pending");
    const up = await upgradeOpenTimestamps(given, { fetch: async () => ok([0xff, REVERSE, ...block(1), SHA256, ...block(2)]) });
    expect([hex(given) === hex(at), hex((await parseOts(up.ots)).digest)]).toEqual([true, hex(plain.digest)]);
    expect(hex(up.ots)).toBe(hex((await upgradeOpenTimestamps(at, { fetch: async () => ok([0xff, REVERSE, ...block(1), SHA256, ...block(2)]) })).ots));
    const msg = Buffer.from(MSG.map((_, i) => i));
    const alone = await parseOtsTimestamp(u8([0xff, REVERSE, ...block(1), SHA256, ...block(2)]), msg);
    expect([...msg]).toEqual([...MSG.map((_, i) => i)]);
    expect(asSet(alone)).toEqual(asSet(await parseOtsTimestamp(u8([0xff, REVERSE, ...block(1), SHA256, ...block(2)]), MSG.map((_, i) => i))));
    const reversed = Buffer.from([1, 2, 3]);
    expect([...(await applyOtsOp({ op: "reverse" }, reversed))!, ...reversed]).toEqual([3, 2, 1, 1, 2, 3]);
    // What was read is a copy: what the caller does with the bytes afterwards changes nothing.
    const own = detached([0xff, ...other(6), ...append([1, 2, 3]), ...block(1)]);
    const kept = await parseOts(own);
    const was = snapshot(kept.timestamp) + hex(kept.digest);
    own.fill(0);
    expect(snapshot(kept.timestamp) + hex(kept.digest)).toBe(was);
    // A view into a larger buffer is those bytes and no others.
    const inside = Buffer.concat([Buffer.from([9, 9, 9]), at, Buffer.from([9, 9])]).subarray(3, 3 + at.length);
    expect(snapshot((await parseOts(inside)).timestamp)).toBe(snapshot(plain.timestamp));
  });

  it("what is not the format is refused, whatever it resembles", async () => {
    const good = [SHA256, ...block(1)];
    const bad: Record<string, Uint8Array> = {
      "nothing": new Uint8Array(0),
      "another magic": Uint8Array.from([1, ...detached(good).slice(1)]),
      "another major version": Uint8Array.from([...OTS_MAGIC, 2, SHA256, ...times(32, [0xab]), ...good]),
      "a file hash that is no hash": Uint8Array.from([...OTS_MAGIC, 1, REVERSE, ...times(32, [0xab]), ...good]),
      "cut short": detached(good).slice(0, -1),
      "cut short in the digest": Uint8Array.from([...OTS_MAGIC, 1, SHA256, ...times(31, [0xab])]),
      "bytes after it": detached([...good, 0]),
      "an operation nobody has": detached([0x09, ...good]),
      "an argument cut short": detached([0xf0, 40, 1, 2, 3]),
      "an argument past 4,096": detached([0xf0, ...varuint(4_097), ...times(4_097, [1]), ...block(1)]),
      "an attestation cut short": detached([0x00, 1, 2, 3, 4, 5, 6, 7, 8, 40, 1, 2]),
      "an attestation past 8,192 bytes": detached(other(8_193)),
      "bytes after a block's height": detached([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 2, 1, 1]),
      "bytes after a promise": detached([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 4, 2, 0x61, 0x62, 0x63]),
      "a promise by nobody": detached([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 1, 0]),
      "an address with a space": detached(pending("https://a.example/ x")),
      "an address with a question": detached(pending("https://a.example/?x")),
      "an address past 1,000": detached(pending(`https://${"a".repeat(1_000)}`)),
      "an address behind a byte order mark": detached([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 6, 5, 0xef, 0xbb, 0xbf, 0x61, 0x62]),
      "a height past 2^53": detached([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]),
      "a number that never ends": detached([0xf0, ...times(30, [0x80])]),
      "a number written in more bytes than there are": detached([0xf0, ...times(12, [0x80]), 0x00, ...good]),
    };
    for (const [label, bytes] of Object.entries(bad)) {
      const { got } = await timed(() => parseOts(bytes));
      expect(`${label}: ${got instanceof Error ? got.message.slice(0, 19) : "read"}`).toBe(`${label}: [MALFORMED_PAYLOAD]`);
      expect((await verifyOpenTimestamps(bytes, DIGEST)).state).toBe("invalid");
    }
    expect((await parseOts(detached(good))).timestamp.ops.length).toBe(1);
    expect((await parseOts(detached([...other(8_192)]))).timestamp.attestations.length).toBe(1);
    // A file's own hash says how long its digest is.
    for (const [tag, size, name] of [[SHA256, 32, "sha256"], [SHA1, 20, "sha1"], [RIPEMD160, 20, "ripemd160"], [KECCAK256, 32, "keccak256"]] as const) {
      const file = await parseOts(Uint8Array.from([...OTS_MAGIC, 1, tag, ...times(size, [0xab]), ...good]));
      expect([file.hashOp, file.digest.length, otsLeaves(file.timestamp).length]).toEqual([name, size, 1]);
    }
    // A digest is the one asked about to the last of its bytes.
    for (const other_ of [`${"ab".repeat(31)}ac`, `${"ab".repeat(8)}${"cd".repeat(24)}`, `ac${"ab".repeat(31)}`, "ab".repeat(31)]) expect(await verifyOpenTimestamps(detached(good), other_)).toMatchObject({ state: "invalid", digestOk: false });
    // Of every kind of mark, as many as there may be, and not one more.
    for (const mark of [block(1), pending(ALICE), other(0), [0x00, ...LITECOIN, 1, 7], [0x00, ...ETHEREUM, 1, 7]]) {
      expect((await parseOts(detached([...forks(PROOF.marks - 1, mark), ...mark]))).timestamp.attestations.length).toBe(PROOF.marks);
      await expect(parseOts(detached([...forks(PROOF.marks, mark), ...mark]))).rejects.toThrow("more than 128 attestations");
    }
  }, 60_000);

  // keccak256 is not computed here: what follows it starts from nothing, so an append can make any message at all of it.
  it("★ nothing behind an operation that is not computed here is ever final, or a batch's draw, whatever it is made to reach", async () => {
    const header = JSON.parse(readFileSync(join(W, "header-974281.json"), "utf8")) as { height: number; header: string };
    const root = [...Buffer.from(header.header, "hex").subarray(36, 68)];
    const headers = [{ height: header.height, headerHex: header.header }];
    expect((await verifyOpenTimestamps(detached([...block(header.height)], root), hex(u8(root)), { headers })).state).toBe("final");
    // Nor is a block of another chain's, whatever its height.
    for (const tag of [LITECOIN, ETHEREUM]) expect((await verifyOpenTimestamps(detached([0x00, ...tag, varuint(header.height).length, ...varuint(header.height)], root), hex(u8(root)), { headers })).state).toBe("invalid");
    for (const [label, after] of Object.entries({
      "the root itself": [KECCAK256, ...append(root)],
      "the root in two halves": [KECCAK256, ...append(root.slice(0, 16)), ...append(root.slice(16))],
      "further on": [SHA256, KECCAK256, REVERSE, HEXLIFY, ...append(root)],
      "prepended": [KECCAK256, 0xf1, 32, ...root],
    })) {
      const v = await verifyOpenTimestamps(detached([...after, ...block(header.height)]), DIGEST, { headers });
      expect(`${label}: ${v.state} ${v.timeUnix} ${v.by}`).toBe(`${label}: unchecked null nobody`);
      expect(otsLeaves((await parseOts(detached([...after, ...block(header.height)]))).timestamp).map((l) => l.unsupportedOp)).toEqual(["keccak256"]);
    }
    const draw = await syntheticDraw(DIGEST, { gap: 2 });
    const first = [...Buffer.from(draw.blocks[0]!, "hex").subarray(36, 68)];
    for (const after of [[KECCAK256, ...append(first)], [KECCAK256, ...append(first.slice(0, 9)), ...append(first.slice(9))]]) {
      const forged = await checkDrawBlocks({ stamp: bytesToBase64(detached([...after, ...block(draw.stampHeight)])), sealDigest: DIGEST, blocks: draw.blocks, coinbase: draw.coinbase, drawHeight: draw.drawHeight, minWorkBits: TEST_FLOOR });
      expect([forged.ok, forged.problems.join().includes("has no Bitcoin attestation")]).toEqual([false, true]);
    }
  }, 120_000);
});

/* ── a list is no way around it ────────────────────────────────────────── */

describe("OS-3h (attest) — a proof is computed once, and only when it is over what was asked about", () => {
  const hashes = async (f: () => Promise<unknown>): Promise<number> => {
    const hashing = spyOn(crypto.subtle, "digest");
    try {
      await f();
      return hashing.mock.calls.length;
    } finally {
      hashing.mockRestore();
    }
  };
  const heavy = (digest: string): Uint8Array => detached([...forks(7, [...times(128, [SHA256]), ...other(0)]), ...times(128, [SHA256]), ...other(0)], [...Buffer.from(digest, "hex")]);

  it("a proof over another digest, or over no SHA-256, is said to be so and none of it is computed", async () => {
    let verdict: unknown;
    expect(await hashes(async () => (verdict = await verifyOpenTimestamps(heavy("cd".repeat(32)), DIGEST)))).toBe(0);
    expect(verdict).toMatchObject({ state: "invalid", digestOk: false, detail: "the proof is over cdcdcdcdcdcdcdcd…, not abababababababab…" });
    const sha1 = Uint8Array.from([...OTS_MAGIC, 1, SHA1, ...times(20, [0xab]), ...times(200, [SHA256]), ...block(1)]);
    expect(await hashes(async () => (verdict = await verifyOpenTimestamps(sha1, "ab".repeat(20))))).toBe(0);
    expect(verdict).toMatchObject({ state: "invalid", digestOk: false, detail: "the proof is not over a SHA-256 digest" });
    expect(await hashes(() => verifyOpenTimestamps(heavy(DIGEST), DIGEST))).toBe(1_024);
  });

  it("★ an audit reads the witnesses of a head once, however many copies of that signed head the files hold, and says the same", async () => {
    const files = readLogDirectory(join(import.meta.dir, "vectors", "log", "original"));
    const before = await auditLog(files);
    const head = before.checkpoints[0]!;
    const env = files.checkpoints.find((c) => (checkpointPayloadOf(c as never)?.treeSize ?? 0) === head.treeSize)!;
    const witnesses = Array.from({ length: 5 }, () => ({ treeSize: head.treeSize, witness: { kind: "opentimestamps" as const, proofBase64: bytesToBase64(heavy(head.report.payloadSha256!)) } }));
    const audit = async (copies: number): Promise<{ readonly n: number; readonly report: Awaited<ReturnType<typeof auditLog>> }> => {
      let report!: Awaited<ReturnType<typeof auditLog>>;
      const n = await hashes(async () => (report = await auditLog({ ...files, checkpoints: [...files.checkpoints, ...Array.from({ length: copies }, () => env)], witnesses: [...files.witnesses, ...witnesses] })));
      return { n, report };
    };
    const [one, twenty] = [await audit(0), await audit(20)];
    expect(one.n).toBeGreaterThan(5 * 1_024);
    // Twenty copies cost what checking their signatures costs, and not five proofs more each.
    expect(twenty.n - one.n).toBeLessThan(1_024);
    const of = (r: Awaited<ReturnType<typeof auditLog>>): unknown[] => r.checkpoints.filter((c) => c.treeSize === head.treeSize).map((c) => c.witnesses);
    expect(of(twenty.report).length).toBe(21);
    for (const w of of(twenty.report)) expect(w).toEqual(of(one.report)[0]);
  }, 60_000);

  it("two heads of one size are two heads: each is given the witnesses that stamp it, and told of the ones that do not", async () => {
    const k = await generateKeyPair();
    const did = deriveDid(k.publicKey);
    const signer = { keyid: did, privateKey: k.privateKey, publicKey: k.publicKey };
    const logId = `${did}/log/sample`;
    const store = new InMemoryLogStore();
    const log = await openTrustLog({ logId, store, signer });
    await log.append({ v: 1, kind: "trust-list", listId: "l", publisher: did, version: 1, issuedAtUnix: 1_760_000_100, sha256: "cd".repeat(32) });
    const first = await log.checkpoint(1_760_000_200);
    const second = await signCheckpoint({ ...checkpointPayloadOf(first)!, timestampUnix: 1_760_000_300 }, signer);
    const over = async (env: typeof first): Promise<{ treeSize: number; witness: { kind: "opentimestamps"; proofBase64: string } }> => ({ treeSize: 1, witness: { kind: "opentimestamps", proofBase64: bytesToBase64(detached(pending(ALICE), [...Buffer.from(await checkpointHash(env), "hex")])) } });
    const report = await auditLog({ descriptor: describeLog({ logId, startedAtUnix: 1_760_000_000 }), entries: [await store.entry(0)], checkpoints: [first, second, first], witnesses: [await over(first), await over(second)] });
    expect(report.checkpoints.map((c) => [c.timestampUnix - 1_760_000_000, c.witnesses.map((w) => w.digestOk)])).toEqual([
      [200, [true, false]],
      [200, [true, false]],
      [300, [false, true]],
    ]);
  });
});

/* ── every real proof ──────────────────────────────────────────────────── */

/** The decision log's own proofs, when this repository stands beside them (A-List). A stranger's checkout has none, and reads the two kept here. */
const BESIDE = ["anchors", "trust-log"].map((d) => join(import.meta.dir, "..", "..", "..", "..", d));
function proofsIn(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (n === ".venv" || n === "node_modules") return [];
    return statSync(p).isDirectory() ? proofsIn(p) : n.endsWith(".ots") ? [p] : [];
  });
}

/** Everything a real proof held before any calendar gave its block, and what each then answered. */
function beforeUpgrade(t: OtsTimestamp, answers: Map<string, OtsTimestamp>): OtsTimestamp {
  if (t.attestations.some((a) => a.kind === "pending")) {
    if (t.ops.length > 0) answers.set(hex(t.msg), { msg: t.msg, attestations: t.attestations.filter((a) => a.kind !== "pending"), ops: t.ops });
    return { msg: t.msg, attestations: t.attestations.filter((a) => a.kind === "pending"), ops: [] };
  }
  return { msg: t.msg, attestations: [...t.attestations], ops: t.ops.map(({ op, next }) => ({ op, next: beforeUpgrade(next, answers) })) };
}
/** The same proof with each promise taken off whose block it holds: what a second answer makes of it. The reference client keeps them. */
function settled(t: OtsTimestamp): OtsTimestamp {
  return { msg: t.msg, attestations: t.attestations.filter((a) => a.kind !== "pending" || t.ops.length === 0), ops: t.ops.map(({ op, next }) => ({ op, next: settled(next) })) };
}
const bare = (t: OtsTimestamp): Uint8Array => serializeOts({ hashOp: "sha256", digest: t.msg, timestamp: t }).slice(OTS_MAGIC.length + 2 + t.msg.length);

/**
 * What each calendar answered when the proof was stamped: the branches of the first place that has several. The nonce is
 * there when nothing but a nonce and a hash came before, as this package's own stamp makes it; documents stamped together
 * have a path between.
 */
function stamped(t: OtsTimestamp): { readonly nonce: Uint8Array | null; readonly answers: OtsTimestamp[] } {
  let at = t;
  const path: OtsOp[] = [];
  while (at.ops.length === 1 && at.attestations.length === 0) {
    path.push(at.ops[0]!.op);
    at = at.ops[0]!.next;
  }
  const [first, second] = path;
  const nonce = path.length === 2 && first?.op === "append" && first.arg.length === 16 && second?.op === "sha256" ? first.arg : null;
  return { nonce, answers: at.ops.map((o) => ({ msg: at.msg, attestations: [], ops: [o] })) };
}

async function everyRealProof(paths: readonly string[]): Promise<{ readonly answers: number; readonly promises: number }> {
  let total = 0;
  let promises = 0;
  for (const path of paths) {
    const bytes = new Uint8Array(readFileSync(path));
    const file = await parseOts(bytes);
    expect(`${path}: ${hex(serializeOts(file)) === hex(bytes)}`).toBe(`${path}: true`);
    const v = await verifyOpenTimestamps(bytes, hex(file.digest));
    expect(`${path}: ${v.state} ${v.digestOk}`).toBe(`${path}: ${v.state === "pending" ? "pending" : "unchecked"} true`);
    // What a calendar answers, read alone; and the proof merged with itself is the proof.
    const alone = await parseOtsTimestamp(bare(file.timestamp), file.digest);
    expect(asSet(alone)).toEqual(asSet(file.timestamp));
    const merged = (await parseOts(bytes)).timestamp;
    mergeOtsTimestamps(merged, alone);
    expect(snapshot(merged)).toBe(snapshot(file.timestamp));
    // Taken back to what it was while it waited, and given each real calendar's real answer again: the same proof.
    const answers = new Map<string, OtsTimestamp>();
    const before = beforeUpgrade(file.timestamp, answers);
    const waiting = serializeOts({ ...file, timestamp: before });
    const finished = hex(serializeOts({ ...file, timestamp: settled(file.timestamp) }));
    const real: FetchBytes = async (url) => {
      const t = answers.get(url.split("/timestamp/")[1]!);
      return t === undefined ? gone : ok(bare(t));
    };
    const up = await upgradeOpenTimestamps(waiting, { fetch: real });
    expect(`${path}: ${hex(up.ots) === hex(bytes)} ${up.changed}`).toBe(`${path}: true ${answers.size > 0}`);
    // Given the same answers again, the promises are taken off, and nothing else is touched: every block is over what it was over.
    const again = await upgradeOpenTimestamps(up.ots, { fetch: real });
    expect(`${path}: ${hex(again.ots) === finished} ${again.changed}`).toBe(`${path}: true ${answers.size > 0}`);
    const over = (u: Uint8Array): Promise<string[]> => parseOts(u).then((f) => otsLeaves(f.timestamp).flatMap((l) => (l.attestation.kind === "bitcoin" ? [`${l.attestation.height} ${hex(l.msg)}`] : [])).sort());
    expect(await over(again.ots)).toEqual(await over(bytes));
    const asked: string[] = [];
    await upgradeOpenTimestamps(again.ots, { fetch: async (url) => (asked.push(url), gone) });
    expect(`${path}: ${asked.length}`).toBe(`${path}: ${otsLeaves(file.timestamp).filter((l) => l.attestation.kind === "pending").length - answers.size}`);
    // Stamped again from the calendars' own first answers: the same proof too.
    const first = stamped(before);
    if (first.answers.length > 1) {
      const at = first.answers.map((_, i) => `https://${i}.example`);
      const s = await stampOpenTimestamps(hex(file.digest), { ...(first.nonce === null ? {} : { nonce: first.nonce }), calendars: at, minCalendars: at.length, fetch: async (url) => ok(bare(first.answers[at.indexOf(url.replace("/digest", ""))]!)) });
      expect(`${path}: ${s.problems.join()}`).toBe(`${path}: `);
      expect(`${path}: ${first.nonce === null || hex(s.ots) === hex(waiting)}`).toBe(`${path}: true`);
      promises += at.length;
    }
    total += answers.size;
  }
  return { answers: total, promises };
}

describe("OS-3h (attest) — every real proof still reads", () => {
  it("the two kept here: read, rewritten, merged, stamped and upgraded again by the calendars' own answers", async () => {
    const paths = proofsIn(W);
    expect(paths.length).toBe(2);
    expect(await everyRealProof(paths)).toEqual({ answers: 4, promises: 4 });
  }, 60_000);

  it("the decision log's own, when it stands beside this repository", async () => {
    const [anchors, ...others] = BESIDE.map(proofsIn);
    if (anchors === undefined || anchors.length === 0) {
      console.warn("A-List's anchors are not beside this repository — its proofs were not read");
      return;
    }
    expect(anchors.length).toBeGreaterThanOrEqual(25);
    const real = await everyRealProof(anchors);
    expect(real.answers).toBeGreaterThanOrEqual(88);
    expect(real.promises).toBeGreaterThanOrEqual(96);
    await everyRealProof(others.flat());
  }, 120_000);
});
