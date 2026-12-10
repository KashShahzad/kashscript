/**
 * BK-0 — attest reads the book's vectors (specs/book.md §9; test/vectors/book/, made by scripts/book-vectors.mjs with
 * Node's own crypto and nothing of ours). The kernel and the stranger's implementation must agree on every byte:
 * every leaf, every root, every head's name, both proofs — and every planted fault must fail on both sides. The
 * stranger's side runs as a subprocess (`node scripts/book-vectors.mjs --check`); the kernel's side runs here.
 *
 * The heads are unsigned in the design; the signed copies exist solely so `verifyCheckpoint` and `attest verify`
 * can read them (BK-P, finding 8) — and `attest verify` on one is where the 1970-01-01 blemish lived: a head that
 * states no time now prints that, not a date.
 */
import { beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hexToBytes } from "../src/chain";
import { checkpointHash, verifyCheckpoint, verifyLogConsistency } from "../src/log";
import type { DsseEnvelope } from "../src/dsse";
import { rfc6962ConsistencyProof, rfc6962LeafHash, rfc6962Tree, rfc6962VerifyConsistency, rfc6962VerifyInclusion } from "../src/witness/rfc6962";

const PKG = join(import.meta.dir, "..");
const V = join(import.meta.dir, "vectors", "book");
const WIN = process.platform === "win32";
const TAG = "kash-book-entry-v1\n";
const read = (name: string): any => JSON.parse(readFileSync(join(V, name), "utf8"));
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

interface VectorEntry {
  readonly index: number;
  readonly kind: string;
  readonly held: { readonly text: unknown; readonly hash: string };
  readonly kept: { readonly text: unknown; readonly hash: string };
  readonly leaf: string;
}

const book = read("book.json") as { logId: string; entries: VectorEntry[] };
const headsFile = read("heads.json") as { heads: { treeSize: number; payload: { rootHash: string; timestampUnix: number; logId: string }; name: string }[] };

function bookLeaf(held: string, kept: string): Promise<Uint8Array> {
  const tag = new TextEncoder().encode(TAG);
  const data = new Uint8Array(tag.length + 64);
  data.set(tag, 0);
  data.set(hexToBytes(held), tag.length);
  data.set(hexToBytes(kept), tag.length + 32);
  return rfc6962LeafHash(data);
}

let leaves: Uint8Array[] = [];
beforeAll(async () => {
  leaves = await Promise.all(book.entries.map((e) => bookLeaf(e.held.hash, e.kept.hash)));
});

describe("BK-0: the kernel rebuilds the stranger's book, byte for byte", () => {
  it("every leaf is the kernel's RFC 6962 leaf over the tag and the two hashes", () => {
    book.entries.forEach((e, i) => expect({ index: e.index, leaf: hex(leaves[i]!) }).toEqual({ index: e.index, leaf: e.leaf }));
  });

  it("every head's root is the kernel's tree over the leaves, and its name the hash of its canonical payload bytes", async () => {
    for (const h of headsFile.heads) {
      const tree = await rfc6962Tree(leaves.slice(0, h.treeSize));
      expect({ treeSize: h.treeSize, root: hex(tree.root) }).toEqual({ treeSize: h.treeSize, root: h.payload.rootHash });
      expect(h.payload.timestampUnix).toBe(0);
      expect(h.payload.logId).toBe(book.logId);
    }
  });

  it("the signed copies verify, carry no time, and their payload hash is the vector's name", async () => {
    for (const n of [1, 7, 12]) {
      const envelope = read(`head-${n}.dsse.json`) as DsseEnvelope;
      const r = await verifyCheckpoint(envelope, { logId: book.logId });
      expect({ n, ok: r.ok, reason: r.reason }).toEqual({ n, ok: true, reason: null });
      expect(r.timestampUnix).toBe(0);
      expect(r.treeSize).toBe(n);
      expect(await checkpointHash(envelope)).toBe(headsFile.heads[n - 1]!.name);
      expect(r.payloadSha256).toBe(headsFile.heads[n - 1]!.name);
    }
  });

  it("the audit paths are the kernel's, and each verifies to its head's root", async () => {
    for (const c of (read("inclusion.json") as { cases: { leafIndex: number; treeSize: number; rootHash: string; path: string[] }[] }).cases) {
      const tree = await rfc6962Tree(leaves.slice(0, c.treeSize));
      expect(tree.path(c.leafIndex).map(hex)).toEqual(c.path);
      expect(await rfc6962VerifyInclusion(leaves[c.leafIndex]!, c.leafIndex, c.treeSize, c.path.map(hexToBytes), hexToBytes(c.rootHash))).toBe(true);
    }
  });

  it("the consistency proof is the kernel's, and verifyLogConsistency reads the vector file whole", async () => {
    const cons = read("consistency-7-12.json") as { first: number; second: number; path: string[] };
    expect((await rfc6962ConsistencyProof(leaves, cons.first, cons.second)).map(hex)).toEqual(cons.path);
    const r = await verifyLogConsistency(read("consistency-7-12.json"), { logId: book.logId });
    expect({ ok: r.ok, reason: r.reason, consistent: r.consistent }).toEqual({ ok: true, reason: null, consistent: true });
  });
});

describe("BK-0: every planted fault fails", () => {
  it("the tampered head: the signature no longer verifies, and its payload hash is no head of the book", async () => {
    const envelope = read("faults/head-root-tampered.dsse.json") as DsseEnvelope;
    const r = await verifyCheckpoint(envelope, { logId: book.logId });
    expect({ ok: r.ok, reason: r.reason }).toEqual({ ok: false, reason: "CHECKPOINT_SIGNATURE_INVALID" });
    const names = new Set(headsFile.heads.map((h) => h.name));
    expect(names.has(await checkpointHash(envelope))).toBe(false);
  });

  it("the tampered consistency path does not verify", async () => {
    const r = await verifyLogConsistency(read("faults/consistency-path-tampered.json"), { logId: book.logId });
    expect({ ok: r.ok, reason: r.reason }).toEqual({ ok: false, reason: "NOT_CONSISTENT" });
  });

  it("the tampered audit path does not verify", async () => {
    const c = read("faults/inclusion-path-tampered.json") as { leafIndex: number; treeSize: number; rootHash: string; path: string[] };
    expect(await rfc6962VerifyInclusion(leaves[c.leafIndex]!, c.leafIndex, c.treeSize, c.path.map(hexToBytes), hexToBytes(c.rootHash))).toBe(false);
  });

  it("a swapped prefix is not consistent with the book — check 6's ground", async () => {
    const swapped = [...leaves.slice(0, 7)];
    [swapped[2], swapped[3]] = [swapped[3]!, swapped[2]!];
    const prefix = await rfc6962Tree(swapped);
    const whole = await rfc6962Tree(leaves);
    const proof = await rfc6962ConsistencyProof(leaves, 7, 12);
    expect(await rfc6962VerifyConsistency(7, 12, proof, prefix.root, whole.root)).toBe(false);
  });
});

describe("BK-0: the stranger's side, and the CLI", () => {
  it("node scripts/book-vectors.mjs --check passes: the vectors recompute from the spec, every refusal shows, every fault fails", () => {
    const r = spawnSync("node", ["scripts/book-vectors.mjs", "--check"], { cwd: PKG, encoding: "utf8", shell: WIN });
    expect({ status: r.status, tail: r.stdout.trim().split("\n").at(-1) }).toEqual({
      status: 0,
      tail: "every vector recomputed from the committed files; every refusal shows; every planted fault fails",
    });
  });

  it("attest verify reads a head that states no time without inventing 1970-01-01", () => {
    const build = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
    if (build.status !== 0) throw new Error(`build:bin failed:\n${build.stderr || build.stdout}`);
    const r = spawnSync("node", ["dist/bin/attest.js", "verify", "test/vectors/book/head-12.dsse.json"], { cwd: PKG, encoding: "utf8", shell: WIN });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("RESULT: PASS");
    expect(r.stdout).toContain("none — this head states no time");
    expect(r.stdout).not.toContain("1970-01-01");
  });
});
