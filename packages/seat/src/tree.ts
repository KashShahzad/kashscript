// ============================================================================
// The ledger's tree, and its heads (OS-3h).
// ----------------------------------------------------------------------------
// The record is the kernel's chain, unchanged. Beside it stands RFC 6962's
// Merkle tree over the rows' chain hashes, built as the rows come. A tree's root
// fixes every row in it, in order; and two roots can be shown to belong to one
// ledger, the later holding all of the earlier, by a few hashes and no row.
// That is what a seat's device is given, and checks: it is never shown the
// rows, which are other people's work, and it can still tell when one is gone.
//
// A HEAD IS THE KERNEL'S CHECKPOINT (`@kashscript/attest/log`), signed by the
// host's key for this one ledger: the number of rows, the root, and the head
// before. Everything in it is fixed by the rows, so there is one head for each
// length of a ledger and two heads of one length that differ are a host's own
// signature against itself. IT STATES NO TIME: the checkpoint's field is zero,
// because the last row's time would tell whoever holds a head when somebody
// else last acted. A row's time is in the row, and its seat's.
//
// Checking a proof is the kernel's code, everywhere. Making one is here, because
// the kernel's makers read every leaf each time: this keeps the whole subtrees,
// and makes a root or a proof in a few hashes however long the ledger is. The
// suite holds it equal to the kernel's, proof by proof.
// ============================================================================

import { hexToBytes } from "@kashscript/attest/chain";
import { LOG_CHECKPOINT_FORMAT, type LogCheckpointPayload, type TreeHeadRef } from "@kashscript/attest/log";
import { rfc6962LeafHash } from "@kashscript/attest/witness";

import { bytesToHex, isObj, sha256, utf8 } from "./bytes.ts";
import { HEAD_LEAF_TAG, HEX64, LEDGER_LOG_SUFFIX, ROW_LEAF_TAG } from "./format.ts";

/** A head named without its signature: so many rows, with this root. What an entry's `after` carries. */
export type HeadRef = TreeHeadRef;

const concat = (...parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};

/** A row's leaf: its chain hash under the row's tag, as RFC 6962 hashes a leaf. */
export function rowLeafOf(rowHash: string): Promise<Uint8Array> {
  return rfc6962LeafHash(concat(utf8(ROW_LEAF_TAG), hexToBytes(rowHash)));
}

/** A head's leaf in a batch the public witnesses stamp: the SHA-256 of its signed payload, under the head's tag. */
export function headLeafOf(payloadSha256: string): Promise<Uint8Array> {
  return rfc6962LeafHash(concat(utf8(HEAD_LEAF_TAG), hexToBytes(payloadSha256)));
}

/** RFC 6962's inner node. */
const NODE = Uint8Array.of(0x01);
const nodeOf = (left: Uint8Array, right: Uint8Array): Promise<Uint8Array> => sha256(concat(NODE, left, right));

/** The largest power of two below `n` (RFC 9162 §2.1). */
function splitOf(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Exactly a head: a whole number of rows, and a root. */
export function isHeadRef(v: unknown): v is HeadRef {
  if (!isObj(v)) return false;
  const keys = Object.keys(v).sort().join();
  return keys === "rootHash,treeSize" && typeof v.treeSize === "number" && Number.isSafeInteger(v.treeSize) && v.treeSize >= 1 && typeof v.rootHash === "string" && HEX64.test(v.rootHash);
}

interface Head {
  readonly rootHash: string;
  /** The last row's time, as the host claims it, in whole seconds. */
  readonly timestampUnix: number;
}

/** A row's place in the tree, worked out but not yet taken: `commit` takes it, at once. */
export interface Growth {
  commit(): void;
}

/**
 * The tree over a ledger's rows. Append-only. Everything asked of it names the number of rows it is asked about, and rows
 * are never changed, so an answer about the first n rows is the same whatever was appended since.
 */
export class LedgerTree {
  /** `whole[k][i]`: the root over the 2^k rows that start at row i·2^k. Only whole ones. */
  private readonly whole: Uint8Array[][] = [[]];
  private readonly heads: Head[] = [];

  /** How many rows. */
  get size(): number {
    return this.heads.length;
  }

  /** The head of the whole ledger, or null before its first row. */
  get head(): HeadRef | null {
    return this.size === 0 ? null : this.headAt(this.size);
  }

  private atSize(treeSize: number): Head {
    const h = this.heads[treeSize - 1];
    if (h === undefined) throw new Error(`no head of ${treeSize} rows in a ledger of ${this.size}`);
    return h;
  }

  headAt(treeSize: number): HeadRef {
    return { treeSize, rootHash: this.atSize(treeSize).rootHash };
  }

  /** The last row's time, as the host claims it, in the head of so many rows. */
  timeAt(treeSize: number): number {
    return this.atSize(treeSize).timestampUnix;
  }

  /** Is this a head of this ledger: so many of its rows, with exactly this root? */
  has(head: HeadRef): boolean {
    return head.treeSize >= 1 && head.treeSize <= this.size && this.atSize(head.treeSize).rootHash === head.rootHash;
  }

  /**
   * The next row's place. The hashing is done here and nothing is changed until `commit`, so whoever reads the tree
   * meanwhile reads it as it was.
   */
  async grow(leaf: Uint8Array, timestampUnix: number): Promise<Growth> {
    const n = this.size;
    // The whole subtrees this row completes, from its own leaf up.
    const made: Uint8Array[] = [leaf];
    for (let i = n; i % 2 === 1; i = Math.floor(i / 2)) made.push(await nodeOf(this.whole[made.length - 1]![i - 1]!, made[made.length - 1]!));
    // The root: the whole subtrees of n + 1 rows, the smallest first. The smallest is the one just made.
    let root: Uint8Array | null = null;
    let level = 0;
    for (let s = n + 1; s > 0; s = Math.floor(s / 2), level++) {
      if (s % 2 === 0) continue;
      const peak: Uint8Array = level === made.length - 1 ? made[level]! : this.whole[level]![s - 1]!;
      root = root === null ? peak : await nodeOf(peak, root);
    }
    const rootHash = bytesToHex(root!);
    return {
      commit: () => {
        if (this.size !== n) throw new Error("the tree grew meanwhile");
        made.forEach((h, k) => (this.whole[k] ??= []).push(h));
        this.heads.push({ rootHash, timestampUnix });
      },
    };
  }

  /** The root over rows [lo, hi): from the whole subtrees kept, so in a few hashes. */
  private async over(lo: number, hi: number): Promise<Uint8Array> {
    const n = hi - lo;
    let k = 0;
    let size = 1;
    while (size < n) {
      size *= 2;
      k += 1;
    }
    if (size === n) return this.whole[k]![lo / n]!;
    const left = splitOf(n);
    return nodeOf(await this.over(lo, lo + left), await this.over(lo + left, hi));
  }

  /** Row `index`'s audit path in the head of `treeSize` rows, nearest first, hex (RFC 6962 §2.1.1). */
  async path(index: number, treeSize: number): Promise<string[]> {
    if (!Number.isSafeInteger(index) || index < 0 || index >= treeSize || treeSize > this.size) throw new Error(`no row ${index} in a head of ${treeSize} rows`);
    const out: Uint8Array[] = [];
    let lo = 0;
    let hi = treeSize;
    while (hi - lo > 1) {
      const left = splitOf(hi - lo);
      if (index < lo + left) {
        out.unshift(await this.over(lo + left, hi));
        hi = lo + left;
      } else {
        out.unshift(await this.over(lo, lo + left));
        lo += left;
      }
    }
    return out.map(bytesToHex);
  }

  /** The proof that the head of `to` rows holds every row of the head of `from`, unchanged and in place (RFC 9162 §2.1.4.1), hex. */
  async extension(from: number, to: number): Promise<string[]> {
    if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 1 || from > to || to > this.size) throw new Error(`no proof from ${from} rows to ${to} in a ledger of ${this.size}`);
    const sub = async (m: number, lo: number, hi: number, whole: boolean): Promise<Uint8Array[]> => {
      const n = hi - lo;
      if (m === n) return whole ? [] : [await this.over(lo, hi)];
      const left = splitOf(n);
      if (m <= left) return [...(await sub(m, lo, lo + left, whole)), await this.over(lo + left, hi)];
      return [...(await sub(m - left, lo + left, hi, false)), await this.over(lo, lo + left)];
    };
    return (await sub(from, 0, to, true)).map(bytesToHex);
  }
}

/** The log a ledger's heads belong to, by the kernel's naming: the host's key for this ledger is in the name, and only it signs them. */
export const ledgerLogId = (hostKey: string): string => `${hostKey}${LEDGER_LOG_SUFFIX}`;

/** What the host signs as the head of so many rows: the kernel's checkpoint, every field of it fixed by the rows. */
export function headPayloadOf(tree: LedgerTree, hostKey: string, treeSize: number): LogCheckpointPayload {
  return {
    format: LOG_CHECKPOINT_FORMAT,
    logId: ledgerLogId(hostKey),
    treeSize,
    rootHash: tree.headAt(treeSize).rootHash,
    timestampUnix: 0,
    previous: treeSize === 1 ? null : tree.headAt(treeSize - 1),
  };
}
