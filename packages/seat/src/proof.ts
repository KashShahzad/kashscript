// ============================================================================
// Holding the host to what it showed (OS-3h): the checks a seat's
// device makes on every answer, and an auditor makes on a file.
// ----------------------------------------------------------------------------
//   · a head is this ledger's, and signed by its host's key;
//   · a head holds everything an earlier head held, unchanged and in place;
//   · a row is the entry that was signed, at the time the host claims, and it
//     is in that head.
//
// Every check is the kernel's (`@kashscript/attest`): its checkpoint, its RFC
// 9162 proofs, its chain hash. Nothing here asks anyone anything: what it is
// given is what it checks. It never decides about a person; it says whether a
// ledger is the one that was seen before.
// ============================================================================

import { chainBlockHash, hexToBytes } from "@kashscript/attest/chain";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { verifyCheckpoint } from "@kashscript/attest/log";
import { rfc6962VerifyConsistency, rfc6962VerifyInclusion } from "@kashscript/attest/witness";
import { rethrowIfOutOfRoom } from "@kashscript/identity-core";

import { HEX64 } from "./format.ts";
import { type HeadRef, ledgerLogId, rowLeafOf } from "./tree.ts";

/** A path in a proof: sibling hashes, hex. No real one is longer. */
export function isPath(v: unknown): v is string[] {
  return Array.isArray(v) && v.length <= 64 && v.every((p) => typeof p === "string" && HEX64.test(p));
}

export interface ReadHead {
  readonly ok: true;
  readonly head: HeadRef;
  /** SHA-256 of the signed payload bytes: what a public witness stamps, through its batch. */
  readonly payloadSha256: string | null;
  /** False when this browser cannot run the host's key's algorithm (Ed25519). The head is read; its signature is judged elsewhere. */
  readonly signatureChecked: boolean;
}

export interface HeadRefusal {
  readonly ok: false;
  readonly code: "HEAD_NOT_THIS_LEDGERS";
  readonly message: string;
}

/** Read a signed head, as this ledger's: the log its host's key names, signed by that key and no other. Throws nothing but the runtime's own failure to make room (KS-B2). */
export async function readHead(envelope: unknown, hostKey: string): Promise<ReadHead | HeadRefusal> {
  const r = await verifyCheckpoint(envelope, { logId: ledgerLogId(hostKey) });
  if (r.treeSize !== null && r.rootHash !== null) {
    const head = { treeSize: r.treeSize, rootHash: r.rootHash };
    if (r.ok) return { ok: true, head, payloadSha256: r.payloadSha256, signatureChecked: true };
    // A browser without Ed25519 judges no signature; everything else about the head is still held to the proofs.
    if (r.reason === "RUNTIME_CANNOT_CHECK") return { ok: true, head, payloadSha256: null, signatureChecked: false };
  }
  return { ok: false, code: "HEAD_NOT_THIS_LEDGERS", message: "This is not a head of this ledger signed by its host's key." };
}

/** Does `later` hold everything `earlier` held, unchanged and in place? By the proof alone; false for anything that does not prove it. */
export async function headExtends(earlier: HeadRef, later: HeadRef, proof: unknown): Promise<boolean> {
  if (!isPath(proof)) return false;
  return rfc6962VerifyConsistency(earlier.treeSize, later.treeSize, proof.map(hexToBytes), hexToBytes(earlier.rootHash), hexToBytes(later.rootHash));
}

/** Is the row with this chain hash row `index` of this head? By its path alone. */
export async function rowInHead(rowHash: string, index: number, head: HeadRef, path: unknown): Promise<boolean> {
  if (!isPath(path) || !HEX64.test(rowHash)) return false;
  return rfc6962VerifyInclusion(await rowLeafOf(rowHash), index, head.treeSize, path.map(hexToBytes), hexToBytes(head.rootHash));
}

/** A ledger's row but for its entry: with the entry its device signed, what the kernel hashes it from. */
export interface RowParts {
  readonly sessionId: string;
  readonly stepIndex: number;
  readonly hostKey: string;
  readonly claimedAt: string;
  readonly previousHash: string;
  readonly signature: string;
}

/** The chain hash of the row that holds this entry: the kernel's, worked out here from what was signed here. Null when it cannot be. */
export async function rowHashOf(entry: DsseEnvelope, p: RowParts): Promise<string | null> {
  try {
    return await chainBlockHash({ sessionId: p.sessionId, stepIndex: p.stepIndex, actorDid: p.hostKey, payloadMutation: { entry, claimedAt: p.claimedAt }, signature: p.signature }, p.previousHash);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}
