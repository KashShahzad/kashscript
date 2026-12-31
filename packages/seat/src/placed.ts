// ============================================================================
// Rows placed under a head (WS-11, 3 of 5; `contract/0.21`; the workspace
// plan's §4.6, and WS-10's carried item).
// ----------------------------------------------------------------------------
// The host's answer to a head request carries, placed under the answered head,
// the ledger's opening, its time-zone entries and the asking seat's own takes,
// so a page reads the business's day only in a zone its own ledger holds, and
// holds the seat a sign-in named to a take the ledger carries.
//
// THE DEVICE CHECKS EVERY PLACEMENT ITSELF, as it checks evidence (OS-11r):
// each row proves its place under the head — the row's index, time, chain
// link, the host's signature on the row, and its path — and carries this
// ledger's establishment and principal. The opening is read by who signed it
// and where (the host's own key, at row zero), never by an act's name: this
// package names none. Each take counts only as evidence counts a take
// (OS-11t; take.ts): signed by the device its actor names, under a sign-in a
// passkey made at this address, never by the host's key. As in evidence, it
// does not prove the seat was given that passkey: a device and a passkey the
// host made itself pass, so a caller holding a sign-in's seat to a take
// matches the take's key to its own passkey. What the other rows mean is the
// caller's to read, by each body's act. A placement that does not prove
// refuses the whole answer: null, and nothing read.
// ============================================================================

import type { DsseEnvelope } from "@kashscript/attest/dsse";

import { isObj } from "./bytes.ts";
import { bodyOf, type EntryBody } from "./entry.ts";
import type { RowAt } from "./evidence.ts";
import { ENTRY_FORMAT, ENTRY_FORMAT_FIRST, ENTRY_PAYLOAD_TYPE, HEX64, ISO_INSTANT, ledgerChainOf } from "./format.ts";
import { rowHashOf, rowInHead } from "./proof.ts";
import { type EvidenceContext, passkeyOfTake, signedBy } from "./take.ts";
import type { HeadRef } from "./tree.ts";

/** A row proven under a head: its entry, its body as signed, and where it stands. */
export interface PlacedRow {
  readonly entry: DsseEnvelope;
  readonly body: EntryBody;
  readonly at: RowAt;
}

/** What a head answer places under its head: the ledger's opening, its time-zone rows and the asking seat's own takes. */
export interface PlacedRows {
  readonly opening: PlacedRow;
  readonly zones: readonly PlacedRow[];
  readonly takes: readonly PlacedRow[];
}

const isPath = (p: unknown): p is readonly string[] => Array.isArray(p) && p.every((x) => typeof x === "string" && HEX64.test(x));

/**
 * Reads what a head answer placed under a head this device checked. Every row proves its place under that head and is
 * this ledger's; the opening is its first row, signed by the host's key; every take is a seat's own row — the given
 * seat's, where the device knows one — and counts only as evidence counts a take (OS-11t): signed by the device its
 * actor names, its passkey the key it names, under a sign-in that passkey made at this address. Anything else reads as
 * nothing: null, whole. A runtime that cannot run an algorithm these signatures need throws `ALG_UNAVAILABLE`, and says
 * of no row that it is not this ledger's (KS-B3).
 */
export async function placedRows(
  placed: unknown,
  head: HeadRef,
  ctx: EvidenceContext,
  seat: string | null,
): Promise<PlacedRows | null> {
  if (!isObj(placed) || Object.keys(placed).sort().join() !== "opening,takes,zones" || !Array.isArray(placed.zones) || !Array.isArray(placed.takes)) return null;
  const sessionId = ledgerChainOf(ctx.establishment);
  const one = async (p: unknown): Promise<PlacedRow | null> => {
    if (!isObj(p) || !isObj(p.entry) || !isObj(p.at)) return null;
    const { stepIndex, claimedAt, previousHash, signature, path } = p.at;
    if (typeof stepIndex !== "number" || !Number.isSafeInteger(stepIndex) || stepIndex < 0 || stepIndex >= head.treeSize) return null;
    if (typeof claimedAt !== "string" || !ISO_INSTANT.test(claimedAt) || typeof previousHash !== "string" || !HEX64.test(previousHash) || typeof signature !== "string" || !isPath(path)) return null;
    const entry = p.entry as unknown as DsseEnvelope;
    const hash = await rowHashOf(entry, { sessionId, stepIndex, hostKey: ctx.hostKey, claimedAt, previousHash, signature });
    if (hash === null || !(await rowInHead(hash, stepIndex, head, path))) return null;
    if (entry.payloadType !== ENTRY_PAYLOAD_TYPE) return null;
    const body = bodyOf(entry);
    if (body === null || (body.v !== ENTRY_FORMAT && body.v !== ENTRY_FORMAT_FIRST) || body.establishment !== ctx.establishment || body.principal !== ctx.orgDid) return null;
    return { entry, body, at: { stepIndex, claimedAt, previousHash, signature, path } };
  };
  // The opening: this ledger's first row, signed by the host's key this device knows — by who signed it and where, never by an act's name.
  const opening = await one(placed.opening);
  if (opening === null || opening.at.stepIndex !== 0 || opening.body.actor.kind !== "host" || opening.body.actor.key !== ctx.hostKey || !(await signedBy(opening.entry, ctx.hostKey))) return null;
  const zones: PlacedRow[] = [];
  for (const p of placed.zones) {
    const row = await one(p);
    if (row === null) return null;
    zones.push(row);
  }
  const takes: PlacedRow[] = [];
  for (const p of placed.takes) {
    const row = await one(p);
    if (row === null || row.body.actor.kind !== "seat" || (seat !== null && row.body.actor.seat !== seat)) return null;
    // As evidence asks it of a take (§7, step 6): the device its actor names, vouched for by its passkey here; never the host's key.
    if ((await passkeyOfTake(row.entry, row.body.actor.seat, row.body.actor.key, ctx)) === null) return null;
    takes.push(row);
  }
  return { opening, zones, takes };
}
