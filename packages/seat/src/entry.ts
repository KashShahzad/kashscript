// ============================================================================
// What a seat's device signs (OS-11 (1/2), 4 of 4): an entry's body as the
// device makes and reads it, a work mandate, and their hashes. The shapes are
// the ledger's (`ledger-entry/2`, `work-mandate/1`); the host's own reader
// adds what only its reducer reads (a helper's run, each act's data).
// Nothing here reads a manifest or names an act: the caller says which act,
// at which version, touching which objects.
// ============================================================================

import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { rethrowIfOutOfRoom } from "@kashscript/identity-core";

import { base64ToBytes, fromUtf8, isObj, jcs, sha256Hex } from "./bytes.ts";
import type { ENTRY_FORMAT, ENTRY_FORMAT_FIRST, WORK_MANDATE_FORMAT } from "./format.ts";
import type { EntryCeremony } from "./statement.ts";
import type { HeadRef } from "./tree.ts";

export interface SeatActor {
  readonly kind: "seat";
  readonly seat: string;
  /** The seat's passkey, by its did:kash: the key a work mandate names. */
  readonly key: string;
  /** This sign-in's device key, by its did:kash: the key that signed this entry. */
  readonly device: string;
}

export interface HostActor {
  readonly kind: "host";
  readonly key: string;
}

export interface HelperActor {
  readonly kind: "helper";
  readonly helper: string;
  readonly key: string;
}

/** An act, by the name its manifest gives it and the version it is signed at: the caller's to say. */
export interface ActRef {
  readonly name: string;
  readonly version: number;
}

export interface ObjectRef {
  readonly kind: string;
  readonly id: string;
}

export interface MandateCitation {
  readonly id: string;
  /** SHA-256 hex of the work mandate's canonical bytes. */
  readonly hash: string;
}

/** The rule version an act is done under. */
export interface RuleCitation {
  readonly id: string;
  readonly hash: string;
}

/** A seat's act signs bytes a helper laid out: the exception the helper raised to ask for the signature. */
export interface PreparedCitation {
  readonly exception: string;
}

/** The DSSE payload of every entry, as a device signs and reads it. */
export interface EntryBody {
  readonly v: typeof ENTRY_FORMAT | typeof ENTRY_FORMAT_FIRST;
  readonly establishment: string;
  readonly act: ActRef;
  readonly actor: SeatActor | HostActor | HelperActor;
  readonly principal: string;
  readonly mandate: MandateCitation | null;
  readonly rule: RuleCitation | null;
  readonly objects: readonly ObjectRef[];
  /** The ledger's head its signer had checked when it signed; never from reading (d49). */
  readonly after?: HeadRef;
  readonly text?: string;
  readonly check?: "same-person";
  readonly data?: Readonly<Record<string, unknown>>;
  readonly ceremony?: EntryCeremony;
  /** A helper's entry only: the host reads what it holds. */
  readonly run?: object;
  readonly prepared?: PreparedCitation;
}

/** A work mandate (`kash.mandate`'s shape, its scope naming acts). */
export interface WorkMandate {
  readonly v: typeof WORK_MANDATE_FORMAT;
  readonly id: string;
  readonly principal: string;
  readonly delegate: { readonly key: string; readonly kind: "seat"; readonly role: string };
  readonly scope: { readonly acts: readonly string[] };
  readonly dates: { readonly from: string; readonly until: string };
  readonly practice?: true;
}

/** A helper's work mandate: the same shape, with the helper as its delegate. */
export interface HelperMandate {
  readonly v: typeof WORK_MANDATE_FORMAT;
  readonly id: string;
  readonly principal: string;
  readonly delegate: { readonly key: string; readonly kind: "helper"; readonly role: "helper" };
  readonly scope: { readonly acts: readonly string[] };
  readonly dates: { readonly from: string; readonly until: string };
  readonly practice?: true;
}

/** An entry's content id: SHA-256 hex of its DSSE payload bytes. */
export async function entryIdOf(envelope: DsseEnvelope): Promise<string> {
  return sha256Hex(base64ToBytes(envelope.payload));
}

/** The body inside an envelope, or null when the payload is not canonical JSON of an object. */
export function bodyOf(envelope: DsseEnvelope): EntryBody | null {
  try {
    const text = fromUtf8(base64ToBytes(envelope.payload));
    const parsed: unknown = JSON.parse(text);
    if (!isObj(parsed) || jcs(parsed) !== text) return null;
    return parsed as unknown as EntryBody;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}

/** SHA-256 hex of a work mandate's canonical bytes: what an entry cites it by. */
export async function mandateHashOf(m: WorkMandate | HelperMandate): Promise<string> {
  return sha256Hex(jcs(m));
}
