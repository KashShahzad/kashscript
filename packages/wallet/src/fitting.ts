/**
 * Which of their own records a person means, where more than one answers (RW-46).
 *
 * A view names them in words its holder knows, and the holder says which one. None of it leaves this device: what is
 * sent is the record alone, and nothing in it says that another fitted or that there was a choice (d41, d49).
 */

import { lookupListing } from "@kashscript/attest/holder";
import type { WalletCore } from "./core";
import { hidesText, showsNothing } from "./json-text";
import { signedPayloadOf, type HeldEntry } from "./records";

/** One of the person's own records that would answer by itself. */
export interface FittingRecord {
  /** Its slot in this wallet: what a choice names, and what `records.get` takes. */
  readonly slot: string;
  /** Whose it is: the label the person's place has, else the label of a list they pinned, else its identifier. */
  readonly who: string;
  /** What it is for, in the line its issuer signed. Null where it has none a screen can show. */
  readonly what: string | null;
  /** Its days: the time it is about, else when it was signed. */
  readonly fromUnix: number;
  readonly untilUnix: number;
  /** Whether it is the one a yes to this view sends. */
  readonly picked: boolean;
}

/** By need or criterion, the records that would each answer it: only where more than one would. */
export type Fitting = Readonly<Record<string, readonly FittingRecord[]>>;
/** A person's choice: for a need or a criterion, a record by its slot. */
export type Choice = Readonly<Record<string, string>>;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const member = (v: unknown, name: string): unknown => (isObject(v) ? v[name] : undefined);

/** A time as a record writes it, in unix seconds: an ISO date-time, or the seconds themselves. */
function secondsOf(v: unknown): number | null {
  const t = typeof v === "number" ? v : typeof v === "string" ? Date.parse(v) / 1000 : Number.NaN;
  return Number.isFinite(t) ? Math.floor(t) : null;
}

export async function fittingRecord(core: WalletCore, entry: HeldEntry, picked: boolean): Promise<FittingRecord> {
  const { slot, artifact, manifest, local } = entry;
  const payload = signedPayloadOf(artifact);
  const predicate = member(payload, "predicate");

  const place = local.counterparty === null ? null : await core.relationships.find(local.counterparty);
  const given = place !== null && place.label !== place.counterparty ? place.label : null;
  const { listing } = lookupListing(manifest.issuer, manifest.type.tag, await core.trust.trustReports(), core.now());
  const who = given ?? (listing?.pinned === true ? listing.label : null) ?? local.counterparty ?? manifest.issuer;

  const line = member(member(payload, "action"), "summary") ?? member(member(predicate, "rule"), "id");
  const what = typeof line === "string" && !hidesText(line) && !showsNothing(line) ? line : null;

  const span = [predicate, member(payload, "meta"), payload].map((o) => member(o, "window")).find(isObject);
  const from = secondsOf(span?.from ?? span?.start);
  const until = secondsOf(span?.to ?? span?.end);
  const signed = secondsOf(member(payload, "timestamp")) ?? secondsOf(member(payload, "iat")) ?? manifest.receivedAtUnix;
  return { slot, who, what, fromUnix: from ?? until ?? signed, untilUnix: until ?? from ?? signed, picked };
}
