/**
 * Status and revocation — the one check that may touch the network
 * (specs/holder-contract.md §4).
 *
 * Aligned to **W3C Bitstring Status List v1.0**: a record carries a
 * `BitstringStatusListEntry` as `credentialStatus` inside its own signed
 * payload; the issuer publishes one list whose `encodedList` is the multibase
 * (`u`, base64url) GZIP of a bitstring, index 0 being the left-most bit. The
 * envelope is ours — a DSSE envelope, `payloadType` = {@link DST_STATUS_LIST} —
 * so this is "aligned to" the standard, never "a Verifiable Credential".
 *
 * Why this is consistent with ADR-0018's rejection of a hosted status
 * endpoint: the list is the **issuer's**, never ours; a record's signature
 * verifies without it; the status is a separate verdict that names its own
 * time; and a list can be **carried** (prefetched by the holder, presented with
 * the record) as well as fetched. {@link fetchStatusLists} is the only function
 * in attest that takes a `fetch`, and nothing calls it unless asked.
 *
 * Status lists correlate, so: never a per-record list, at least
 * {@link STATUS_LIST_MIN_ENTRIES} entries (the standard's own floor), indexes
 * assigned at random, and the holder prefetches on its own schedule.
 *
 * A list has a greatest size too ({@link STATUS_LIST_MAX_ENTRIES}), since anyone
 * can sign one and what is packed can hold hundreds of times its own length. That
 * bound is this reader's, and the standard names none (KS-A1e).
 */

import { AttestError } from "../errors";
import { bytesToBase64Url } from "../ed25519";
import { isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { bareEnvelope, signEnvelope, verifyEnvelope, type DsseEnvelope, type DsseSigner } from "../dsse";
import { STATUS_LIST_MAX_BYTES, gunzip, gzip, type InflateFunction } from "./gzip";
import { decodeEnvelopePayload } from "../envelope-payload";
import { heldResolver } from "../check-keys";
import { partBytes } from "../one-spelling";
import { keyOfResolved, stripFragment, type KeyResolver, type KeySource } from "./keys";
import { canonicalSignerOf } from "../signing";
import { CLOCK_SKEW_SEC, isDateable, unixText as iso } from "../unix-time";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

export const DST_STATUS_LIST = "application/vnd.kash.status-list+json" as const;
export const STATUS_LIST_FORMAT = "kashscript-status-list/1" as const;
/** 131,072 entries = 16 KiB uncompressed — W3C Bitstring Status List's minimum. */
export const STATUS_LIST_MIN_ENTRIES = 131_072;
/** 8,388,608 entries = 1 MiB uncompressed: the most this reader takes and this writer makes. The standard names no most. */
export const STATUS_LIST_MAX_ENTRIES = STATUS_LIST_MAX_BYTES * 8;
/** What is packed has a bound of its own: twice the unpacked one. The greatest list takes about two thirds of it with nothing saved by packing. */
const MOST_PACKED_CHARACTERS = STATUS_LIST_MAX_BYTES * 2;

/**
 * What a set bit means. `revocation` and `suspension` are W3C Bitstring Status
 * List's. The other two are d91's terminal states, as custom purposes (the
 * standard allows any string): `supersession` — a later attestation that cites
 * this one replaces it (W3C's `refresh` does not invalidate, so it is not this);
 * `withdrawal` — withdrawn by its signer, which counts only inside the
 * withdrawal window (d84 P4.4). The third terminal state, expiry, is the clock's
 * and needs no list.
 */
export const STATUS_PURPOSES = ["revocation", "suspension", "supersession", "withdrawal"] as const;
export type StatusPurpose = (typeof STATUS_PURPOSES)[number];

/** How long a verifier here relies on a list that states no `ttl` (W3C assumes no default; this is the checker's own, stated in every verdict): one day. */
export const DEFAULT_STATUS_CACHE_SEC = 86_400;

const isPurpose = (v: unknown): v is StatusPurpose => typeof v === "string" && (STATUS_PURPOSES as readonly string[]).includes(v);

/** What a record carries as `credentialStatus` — W3C `BitstringStatusListEntry`. */
export interface StatusListEntry {
  readonly type: "BitstringStatusListEntry";
  readonly statusPurpose: StatusPurpose;
  /** A decimal integer, written as a string as the standard writes it. */
  readonly statusListIndex: string;
  /** The URL of the list — shared by many records, never one per record. */
  readonly statusListCredential: string;
}

export interface StatusListPayload {
  readonly format: typeof STATUS_LIST_FORMAT;
  readonly type: "BitstringStatusList";
  /** The URL the list is served at. Entries point here. */
  readonly id: string;
  /** The keyid that signs the envelope. */
  readonly issuer: string;
  readonly statusPurpose: StatusPurpose;
  /** `u` + base64url(GZIP(bitstring)). */
  readonly encodedList: string;
  /** The issuer's own claim of when this list was true — the "as of" in every verdict. */
  readonly issuedAtUnix: number;
  readonly validUntilUnix: number | null;
  /** Milliseconds a verifier may cache it (the standard's `ttl`). */
  readonly ttl?: number;
}

export type StatusListFailureReason =
  | "MALFORMED_STATUS_LIST"
  | "STATUS_LIST_TYPE_MISMATCH"
  | "STATUS_LIST_SIGNATURE_INVALID"
  | "STATUS_LIST_UNDECODABLE"
  | "STATUS_LIST_TOO_SMALL";

export interface StatusListReport {
  readonly ok: boolean;
  readonly id: string | null;
  readonly issuer: string | null;
  readonly issuerKeySource: KeySource | null;
  readonly statusPurpose: StatusPurpose | null;
  readonly issuedAtUnix: number | null;
  readonly validUntilUnix: number | null;
  /** `validUntilUnix` is null or not yet passed. An expired list decides nothing. */
  readonly current: boolean;
  /** The list's own `ttl`, in milliseconds, or null when it states none. */
  readonly ttlMs: number | null;
  /** Until when a verifier relies on it: `issuedAt + ttl` (or the checker's day when it states none), never past `validUntil`. */
  readonly cacheUntilUnix: number | null;
  readonly entries: number;
  /** How the verifier got it. `fetched` is the only networked path in attest. */
  readonly source: "carried" | "fetched";
  readonly reason: StatusListFailureReason | null;
  readonly notes: readonly string[];
  /** The decoded bitstring (not part of any wire format). */
  readonly bits: Uint8Array | null;
}

export type StatusState =
  /** The list's bit is clear, as of its time: not revoked, suspended, superseded or withdrawn — whichever the list is for. */
  | "not-revoked"
  | "revoked"
  | "suspended"
  /** d91: a later attestation that cites this one replaces it. */
  | "superseded"
  /** d91: withdrawn by its signer (a presented countersign withdrawal, or a withdrawal list's bit). */
  | "withdrawn"
  /** d91: expired by the clock — terminal, and no list is needed to say so. */
  | "expired"
  | "unknown"
  | "no-status-entry";

export interface StatusVerdict {
  readonly state: StatusState;
  /** The time the verdict is true as of — a list's `issuedAtUnix`, or a revocation's own date. */
  readonly asOfUnix: number | null;
  readonly source: "carried" | "fetched" | "presented" | null;
  readonly listId: string | null;
  /** Until when the list it rests on is relied on — its `ttl`, or the checker's day; null when no list. */
  readonly cacheUntilUnix: number | null;
  /** Past its cache time when checked: the reading stands as of the list's time, and a fresh list may say otherwise. */
  readonly stale: boolean;
  /** The sentence a surface shows. It always says what it rests on. */
  readonly text: string;
}

export interface CheckStatusOptions {
  /** The time checked. With it, the verdict says whether the list is past its cache time. */
  readonly nowSec?: number;
  /** The most this verifier accepts: a list older than this decides nothing (`unknown`). Unset, a stale list still decides, and says it is stale. */
  readonly maxAgeSec?: number;
  /** The record's own signed expiry: past it, the state is `expired` (d91's clock), whatever any list says. */
  readonly recordExpiresAtUnix?: number | null;
  /** When the record was signed, for the withdrawal window. */
  readonly recordSignedAtUnix?: number | null;
  /** d84 P4.4's window — the founder's number. Unset, a withdrawal reads as withdrawn and the verdict says the window was not checked. */
  readonly withdrawalWindowSec?: number;
}

/* ── the bitstring ─────────────────────────────────────────────────────── */

/** A zeroed bitstring of `entries` bits (a multiple of 8, from the least size to the greatest). */
export function createStatusBitstring(entries: number = STATUS_LIST_MIN_ENTRIES): Uint8Array {
  if (!Number.isInteger(entries) || entries < STATUS_LIST_MIN_ENTRIES || entries > STATUS_LIST_MAX_ENTRIES || entries % 8 !== 0) {
    throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a status list needs a multiple of 8 entries, at least ${STATUS_LIST_MIN_ENTRIES} and at most ${STATUS_LIST_MAX_ENTRIES}`) : "");
  }
  return new Uint8Array(entries / 8);
}

/** Index 0 is the left-most bit: the most significant bit of the first byte. */
export function getStatusBit(bits: Uint8Array, index: number): boolean {
  const byte = bits[index >> 3];
  if (byte === undefined) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`status index ${index} is outside the list`) : "");
  return (byte & (0x80 >> (index & 7))) !== 0;
}

export function setStatusBit(bits: Uint8Array, index: number, on: boolean): void {
  const i = index >> 3;
  if (!Number.isInteger(index) || index < 0 || i >= bits.length) {
    throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`status index ${index} is outside the list`) : "");
  }
  const mask = 0x80 >> (index & 7);
  bits[i] = on ? bits[i]! | mask : bits[i]! & ~mask;
}

export async function encodeStatusList(bits: Uint8Array): Promise<string> {
  return "u" + bytesToBase64Url(await gzip(bits));
}

/** The bitstring of an `encodedList`. Throws for one that does not decode, and for one past either bound: what is packed, and what it comes to. */
export async function decodeStatusList(encoded: string, opts?: { inflate?: InflateFunction | undefined }): Promise<Uint8Array> {
  if (typeof encoded !== "string" || !encoded.startsWith("u")) {
    throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("encodedList must be multibase base64url (a leading 'u')") : "");
  }
  if (encoded.length > MOST_PACKED_CHARACTERS) throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`longer than ${MOST_PACKED_CHARACTERS} characters while still packed`) : "");
  return gunzip(partBytes(encoded.slice(1)), opts?.inflate);
}

/* ── reading a record's pointer ────────────────────────────────────────── */

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The well-formed `credentialStatus` of a signed payload, or null. */
export function statusEntryOf(signedPayload: unknown): StatusListEntry | null {
  if (!isPlainObject(signedPayload)) return null;
  const s = signedPayload.credentialStatus;
  if (
    !isPlainObject(s) ||
    s.type !== "BitstringStatusListEntry" ||
    !isPurpose(s.statusPurpose) ||
    typeof s.statusListIndex !== "string" ||
    !/^(0|[1-9][0-9]*)$/.test(s.statusListIndex) ||
    typeof s.statusListCredential !== "string"
  ) {
    return null;
  }
  return {
    type: "BitstringStatusListEntry",
    statusPurpose: s.statusPurpose,
    statusListIndex: s.statusListIndex,
    statusListCredential: s.statusListCredential,
  };
}

/* ── the list ──────────────────────────────────────────────────────────── */

function failedList(reason: StatusListFailureReason, note: string, source: "carried" | "fetched", partial: Partial<StatusListReport> = {}): StatusListReport {
  return {
    ok: false,
    id: null,
    issuer: null,
    issuerKeySource: null,
    statusPurpose: null,
    issuedAtUnix: null,
    validUntilUnix: null,
    current: false,
    ttlMs: null,
    cacheUntilUnix: null,
    entries: 0,
    bits: null,
    ...partial,
    source,
    reason,
    notes: [note],
  };
}

/** Until when a list is relied on: `issuedAt + ttl` (or the checker's day when it states none), never past its `validUntil`. */
function cacheUntilOf(issuedAtUnix: number, validUntilUnix: number | null, ttlMs: number | null): number {
  const byTtl = issuedAtUnix + (ttlMs !== null ? Math.floor(ttlMs / 1000) : DEFAULT_STATUS_CACHE_SEC);
  return validUntilUnix === null ? byTtl : Math.min(byTtl, validUntilUnix);
}

export interface VerifyStatusListOptions {
  /** Resolves the issuer's key: self-certifying DID, trust list, or held key. */
  readonly resolveKey: KeyResolver;
  readonly nowSec?: number | undefined;
  readonly source?: "carried" | "fetched" | undefined;
  readonly inflate?: InflateFunction | undefined;
}

/** Verify a status list's signature and shape, and decode it. Offline. */
export async function verifyStatusList(envelope: DsseEnvelope, opts: VerifyStatusListOptions): Promise<StatusListReport> {
  const source = opts.source ?? "carried";
  if (!isPlainObject(envelope) || typeof envelope.payloadType !== "string" || !Array.isArray(envelope.signatures)) {
    return failedList("MALFORMED_STATUS_LIST", "not a DSSE envelope", source);
  }
  if (envelope.payloadType !== DST_STATUS_LIST) {
    return failedList("STATUS_LIST_TYPE_MISMATCH", `payloadType is ${JSON.stringify(envelope.payloadType)}`, source);
  }
  const p = decodeEnvelopePayload(envelope);
  if (
    !isPlainObject(p) ||
    p.format !== STATUS_LIST_FORMAT ||
    p.type !== "BitstringStatusList" ||
    typeof p.id !== "string" ||
    typeof p.issuer !== "string" ||
    !isPurpose(p.statusPurpose) ||
    typeof p.encodedList !== "string" ||
    // Every verdict from the list says when the list was made, so it is a time a date can hold (KS-A1d).
    !isDateable(p.issuedAtUnix) ||
    (p.validUntilUnix !== null && typeof p.validUntilUnix !== "number") ||
    (p.ttl !== undefined && !(typeof p.ttl === "number" && Number.isSafeInteger(p.ttl) && p.ttl >= 0))
  ) {
    return failedList("MALFORMED_STATUS_LIST", "payload is not a kashscript-status-list/1 document", source);
  }
  const ttlMs = typeof p.ttl === "number" ? p.ttl : null;
  const partial: Partial<StatusListReport> = {
    id: p.id,
    issuer: p.issuer,
    statusPurpose: p.statusPurpose,
    issuedAtUnix: p.issuedAtUnix,
    validUntilUnix: p.validUntilUnix as number | null,
    ttlMs,
    cacheUntilUnix: cacheUntilOf(p.issuedAtUnix, p.validUntilUnix as number | null, ttlMs),
  };
  const key = heldResolver(opts.resolveKey)(p.issuer); // a name that is a key is held to that key (KS-H1)
  let signed = false;
  try {
    const res = await verifyEnvelope(envelope, (kid) => (kid === p.issuer && key !== null ? keyOfResolved(key) : null));
    signed = res.verifiedKeyids.includes(p.issuer);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    if (isAlgorithmUnsupported(err)) throw err;
    signed = false;
  }
  if (!signed) {
    return failedList("STATUS_LIST_SIGNATURE_INVALID", "not signed by its named issuer (or the issuer's key is unknown)", source, partial);
  }
  let bits: Uint8Array;
  try {
    bits = await decodeStatusList(p.encodedList, { inflate: opts.inflate });
  } catch (err) {
    rethrowIfOutOfRoom(err);
    const why = err instanceof AttestError ? `: ${err.message.replace(/^\[[A-Z_]+\]\s*/, "")}` : "";
    return failedList("STATUS_LIST_UNDECODABLE", `encodedList does not decode as multibase base64url GZIP${why}`, source, partial);
  }
  const entries = bits.length * 8;
  if (entries < STATUS_LIST_MIN_ENTRIES) {
    return failedList(
      "STATUS_LIST_TOO_SMALL",
      `${entries} entries — below the ${STATUS_LIST_MIN_ENTRIES} floor, so an index could stand out`,
      source,
      { ...partial, entries },
    );
  }
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const current = p.validUntilUnix === null || now <= (p.validUntilUnix as number);
  const notes: string[] = ["the list's time is the issuer's own claim"];
  if (!current) notes.push("past its validUntil — it decides nothing until a fresh list is presented");
  return {
    ok: true,
    ...partial,
    issuerKeySource: key?.source ?? null,
    current,
    entries,
    bits,
    source,
    reason: null,
    notes,
  } as StatusListReport;
}

/** What a clear bit says, by the list's purpose. */
const CLEAR_TEXT: Readonly<Record<StatusPurpose, string>> = {
  revocation: "valid unless revoked",
  suspension: "not suspended",
  supersession: "not superseded",
  withdrawal: "not withdrawn",
};

/** What a list's report says where its issuer signed it and what it holds cannot be read. Any other fault leaves open who signed it, or what it is. */
const SIGNED_BUT_UNREAD: ReadonlySet<StatusListFailureReason | null> = new Set<StatusListFailureReason | null>(["STATUS_LIST_UNDECODABLE", "STATUS_LIST_TOO_SMALL"]);

/** Whether its issuer signed this list, whether or not what it holds can be read (KS-B3). One that cannot be read says nothing, and is known to be there. */
export function issuerSignedList(list: StatusListReport): boolean {
  return list.ok || SIGNED_BUT_UNREAD.has(list.reason);
}

/** The lists that speak for an entry, one issuer's together: each that its issuer signed, stands under its address and is for its purpose. */
function listsFor(entry: StatusListEntry, lists: readonly StatusListReport[]): readonly (readonly StatusListReport[])[] {
  const byIssuer = new Map<string, StatusListReport[]>();
  for (const l of lists) {
    if (!issuerSignedList(l) || l.id !== entry.statusListCredential || l.statusPurpose !== entry.statusPurpose) continue;
    // One name for one issuer, under either spelling of its key (RW-19 B).
    const issuer = l.issuer === null ? "" : (canonicalSignerOf(l.issuer) ?? stripFragment(l.issuer));
    const own = byIssuer.get(issuer);
    if (own === undefined) byIssuer.set(issuer, [l]);
    else own.push(l);
  }
  return [...byIssuer.values()];
}

/**
 * What one issuer's lists say of an entry, from the newest to the older until one says something of it (KS-B3). What an
 * older list withdraws stands beside a newer one that says nothing, and its *not revoked* does not: then nothing is
 * known. Of one second, a list that says nothing is read as if it were the newer. `asOfOneTime`, for lists of which none
 * is known to be the later: all of them are read, as those of one second are.
 */
function readFromNewest(lists: readonly StatusListReport[], read: (list: StatusListReport) => StatusVerdict, asOfOneTime: boolean): StatusVerdict | null {
  const newestFirst = [...lists].sort((a, b) => (b.issuedAtUnix ?? 0) - (a.issuedAtUnix ?? 0));
  let silent: StatusVerdict | null = null;
  let said: StatusVerdict | null = null;
  for (const [i, list] of newestFirst.entries()) {
    if (said !== null && !asOfOneTime && list.issuedAtUnix !== newestFirst[i - 1]!.issuedAtUnix) break;
    const v = read(list);
    if (v.state === "unknown") silent ??= v;
    else said = said === null ? v : moreCareful(said, v);
  }
  if (said === null || silent === null) return said ?? silent;
  return said.state === "not-revoked" ? silent : { ...said, text: `${said.text} — another list of its issuer's, of ${iso(silent.asOfUnix as number)}, says nothing of it` };
}

/** Of two verdicts on one record the more careful: withdrawn over not known, and that over standing. Of two alike, the one as of the older time. */
function moreCareful(a: StatusVerdict, b: StatusVerdict): StatusVerdict {
  const care = (v: StatusVerdict): number => (v.state === "not-revoked" ? 0 : v.state === "unknown" ? 1 : 2);
  if (care(a) !== care(b)) return care(a) > care(b) ? a : b;
  return (b.asOfUnix ?? 0) < (a.asOfUnix ?? 0) ? b : a;
}

/**
 * The status of one record, from lists already verified. Never touches the
 * network. `lists` may mix carried and fetched lists; the verdict names which.
 *
 * **The newest list of each issuer decides (KS-B2),** in whatever order they are
 * given: a file may hold an older one beside a newer, and a caller may fetch the
 * newer behind what a file carries. Whose list it should be, this check cannot
 * tell, since anybody can sign one under any address. So where two issuers' lists
 * stand under one, the more careful reading stands, and a list of the holder's
 * own, dated tomorrow, lifts no withdrawal. A caller that knows the issuer gives
 * that issuer's lists alone.
 *
 * **Newest by the reader's own clock (KS-B3).** With `opts.nowSec`, a list dated
 * more than {@link CLOCK_SKEW_SEC} ahead of it is read beside the newest of those
 * that are not, never in its place, and the more careful reading stands. Its date
 * is all it is newer by. Alone, it says what it says. Of several that are ahead
 * none is known to be the later, since a reader whose own clock is behind has
 * today's list among them: all are read, as those of one second are.
 *
 * **And a newer list that says nothing lifts nothing:** one its issuer signed that
 * cannot be read, one past its `validUntil` or the caller's `maxAgeSec`, one that
 * does not reach the record's place. What an older list withdraws then stands, and
 * says so; its *not revoked* does not.
 *
 * KS-Q4: with `opts.nowSec` the verdict states the list's cache time and
 * whether it has passed — a stale list's reading stands as of its own time and
 * says a fresh list may differ (W3C: `ttl` asks for a refresh and does not end
 * a list's validity). With `opts.maxAgeSec` a list older than that decides
 * nothing. A list past its `validUntil` decides nothing. d91's three
 * terminal states are named: `expired` (the record's own clock, given in
 * `opts.recordExpiresAtUnix`), `superseded` and `withdrawn`.
 */
export function checkStatus(entry: StatusListEntry | null, lists: readonly StatusListReport[], opts: CheckStatusOptions = {}): StatusVerdict {
  const base = { cacheUntilUnix: null, stale: false } as const;
  if (opts.recordExpiresAtUnix != null && opts.nowSec !== undefined && opts.nowSec >= opts.recordExpiresAtUnix) {
    return {
      ...base,
      state: "expired",
      asOfUnix: opts.recordExpiresAtUnix,
      source: null,
      listId: entry?.statusListCredential ?? null,
      text: `expired by the clock at ${iso(opts.recordExpiresAtUnix)} — a terminal state; no list is needed to say so`,
    };
  }
  if (entry === null) {
    return {
      ...base,
      state: "no-status-entry",
      asOfUnix: null,
      source: null,
      listId: null,
      text: "no status entry in the signed record — it can be withdrawn only by expiry or a presented revocation",
    };
  }
  let verdict: StatusVerdict | null = null;
  for (const own of listsFor(entry, lists)) {
    const shown = firstShown(own, Number(entry.statusListIndex));
    const ahead = (l: StatusListReport): boolean => opts.nowSec !== undefined && (l.issuedAtUnix ?? 0) > opts.nowSec + CLOCK_SKEW_SEC;
    for (const areAhead of [false, true]) {
      const group = own.filter((l) => ahead(l) === areAhead);
      const read = readFromNewest(group, (list) => readIn(list, entry, shown, opts), areAhead);
      if (read !== null) verdict = verdict === null ? read : moreCareful(verdict, read);
    }
  }
  return (
    verdict ?? {
      ...base,
      state: "unknown",
      asOfUnix: null,
      source: null,
      listId: entry.statusListCredential,
      text: `status not checked — the list ${entry.statusListCredential} was not presented (fetching it is the one networked check)`,
    }
  );
}

/** The time of the earliest of one issuer's lists that shows an entry's bit set, looked for once, when it is first asked for. */
function firstShown(own: readonly StatusListReport[], index: number): () => number {
  let first: number | null = null;
  return () => (first ??= own.reduce((at, l) => (l.issuedAtUnix !== null && l.issuedAtUnix < at && l.bits !== null && index < l.entries && getStatusBit(l.bits, index) ? l.issuedAtUnix : at), Infinity));
}

/** What one list says of an entry. `shown` is when its issuer's lists under this address first showed the bit set: a withdrawal's window is judged by that one. */
function readIn(list: StatusListReport, entry: StatusListEntry, shown: () => number, opts: CheckStatusOptions): StatusVerdict {
  const cacheUntilUnix = list.cacheUntilUnix ?? cacheUntilOf(list.issuedAtUnix as number, list.validUntilUnix, list.ttlMs);
  if (list.bits === null) {
    return {
      state: "unknown",
      asOfUnix: list.issuedAtUnix,
      source: list.source,
      listId: list.id,
      cacheUntilUnix,
      stale: true,
      text: `status unknown — the list its issuer made at ${iso(list.issuedAtUnix as number)} cannot be read`,
    };
  }
  if (!list.current) {
    return {
      state: "unknown",
      asOfUnix: list.issuedAtUnix,
      source: list.source,
      listId: list.id,
      cacheUntilUnix,
      stale: true,
      text: `status unknown — the presented list is past its validUntil`,
    };
  }
  const index = Number(entry.statusListIndex);
  if (!Number.isSafeInteger(index) || index >= list.entries) {
    return { state: "unknown", asOfUnix: list.issuedAtUnix, source: list.source, listId: list.id, cacheUntilUnix, stale: false, text: "status unknown — the index is outside the list" };
  }
  const asOf = list.issuedAtUnix as number;
  if (opts.maxAgeSec !== undefined && opts.nowSec !== undefined && opts.nowSec - asOf > opts.maxAgeSec) {
    return {
      state: "unknown",
      asOfUnix: asOf,
      source: list.source,
      listId: list.id,
      cacheUntilUnix,
      stale: true,
      text: `status unknown — the list is from ${iso(asOf)}, older than this verifier accepts (${opts.maxAgeSec} s): fetch a fresh one`,
    };
  }
  const stale = opts.nowSec !== undefined && opts.nowSec > cacheUntilUnix;
  const how = list.source === "fetched" ? "fetched from the issuer" : "carried with the record, nothing fetched";
  const staleText = stale ? ` — older than its cache time (until ${iso(cacheUntilUnix)}): a newer list may say otherwise; fetch a fresh one` : "";
  const purpose = entry.statusPurpose;
  if (getStatusBit(list.bits, index)) {
    if (purpose === "withdrawal") {
      const shownAt = Math.min(asOf, shown());
      const windowText =
        opts.withdrawalWindowSec === undefined || opts.recordSignedAtUnix == null
          ? " — the withdrawal window was not checked here (d84 P4.4's number, set by the founder)"
          : shownAt <= opts.recordSignedAtUnix + opts.withdrawalWindowSec
            ? ` — inside the withdrawal window${shownAt < asOf ? `, first shown by the list of ${iso(shownAt)}` : ""}`
            : " — this list is dated after the withdrawal window closed: an earlier list, or the trust log, shows whether it came in time";
      return { state: "withdrawn", asOfUnix: asOf, source: list.source, listId: list.id, cacheUntilUnix, stale, text: `withdrawn as of ${iso(asOf)} (${how})${windowText}${staleText}` };
    }
    if (purpose === "supersession") {
      return {
        state: "superseded",
        asOfUnix: asOf,
        source: list.source,
        listId: list.id,
        cacheUntilUnix,
        stale,
        text: `superseded as of ${iso(asOf)} (${how}) — a later attestation that cites it replaces it; this list does not say which${staleText}`,
      };
    }
    const state = purpose === "suspension" ? "suspended" : "revoked";
    return { state, asOfUnix: asOf, source: list.source, listId: list.id, cacheUntilUnix, stale, text: `${state} as of ${iso(asOf)} (${how})${staleText}` };
  }
  return {
    state: "not-revoked",
    asOfUnix: asOf,
    source: list.source,
    listId: list.id,
    cacheUntilUnix,
    stale,
    text: `${CLEAR_TEXT[purpose]}, as of ${iso(asOf)} (${how})${staleText}`,
  };
}

/* ── the one networked function ────────────────────────────────────────── */

export type FetchLike = (url: string) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface FetchedStatusList {
  readonly url: string;
  readonly envelope: DsseEnvelope | null;
  readonly error: string | null;
}

/**
 * Fetch each distinct list URL once. **The only networked function in attest**,
 * and it takes `fetch` explicitly so every call site shows it. The fetch reveals
 * to the list's host that someone is checking *that list* — never which index,
 * which is why lists are large and shared.
 */
export async function fetchStatusLists(urls: readonly string[], fetchImpl: FetchLike): Promise<readonly FetchedStatusList[]> {
  const out: FetchedStatusList[] = [];
  for (const url of [...new Set(urls)]) {
    if (!/^https:\/\//.test(url)) {
      out.push({ url, envelope: null, error: "only https:// status lists are fetched" });
      continue;
    }
    try {
      const res = await fetchImpl(url);
      if (!res.ok) {
        out.push({ url, envelope: null, error: `HTTP ${res.status}` });
        continue;
      }
      // What a server adds outside DSSE's own members is signed by nobody, and is not handed on (KS-A1b).
      out.push({ url, envelope: bareEnvelope((await res.json()) as DsseEnvelope), error: null });
    } catch (e) {
      out.push({ url, envelope: null, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return out;
}

/** Sign a status list (the issuer's side). Refuses a list below the size floor, and one longer than this reader takes. */
export async function signStatusList(payload: StatusListPayload, signer: DsseSigner): Promise<DsseEnvelope> {
  if (payload.format !== STATUS_LIST_FORMAT || payload.type !== "BitstringStatusList") {
    throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("format must be kashscript-status-list/1, type BitstringStatusList") : "");
  }
  if (signer.keyid !== payload.issuer) throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the signer must be the named issuer") : "");
  const bits = await decodeStatusList(payload.encodedList);
  if (bits.length * 8 < STATUS_LIST_MIN_ENTRIES) {
    throw new AttestError("INVALID_INPUT", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a status list needs at least ${STATUS_LIST_MIN_ENTRIES} entries`) : "");
  }
  return signEnvelope(payload, DST_STATUS_LIST, signer, { canonical: true });
}
