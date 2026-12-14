// ============================================================================
// Evidence (OS-11 (1/2), 2 of 4; the workspace plan's §7.3, §2.3, R9; F9). In the seat package since 4 of 4: it names no act.
// ----------------------------------------------------------------------------
// A row whose state is made by signatures (`madeBy` on its object) carries
// evidence, asked for by a signed read of that one row and answered only to
// the seats that signed it and to the owner (the founder, 2026-12-01): the
// signed entries that made the state, each signer's `seat.take` and the grant
// of the mandate it cited, and the ledger's opening. Everyone else reads the
// state in plain words, with no tick.
//
// THE DEVICE CHECKS IT, and only then is the row green (§2.3): every entry the
// state needs, each once, each signed by its seat's device key, under a
// passkey signature over a statement vouching for that key, by the passkey its
// seat took; each over this row's object, with the row's fields what was
// signed; each mandate cited granted to that seat's passkey. A helper's
// signature never makes green. Evidence for another row, an older state, or
// one signature of two, checks nothing.
//
// EVERY ENVELOPE IS A ROW OF THE LEDGER THIS DEVICE HOLDS (OS-11r): each comes
// with its place in the ledger (the row's index, time, chain link, the host's
// signature on the row, and its path) under the head the device already
// holds, which the host signed and must keep holding for good. A
// host that makes up a seat (its own device key and passkey, a take with an
// invitation nobody made) cannot show it inside that head: and if it put the
// row in the ledger itself, it is there for good, for anyone checking the
// export to refuse. The device holds no new head for this: evidence is a read,
// and a read asks for no head (d49). A row signed after the head the device
// holds is not yet checked: it is, after the device's next sign-in or act.
//
// THE HONEST LIMIT: the chain ends at the host's opening row, which cites the
// organisation's mandate. The organisation's own key is not in the ledger, so
// the last step of R9 (to the organisation's key) waits for the engine.
//
// WHO ANSWERS (WS-10r): a checked verdict counts the signatures, the seats that
// answer for them, and those a passkey put in its seat's place made (by another
// seat, or by the owner's recovery, which the host signs itself). A row shows
// what `evidenceSays`: green only from two seats or more, each answering for
// one signature; one signature, or one seat answering twice, in words.
// ============================================================================

import { type DsseEnvelope, verifyEnvelope } from "@kashscript/attest/dsse";
import { resolveVerificationKey } from "@kashscript/attest/signing";

import { isObj } from "./bytes.ts";
import { bodyOf, type EntryBody, mandateHashOf, type WorkMandate } from "./entry.ts";
import { ENTRY_FORMAT, ENTRY_FORMAT_FIRST, ENTRY_PAYLOAD_TYPE, EVIDENCE_FORMAT, EVIDENCE_FORMAT_FIRST, HEX64, ISO_INSTANT, ledgerChainOf, SIGN_IN_STATEMENT_FORMAT } from "./format.ts";
import { rowHashOf, rowInHead } from "./proof.ts";
import { partHashOf, passkeyChallengeFor, readChallenge, readStatement } from "./statement.ts";
import { type HeadRef, isHeadRef } from "./tree.ts";
import { checkAssertion, passkeyOfCose, type RegisteredPasskey } from "./webauthn.ts";

/**
 * BUD-1's D (WS-12): a verdict's `why`, and the limit statement, are this device's own
 * words for tests and logs — the frame draws its own words beside a row, never these. A release build
 * defines KASH_DIAG to false and every sentence folds away at its own site; unbundled (every test,
 * the host, a page under test), the sentences ride whole.
 */
declare const KASH_DIAG: boolean | undefined;

/** Where an envelope is in the ledger: what the kernel hashes its row from, but for the entry, and its path under the head the device holds. */
export interface RowAt {
  readonly stepIndex: number;
  readonly claimedAt: string;
  readonly previousHash: string;
  readonly signature: string;
  readonly path: readonly string[];
}

/** A signed entry, and where it is in the ledger. */
export interface PlacedEntry {
  readonly entry: DsseEnvelope;
  readonly at: RowAt;
}

/** The evidence a row's signers and the owner are given. Unsigned itself: each part of it is signed, and checked alone, and each is a row of the head the device holds. */
export interface Evidence {
  readonly v: typeof EVIDENCE_FORMAT;
  readonly row: { readonly view: string; readonly id: string; readonly object: string; readonly state: string };
  /** The acts whose signatures make this state, as the manifest declares them. */
  readonly madeBy: readonly string[];
  /** The entries that made it, one for each act. */
  readonly entries: readonly PlacedEntry[];
  /**
   * For each seat that signed: the entry it took its seat with, and the grant of the mandate it signed under (none for an
   * act anyone it names may do). When it signed with a later passkey (WS-10), `passkeys` carries each link and each take
   * from its first passkey to the one that signed, in order: a link (made by a seat, or the host's recovery), then the take
   * on it.
   */
  readonly seats: Readonly<Record<string, { readonly take: PlacedEntry; readonly grant: PlacedEntry | null; readonly passkeys?: readonly PlacedEntry[] }>>;
  /** The ledger's opening, signed by the host's key: its first row. */
  readonly opening: PlacedEntry;
  /** The head every row is placed under: the one the device asked within, which it holds. */
  readonly within: HeadRef;
  /** What the evidence cannot show, in plain words. */
  readonly limit: string;
}

export const EVIDENCE_LIMIT =
  (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("Each signature is checked here, by the key that made it, back to the seat it was taken with, each passkey it took since, and the mandate it was granted, and each is a row of the ledger this device holds its host to. A passkey another seat put in a seat's place counts as that seat's, and signs only after its wait; one the owner's recovery put in place, which the host signs itself, counts as the owner's after its wait. Either is marked for good. What evidence cannot show is that nothing ended the seat or its mandate, or halted or replaced a passkey, before or after the signature: a host chooses the rows it shows, and can hide a row that would show it; and the device checks placement and signatures, never admission, so a row the ledger refused — a take, a link, a grant or a signature — may be shown as if admitted, passing only if the host wrote it into the ledger, where it is for good, for anyone checking it to refuse. Leaving rows out never changes whom a row the ledger admitted is answered by. The chain ends at the ledger's opening, signed by its host's key on the organisation's mandate: the organisation's own key is not in the ledger.") : "";

/**
 * What a device makes of a row's evidence. Checked, it says how many signatures make the state (each checked here), how
 * many seats answer for them (a passkey another seat put in a seat's place counts as that seat's), and how many of them a
 * passkey put in its seat's place made, by another seat or by the owner's recovery (WS-10r). Read it with `evidenceSays`:
 * `checked` alone never makes a row green.
 */
export type EvidenceVerdict =
  | { readonly checked: true; readonly signatures: number; readonly signers: number; readonly put: number }
  | { readonly checked: false; readonly why: string };

/**
 * How a row is shown from its verdict (the workspace plan's §2.3 and F9; WS-10r). Green, `every-signature`, only when the
 * state takes two signatures or more, each is checked here, and each is a different seat's. One signature where one is
 * enough is said in words, `one-key`, with no tick. Signatures one seat answers for more than once, `one-seat`, are said
 * in words too, never green: two signatures from one seat are not two. Not checked: `null`, and the state stays in words.
 * A put signature (`put`) is said beside whichever is shown.
 */
export type EvidenceSays = "every-signature" | "one-key" | "one-seat";

export function evidenceSays(v: EvidenceVerdict): EvidenceSays | null {
  if (!v.checked) return null;
  if (v.signatures < 2) return "one-key";
  return v.signers === v.signatures ? "every-signature" : "one-seat";
}

/** How long a passkey put in another's place waits before it signs (WS-10): the workspace plan's ruling 6. */
export const PUT_WAIT_MS = 72 * 3_600_000;

/**
 * What a device's own manifests say of the row's object (WS-10; OS-11r): which time field each act's moment is shown in,
 * and which fields carry the rule it was done under. Named by the caller, so this package names no act.
 */
export interface EvidenceDeclared {
  readonly madeAt?: Readonly<Record<string, string>>;
  readonly ruleFields?: readonly string[];
}

/** What a device knows of the ledger, and of the row it shows. */
export interface EvidenceContext {
  readonly establishment: string;
  readonly orgDid: string;
  readonly origin: string;
  readonly rpId: string;
  readonly hostKey: string;
}

export interface ShownRow {
  readonly view: string;
  readonly id: string;
  readonly object: string;
  readonly state: string;
  readonly fields: Readonly<Record<string, unknown>>;
}

const not = (why: string): EvidenceVerdict => ({ checked: false, why });

export async function signedBy(env: DsseEnvelope, key: string): Promise<boolean> {
  if (!isObj(env) || env.payloadType !== ENTRY_PAYLOAD_TYPE || !Array.isArray(env.signatures) || env.signatures.length !== 1 || env.signatures[0]!.keyid !== key) return false;
  try {
    const v = await verifyEnvelope(env, (k) => resolveVerificationKey(k));
    return v.ok && v.verifiedKeyids.includes(key);
  } catch {
    return false;
  }
}

function entryBodyOf(env: DsseEnvelope): EntryBody | null {
  if (!isObj(env) || env.payloadType !== ENTRY_PAYLOAD_TYPE) return null;
  const body = bodyOf(env);
  if (body === null || (body.v !== ENTRY_FORMAT && body.v !== ENTRY_FORMAT_FIRST)) return null;
  return body;
}

/** The id a shown field's value names: a seat's or a ref's, else the value itself. */
function shownValue(v: unknown): unknown {
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    if (typeof o.seat === "string") return o.seat;
    if (typeof o.id === "string") return o.id;
  }
  return v;
}

/**
 * The passkey a seat took, read from its `seat.take` or `passkey.take` entry, held to the seat, key, ledger and
 * passkey-vouched sign-in ceremony the signed entry names — asking the same of a take as `rememberSignIn` (G4).
 */
async function passkeyOfTake(take: DsseEnvelope | undefined, seat: string, key: string, ctx: EvidenceContext): Promise<RegisteredPasskey | null> {
  if (!isObj(take)) return null;
  const body = entryBodyOf(take);
  if (body === null || body.establishment !== ctx.establishment || body.principal !== ctx.orgDid || body.actor.kind !== "seat" || body.actor.seat !== seat || body.actor.key !== key) return null;
  if (!(await signedBy(take, body.actor.device))) return null;
  const p = (body.data as { passkey?: Record<string, unknown> } | undefined)?.passkey;
  if (!isObj(p) || p.did !== key || typeof p.credentialId !== "string" || typeof p.cose !== "string" || (p.alg !== "ES256" && p.alg !== "EdDSA")) return null;
  // Its algorithm and did:kash are the key's own, never the take's word for them, as `rememberSignIn` reads them: else one
  // passkey could stand behind two seats under two names, and the one-key check would not see it (the founder's ruling,
  // 2026-12-07).
  const derived = passkeyOfCose(p.credentialId, p.cose);
  if (!derived.ok || derived.passkey.did !== p.did || derived.passkey.alg !== p.alg) return null;
  // The take must itself be signed in by the passkey it registers, vouching for the device that signed it, at this address (G4).
  if ((await checkSignInCeremony(body, derived.passkey, body.actor.device, ctx)) !== null) return null;
  return derived.passkey;
}

/** A passkey a seat signed with, how it came to be, and who answers for it. */
interface ChainedPasskey {
  readonly passkey: RegisteredPasskey;
  /** Put in the seat's place by another (or inherited from one that was), for good. */
  readonly put: boolean;
  /** Whose signature it counts as: the seat's own, or the seat that put it. */
  readonly answers: string;
  /** The ledger row index where this passkey was taken. */
  readonly takenAtStep: number;
  /** When this passkey was taken (ms). */
  readonly takenAt: number;
  /** When it first signs. */
  readonly worksFrom: number;
  /** What this passkey replaces once it works: a passkey did, "all" (host recovery or put-link without a named target), or null (owner's additional passkey). */
  readonly replaces: string | "all" | null;
}

/** Whether a later passkey in the chain has already replaced `target` by `at` (G1). */
function isPasskeyReplacedAt(chain: readonly ChainedPasskey[], target: ChainedPasskey, at: number): boolean {
  for (const w of chain) {
    if (w === target || w.takenAtStep <= target.takenAtStep || w.worksFrom > at) continue;
    if (w.replaces === "all") {
      if (target.takenAt < w.worksFrom) return true;
    } else if (w.replaces === target.passkey.did) {
      return true;
    }
  }
  return false;
}


async function checkSignInCeremony(body: EntryBody, passkey: RegisteredPasskey, device: string, ctx: EvidenceContext): Promise<string | null> {
  const si = (body.ceremony as { signIn?: Record<string, unknown> } | undefined)?.signIn;
  if (!isObj(si) || !readStatement(si.statement, SIGN_IN_STATEMENT_FORMAT) || !readChallenge(si.challenge, "sign-in") || !isObj(si.assertion)) {
    return "A signature here was made in a sign-in this device does not check (the first form).";
  }
  const st = si.statement;
  const ch = si.challenge;
  if (st.carrier !== device || st.origin !== ctx.origin || ch.origin !== ctx.origin || ch.establishment !== ctx.establishment || !st.parts.includes(await partHashOf(ch.part, ch))) {
    return "A sign-in here does not vouch for the key that signed, on this address.";
  }
  const assertion = await checkAssertion(si.assertion as never, passkey, await passkeyChallengeFor(st), { origin: ctx.origin, rpId: ctx.rpId });
  if (!assertion.ok) return "A passkey signature here does not verify.";
  return null;
}

/**
 * Check a row's evidence, as a device does before it shows the row green. `madeBy` is what the device's own manifest
 * says makes the state it shows; the evidence must match it, act for act, and the row it shows, field for field.
 */
export async function checkEvidence(ev: unknown, shown: ShownRow, madeBy: readonly string[], ctx: EvidenceContext, held: HeadRef | null, declared: EvidenceDeclared = {}): Promise<EvidenceVerdict> {
  if (isObj(ev) && ev.v === EVIDENCE_FORMAT_FIRST) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This evidence is in the first form, which places nothing in the ledger this device holds.") : "");
  if (!isObj(ev) || ev.v !== EVIDENCE_FORMAT || !isObj(ev.row) || !Array.isArray(ev.entries) || !isObj(ev.seats) || !isObj(ev.opening) || !isHeadRef(ev.within)) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This is not a row's evidence.") : "");
  const e = ev as unknown as Evidence;
  if (e.row.id !== shown.id || e.row.object !== shown.object || e.row.view !== shown.view) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This evidence is for another row.") : "");
  if (e.row.state !== shown.state) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This evidence is for the row as it was: its state has changed since.") : "");
  if (madeBy.length === 0) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("Nothing makes this state by signatures.") : "");
  if (e.entries.length !== madeBy.length) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("Not every signature this state needs is here.") : "");
  // Placed under the head this device holds, and no other: one the host signed, and must hold for good.
  if (held === null || e.within.treeSize !== held.treeSize || e.within.rootHash !== held.rootHash) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This evidence is not placed in the ledger this device holds.") : "");
  const sessionId = ledgerChainOf(ctx.establishment);
  const placed = async (p: unknown): Promise<DsseEnvelope | null> => {
    if (!isObj(p) || !isObj(p.entry) || !isObj(p.at)) return null;
    const { stepIndex, claimedAt, previousHash, signature, path } = p.at;
    if (typeof stepIndex !== "number" || !Number.isSafeInteger(stepIndex) || stepIndex < 0 || stepIndex >= held.treeSize) return null;
    if (typeof claimedAt !== "string" || !ISO_INSTANT.test(claimedAt) || typeof previousHash !== "string" || !HEX64.test(previousHash) || typeof signature !== "string") return null;
    const entry = p.entry as unknown as DsseEnvelope;
    const hash = await rowHashOf(entry, { sessionId, stepIndex, hostKey: ctx.hostKey, claimedAt, previousHash, signature });
    return hash !== null && (await rowInHead(hash, stepIndex, held, path)) ? entry : null;
  };

  // The opening: this ledger's first row, signed by the host's key this device knows.
  const opening = await placed(e.opening);
  const open = opening === null ? null : entryBodyOf(opening);
  // The ledger's opening is the first entry its host signs as itself (since WS-10 the owner's recovery is another, never at row 0): read by who signed it and where, never by an act's name.
  if (opening === null || (e.opening.at as RowAt).stepIndex !== 0 || open === null || open.actor.kind !== "host" || open.actor.key !== ctx.hostKey || open.establishment !== ctx.establishment || open.principal !== ctx.orgDid || !(await signedBy(opening, ctx.hostKey))) {
    return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("The ledger's opening is not this ledger's first row, signed by its host.") : "");
  }

  // Resolve a seat's take and passkey chain up to a given ledger step (OS-11 (2/2)f: F1 & F2; OS-11 (2/2)g: G1, G2, G3).
  // Every seat's take and passkey pairs are placed in the ledger and strictly ordered (G2); resolving another seat's chain
  // only up to the link's step lets lawful mutual recovery pass while any real cycle still fails (G3).
  interface PlacedPair {
    readonly link: DsseEnvelope;
    readonly lb: EntryBody;
    readonly linkStep: number;
    readonly linkAt: number;
    readonly took: DsseEnvelope;
    readonly tb: EntryBody;
    readonly tookStep: number;
    readonly takenAt: number;
  }
  interface LoadedSeat {
    readonly first: RegisteredPasskey;
    readonly firstStep: number;
    readonly firstAt: number;
    readonly pairs: readonly PlacedPair[];
  }
  const loadedSeats = new Map<string, LoadedSeat>();
  const loadSeat = async (seat: string): Promise<{ readonly ok: true; readonly data: LoadedSeat } | { readonly ok: false; readonly why: string }> => {
    const cached = loadedSeats.get(seat);
    if (cached !== undefined) return { ok: true, data: cached };
    const tk = Object.prototype.hasOwnProperty.call(e.seats, seat) ? e.seats[seat] : undefined;
    // The take is a row of the ledger this device holds: a seat the host made up of its own is not.
    const take = await placed(tk?.take);
    if (take === null) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat that signed is not shown taking its seat in the ledger this device holds." ) : ""};
    const takeBody = entryBodyOf(take);
    const firstKey = takeBody?.actor.kind === "seat" ? takeBody.actor.key : "";
    const first = await passkeyOfTake(take, seat, firstKey, ctx);
    if (first === null) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat that signed is not shown taking its seat in the ledger this device holds." ) : ""};
    // The seat's first take is the take that takes the seat, which names its role; a take on a link names none (H1). Else the
    // host could show a take on a link, a put passkey's, as the seat's own first, unmarked and unwaited.
    if (typeof (takeBody?.data as { role?: unknown } | undefined)?.role !== "string") return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat that signed is not shown taking its seat: the take shown is not the one that takes a seat." ) : ""};
    const firstStep = (tk!.take.at as RowAt).stepIndex;
    const firstAt = Date.parse((tk!.take.at as RowAt).claimedAt);
    const links = tk?.passkeys ?? [];
    if (links.length % 2 !== 0) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's later passkeys are shown as a link and its take, in pairs." ) : ""};
    const pairs: PlacedPair[] = [];
    let prevStep = firstStep;
    let prevAt = firstAt;
    for (let i = 0; i < links.length; i += 2) {
      const link = await placed(links[i]);
      const took = await placed(links[i + 1]);
      const lb = link === null ? null : entryBodyOf(link);
      const tb = took === null ? null : entryBodyOf(took);
      if (link === null || took === null || lb === null || tb === null || lb.establishment !== ctx.establishment || tb.establishment !== ctx.establishment || lb.principal !== ctx.orgDid || tb.principal !== ctx.orgDid) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's later passkey is not shown in the ledger this device holds." ) : ""};
      // A take on a link names no role: the one that names a role is the seat's first, and a seat has one (H1).
      if (isObj(tb.data) && Object.prototype.hasOwnProperty.call(tb.data, "role")) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A take on a link here names a role: only the take that takes a seat does." ) : ""};
      const linkStep = (links[i]!.at as RowAt).stepIndex;
      const linkAt = Date.parse((links[i]!.at as RowAt).claimedAt);
      const tookStep = (links[i + 1]!.at as RowAt).stepIndex;
      const takenAt = Date.parse((links[i + 1]!.at as RowAt).claimedAt);
      if (linkStep <= prevStep || tookStep <= linkStep || linkAt < prevAt || takenAt < linkAt) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's passkey chain is not in ledger order." ) : ""};
      pairs.push({ link, lb, linkStep, linkAt, took, tb, tookStep, takenAt });
      prevStep = tookStep;
      prevAt = takenAt;
    }
    const data: LoadedSeat = { first, firstStep, firstAt, pairs };
    loadedSeats.set(seat, data);
    return { ok: true, data };
  };

  const resolvedSeats = new Map<string, readonly ChainedPasskey[]>();
  const chainOfSeat = async (seat: string, upToStep: number, visiting: ReadonlySet<string>): Promise<{ readonly ok: true; readonly chain: readonly ChainedPasskey[] } | { readonly ok: false; readonly why: string }> => {
    const loaded = await loadSeat(seat);
    if (!loaded.ok) return loaded;
    const { first, firstStep, firstAt, pairs } = loaded.data;
    if (firstStep >= upToStep) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat here was not yet taken in the ledger at that step." ) : ""};
    let count = 0;
    while (count < pairs.length && pairs[count]!.tookStep < upToStep) count += 1;
    const cacheKey = `${seat}@${count}`;
    const cached = resolvedSeats.get(cacheKey);
    if (cached !== undefined) return { ok: true, chain: cached };
    if (visiting.has(cacheKey)) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's passkey chain loops back to itself." ) : ""};
    const nextVisiting = new Set(visiting);
    nextVisiting.add(cacheKey);
    const chain: ChainedPasskey[] = [{ passkey: first, put: false, answers: seat, takenAtStep: firstStep, takenAt: firstAt, worksFrom: firstAt, replaces: null }];
    for (let j = 0; j < count; j += 1) {
      const { link, lb, linkStep, linkAt, took, tb, tookStep, takenAt } = pairs[j]!;
      // The link: one a seat signed, naming this seat and a link's id; or the host's own, naming a claim (the owner's recovery).
      let id: unknown;
      let put: boolean;
      let answers: string;
      let worksFrom: number;
      let replaces: string | "all" | null;
      if (lb.actor.kind === "seat") {
        const d = lb.data as { seat?: unknown; invitation?: { id?: unknown }; replaces?: unknown } | undefined;
        if (d?.seat !== seat || !isObj(d.invitation) || !(await signedBy(link, lb.actor.device))) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link for a seat's passkey here is not that seat's, or not signed." ) : ""};
        if (d.replaces !== undefined && d.replaces !== null && typeof d.replaces !== "string") return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link for a seat's passkey names at most one passkey it replaces." ) : ""};
        id = d.invitation.id;
        const maker = lb.actor.seat;
        if (maker === seat) {
          // Made under this seat's current passkey (G1): never a replaced passkey, and never before its wait is over.
          const under = chain[chain.length - 1];
          if (under === undefined || under.passkey.did !== lb.actor.key) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's own link here was not made under its current passkey." ) : ""};
          if (linkAt < under.worksFrom) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's own link here was made under a passkey before its wait was over." ) : ""};
          if (isPasskeyReplacedAt(chain, under, linkAt)) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's own link here was made under a passkey that had already been replaced." ) : ""};
          const siErr = await checkSignInCeremony(lb, under.passkey, lb.actor.device, ctx);
          if (siErr !== null) return { ok: false, why: siErr };
          put = under.put;
          answers = under.answers;
          worksFrom = Math.max(takenAt, under.worksFrom);
          replaces = typeof d.replaces === "string" ? d.replaces : null;
        } else {
          // Made by another seat: resolve that seat's chain up to this link's step (G3), and require an active (not waiting, not replaced) passkey vouching for the link's device.
          const makerRes = await chainOfSeat(maker, linkStep, nextVisiting);
          if (!makerRes.ok) return makerRes;
          const under = makerRes.chain.find((c) => c.passkey.did === lb.actor.key);
          if (under === undefined) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link from another seat here was made under a passkey that seat is not shown holding." ) : ""};
          if (linkStep <= under.takenAtStep) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link from another seat here appears in the ledger before that seat's passkey was taken." ) : ""};
          if (linkAt < under.worksFrom) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link from another seat here was made under a passkey before its wait was over." ) : ""};
          if (isPasskeyReplacedAt(makerRes.chain, under, linkAt)) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link from another seat here was made under a passkey that had already been replaced." ) : ""};
          const siErr = await checkSignInCeremony(lb, under.passkey, lb.actor.device, ctx);
          if (siErr !== null) return { ok: false, why: siErr };
          put = true;
          answers = under.answers;
          worksFrom = takenAt + PUT_WAIT_MS;
          replaces = typeof d.replaces === "string" ? d.replaces : "all";
        }
      } else if (lb.actor.kind === "host") {
        const d = lb.data as { claim?: { id?: unknown } } | undefined;
        if (lb.actor.key !== ctx.hostKey || !isObj(d?.claim) || !(await signedBy(link, ctx.hostKey))) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A recovery here is not this ledger's host's." ) : ""};
        id = d.claim.id;
        put = true;
        answers = seat;
        worksFrom = linkAt + PUT_WAIT_MS;
        replaces = "all";
      } else return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A link for a seat's passkey here was signed by neither a seat nor the host." ) : ""};
      const tdata = tb.data as { invitation?: unknown } | undefined;
      if (typeof id !== "string" || tdata?.invitation !== id || tb.actor.kind !== "seat" || tb.actor.seat !== seat || takenAt < linkAt) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A take here is not on the link before it, or not for this seat." ) : ""};
      const next = await passkeyOfTake(took, seat, tb.actor.key, ctx);
      if (next === null) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's later passkey is not shown taken with the key it names." ) : ""};
      if (chain.some((c) => c.passkey.did === next.did)) return { ok: false, why: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat's passkey cannot be taken twice." ) : ""};
      chain.push({ passkey: next, put, answers, takenAtStep: tookStep, takenAt, worksFrom, replaces });
    }
    resolvedSeats.set(cacheKey, chain);
    return { ok: true, chain };
  };

  const seen = new Set<string>();
  const signers = new Set<string>();
  let putSigned = 0;
  for (const p of e.entries) {
    const entry = await placed(p);
    if (entry === null) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry is not a row of the ledger this device holds.") : "");
    const body: EntryBody | null = entryBodyOf(entry);
    if (body === null || body.establishment !== ctx.establishment || body.principal !== ctx.orgDid) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry is not this ledger's.") : "");
    const act = body.act.name;
    if (!madeBy.includes(act) || seen.has(act)) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry is not one this state is made by, or is here twice.") : "");
    seen.add(act);
    if (!body.objects.some((o) => o.kind === shown.object && o.id === shown.id)) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry is about another row.") : "");
    // A helper's signature never makes green: only a seat's, under its passkey.
    if (body.actor.kind !== "seat") return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signature here is not a seat's.") : "");
    const { seat, key, device } = body.actor;
    if (!(await signedBy(entry, device))) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry does not verify under the device key it names.") : "");
    const tk = Object.prototype.hasOwnProperty.call(e.seats, seat) ? e.seats[seat] : undefined;
    const signedStep = (p.at as RowAt).stepIndex;
    const seatRes = await chainOfSeat(seat, signedStep, new Set());
    if (!seatRes.ok) return not(seatRes.why);
    const chain = seatRes.chain;
    const signing = chain[chain.length - 1]!;
    if (signing.passkey.did !== key) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A seat that signed is not shown taking the passkey that signed.") : "");
    const signedAt = Date.parse((p.at as RowAt).claimedAt);
    if (signedStep <= signing.takenAtStep) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A signed entry appears in the ledger before the passkey that signed it was taken.") : "");
    // A passkey put in another's place signs nothing until its wait is over (the workspace plan's ruling 6).
    if (signedAt < signing.worksFrom) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A passkey put in a seat's place by another signed here before its wait was over.") : "");
    const siErr = await checkSignInCeremony(body, signing.passkey, device, ctx);
    if (siErr !== null) return not(siErr);
    // Under a mandate: the one granted to this seat's passkey, as the grant signed it, in the ledger this device holds.
    if (body.mandate !== null) {
      const granted = tk?.grant === null || tk?.grant === undefined ? null : await placed(tk.grant);
      const grant = granted === null ? null : entryBodyOf(granted);
      const m = (grant?.data as { mandate?: WorkMandate } | undefined)?.mandate;
      // A grant is known by what it carries, never by its act's name: a seat's signed entry whose data holds the very work mandate cited, delegated to this seat's passkey.
      if (granted === null || grant === null || grant.actor.kind !== "seat" || m === undefined || !(await signedBy(granted, grant.actor.device))) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A mandate cited here is not shown granted in the ledger this device holds.") : "");
      // A mandate follows its seat (WS-10): granted to any passkey this seat is shown holding.
      if ((await mandateHashOf(m)) !== body.mandate.hash || !chain.some((c) => c.passkey.did === m.delegate?.key) || m.delegate?.kind !== "seat") return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("A mandate cited here was granted to another key, or is not the one granted.") : "");
    }
    // When it was signed (OS-11r): the time the row shows for this act's moment is the row's own claimed time.
    const timeField = declared.madeAt !== undefined && Object.prototype.hasOwnProperty.call(declared.madeAt, act) ? declared.madeAt[act] : undefined;
    if (timeField !== undefined && Object.prototype.hasOwnProperty.call(shown.fields, timeField) && shown.fields[timeField] !== (p.at as RowAt).claimedAt) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`The row shows "${timeField}" other than when it was signed.`) : "");
    // Under which rule (OS-11r): the rule the row shows is the one it was signed under.
    for (const f of declared.ruleFields ?? []) {
      if (body.rule === null || !Object.prototype.hasOwnProperty.call(shown.fields, f) || shown.fields[f] === null) continue;
      const r = shown.fields[f] as { id?: unknown; hash?: unknown };
      if (!isObj(r) || r.id !== body.rule.id || r.hash !== body.rule.hash) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`The row shows its rule at another version than it was signed under.`) : "");
    }
    // Over this row, with these fields: what the row shows of what was signed is what was signed.
    for (const [k, v] of Object.entries((body.data ?? {}) as Record<string, unknown>)) {
      if (!Object.prototype.hasOwnProperty.call(shown.fields, k)) continue;
      const s = shownValue(shown.fields[k]);
      if ((typeof v === "string" || typeof v === "number" || typeof v === "boolean") && s !== v) return not((typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`The row shows "${k}" other than it was signed.`) : "");
    }
    // Counted by who answers for each signature: a passkey another seat put in a seat's place counts as theirs (C13).
    signers.add(signing.answers);
    // And marked when a passkey put in its seat's place made it, by another seat or by the owner's recovery (WS-10r).
    if (signing.put) putSigned += 1;
  }
  return { checked: true, signatures: e.entries.length, signers: signers.size, put: putSigned };
}
