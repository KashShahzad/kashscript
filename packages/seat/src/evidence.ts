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
import { EVIDENCE_FORMAT, EVIDENCE_FORMAT_FIRST, HEX64, ISO_INSTANT, ledgerChainOf, SIGN_IN_STATEMENT_FORMAT } from "./format.ts";
import { rowHashOf, rowInHead } from "./proof.ts";
import { partHashOf, passkeyChallengeFor, readChallenge, readStatement } from "./statement.ts";
import { type HeadRef, isHeadRef } from "./tree.ts";
import { checkAssertion, passkeyOfCose, type RegisteredPasskey } from "./webauthn.ts";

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
  "Each signature is checked here, by the key that made it, back to the seat it was taken with, each passkey it took since, and the mandate it was granted, and each is a row of the ledger this device holds its host to. A passkey another seat put in a seat's place counts as that seat's, and signs only after its wait; one the owner's recovery put in place, which the host signs itself, counts as the owner's after its wait. Either is marked for good. What evidence cannot show is that nothing later ended the seat or its mandate, or halted or replaced a passkey: a signature after that is in the ledger for good, for anyone checking it to refuse. The chain ends at the ledger's opening, signed by its host's key on the organisation's mandate: the organisation's own key is not in the ledger.";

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

async function signedBy(env: DsseEnvelope, key: string): Promise<boolean> {
  if (!isObj(env) || !Array.isArray(env.signatures) || env.signatures.length !== 1 || env.signatures[0]!.keyid !== key) return false;
  try {
    const v = await verifyEnvelope(env, (k) => resolveVerificationKey(k));
    return v.ok && v.verifiedKeyids.includes(key);
  } catch {
    return false;
  }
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

/** The passkey a seat took, read from its `seat.take` entry, held to the seat and key the signed entry names. */
async function passkeyOfTake(take: DsseEnvelope | undefined, seat: string, key: string): Promise<RegisteredPasskey | null> {
  if (!isObj(take)) return null;
  const body = bodyOf(take);
  if (body === null || body.actor.kind !== "seat" || body.actor.seat !== seat || body.actor.key !== key) return null;
  if (!(await signedBy(take, body.actor.device))) return null;
  const p = (body.data as { passkey?: Record<string, unknown> } | undefined)?.passkey;
  if (!isObj(p) || p.did !== key || typeof p.credentialId !== "string" || typeof p.cose !== "string" || (p.alg !== "ES256" && p.alg !== "EdDSA")) return null;
  // Its algorithm and did:kash are the key's own, never the take's word for them, as `rememberSignIn` reads them: else one
  // passkey could stand behind two seats under two names, and the one-key check would not see it (the founder's ruling,
  // 2026-12-07).
  const derived = passkeyOfCose(p.credentialId, p.cose);
  if (!derived.ok || derived.passkey.did !== p.did || derived.passkey.alg !== p.alg) return null;
  return derived.passkey;
}

/** A passkey a seat signed with, how it came to be, and who answers for it. */
interface ChainedPasskey {
  readonly passkey: RegisteredPasskey;
  /** Put in the seat's place by another (or inherited from one that was), for good. */
  readonly put: boolean;
  /** Whose signature it counts as: the seat's own, or the seat that put it. */
  readonly answers: string;
  /** When it first signs. */
  readonly worksFrom: number;
}


/**
 * Check a row's evidence, as a device does before it shows the row green. `madeBy` is what the device's own manifest
 * says makes the state it shows; the evidence must match it, act for act, and the row it shows, field for field.
 */
export async function checkEvidence(ev: unknown, shown: ShownRow, madeBy: readonly string[], ctx: EvidenceContext, held: HeadRef | null, declared: EvidenceDeclared = {}): Promise<EvidenceVerdict> {
  if (isObj(ev) && ev.v === EVIDENCE_FORMAT_FIRST) return not("This evidence is in the first form, which places nothing in the ledger this device holds.");
  if (!isObj(ev) || ev.v !== EVIDENCE_FORMAT || !isObj(ev.row) || !Array.isArray(ev.entries) || !isObj(ev.seats) || !isObj(ev.opening) || !isHeadRef(ev.within)) return not("This is not a row's evidence.");
  const e = ev as unknown as Evidence;
  if (e.row.id !== shown.id || e.row.object !== shown.object || e.row.view !== shown.view) return not("This evidence is for another row.");
  if (e.row.state !== shown.state) return not("This evidence is for the row as it was: its state has changed since.");
  if (madeBy.length === 0) return not("Nothing makes this state by signatures.");
  if (e.entries.length !== madeBy.length) return not("Not every signature this state needs is here.");
  // Placed under the head this device holds, and no other: one the host signed, and must hold for good.
  if (held === null || e.within.treeSize !== held.treeSize || e.within.rootHash !== held.rootHash) return not("This evidence is not placed in the ledger this device holds.");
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
  const open = opening === null ? null : bodyOf(opening);
  // The ledger's opening is the first entry its host signs as itself (since WS-10 the owner's recovery is another, never at row 0): read by who signed it and where, never by an act's name.
  if (opening === null || (e.opening.at as RowAt).stepIndex !== 0 || open === null || open.actor.kind !== "host" || open.actor.key !== ctx.hostKey || open.establishment !== ctx.establishment || open.principal !== ctx.orgDid || !(await signedBy(opening, ctx.hostKey))) {
    return not("The ledger's opening is not this ledger's first row, signed by its host.");
  }

  const seen = new Set<string>();
  const signers = new Set<string>();
  let putSigned = 0;
  for (const p of e.entries) {
    const entry = await placed(p);
    if (entry === null) return not("A signed entry is not a row of the ledger this device holds.");
    const body: EntryBody | null = bodyOf(entry);
    if (body === null || body.establishment !== ctx.establishment || body.principal !== ctx.orgDid) return not("A signed entry is not this ledger's.");
    const act = body.act.name;
    if (!madeBy.includes(act) || seen.has(act)) return not("A signed entry is not one this state is made by, or is here twice.");
    seen.add(act);
    if (!body.objects.some((o) => o.kind === shown.object && o.id === shown.id)) return not("A signed entry is about another row.");
    // A helper's signature never makes green: only a seat's, under its passkey.
    if (body.actor.kind !== "seat") return not("A signature here is not a seat's.");
    const { seat, key, device } = body.actor;
    if (!(await signedBy(entry, device))) return not("A signed entry does not verify under the device key it names.");
    const si = (body.ceremony as { signIn?: Record<string, unknown> } | undefined)?.signIn;
    if (!isObj(si) || !readStatement(si.statement, SIGN_IN_STATEMENT_FORMAT) || !readChallenge(si.challenge, "sign-in") || !isObj(si.assertion)) return not("A signature here was made in a sign-in this device does not check (the first form).");
    const st = si.statement;
    const ch = si.challenge;
    if (st.carrier !== device || st.origin !== ctx.origin || ch.origin !== ctx.origin || ch.establishment !== ctx.establishment || !st.parts.includes(await partHashOf(ch.part, ch))) {
      return not("A sign-in here does not vouch for the key that signed, on this address.");
    }
    const tk = Object.prototype.hasOwnProperty.call(e.seats, seat) ? e.seats[seat] : undefined;
    // The take is a row of the ledger this device holds: a seat the host made up of its own is not.
    const take = await placed(tk?.take);
    if (take === null) return not("A seat that signed is not shown taking its seat in the ledger this device holds.");
    const takeBody = bodyOf(take);
    const firstKey = takeBody?.actor.kind === "seat" ? takeBody.actor.key : "";
    const first = await passkeyOfTake(take, seat, firstKey);
    if (first === null) return not("A seat that signed is not shown taking its seat in the ledger this device holds.");
    // Each later passkey (WS-10): a link, then the take on it, each a row of the ledger this device holds, to the passkey that signed.
    const chain: ChainedPasskey[] = [{ passkey: first, put: false, answers: seat, worksFrom: Date.parse((tk!.take.at as RowAt).claimedAt) }];
    const links = tk?.passkeys ?? [];
    if (links.length % 2 !== 0) return not("A seat's later passkeys are shown as a link and its take, in pairs.");
    for (let i = 0; i < links.length; i += 2) {
      const link = await placed(links[i]);
      const took = await placed(links[i + 1]);
      const lb = link === null ? null : bodyOf(link);
      const tb = took === null ? null : bodyOf(took);
      if (link === null || took === null || lb === null || tb === null || lb.establishment !== ctx.establishment || tb.establishment !== ctx.establishment) return not("A seat's later passkey is not shown in the ledger this device holds.");
      const linkAt = Date.parse((links[i]!.at as RowAt).claimedAt);
      const takenAt = Date.parse((links[i + 1]!.at as RowAt).claimedAt);
      // The link: one a seat signed, naming this seat and a link's id; or the host's own, naming a claim (the owner's recovery).
      let id: unknown;
      let put: boolean;
      let answers: string;
      let worksFrom: number;
      if (lb.actor.kind === "seat") {
        const d = lb.data as { seat?: unknown; invitation?: { id?: unknown } } | undefined;
        if (d?.seat !== seat || !isObj(d.invitation) || !(await signedBy(link, lb.actor.device))) return not("A link for a seat's passkey here is not that seat's, or not signed.");
        id = d.invitation.id;
        const maker = lb.actor.seat;
        // Made under one of this seat's own passkeys: put only if that one was; made by another seat: put, and theirs.
        const under = maker === seat ? chain.find((c) => c.passkey.did === lb.actor.key) : undefined;
        if (maker === seat && under === undefined) return not("A seat's own link here was made under a passkey it is not shown holding.");
        put = maker !== seat || under!.put;
        answers = maker !== seat ? maker : under!.answers;
        // Only a link another seat made waits, as the ledger has it (WS-10r): a seat's own works at once, its mark inherited.
        worksFrom = maker !== seat ? takenAt + PUT_WAIT_MS : takenAt;
      } else if (lb.actor.kind === "host") {
        const d = lb.data as { claim?: { id?: unknown } } | undefined;
        if (lb.actor.key !== ctx.hostKey || !isObj(d?.claim) || !(await signedBy(link, ctx.hostKey))) return not("A recovery here is not this ledger's host's.");
        id = d.claim.id;
        put = true;
        answers = seat;
        worksFrom = linkAt + PUT_WAIT_MS;
      } else return not("A link for a seat's passkey here was signed by neither a seat nor the host.");
      const tdata = tb.data as { invitation?: unknown } | undefined;
      if (typeof id !== "string" || tdata?.invitation !== id || tb.actor.kind !== "seat" || tb.actor.seat !== seat || takenAt < linkAt) return not("A take here is not on the link before it, or not for this seat.");
      const next = await passkeyOfTake(took, seat, tb.actor.key);
      if (next === null) return not("A seat's later passkey is not shown taken with the key it names.");
      chain.push({ passkey: next, put, answers, worksFrom });
    }
    const signing = chain[chain.length - 1]!;
    if (signing.passkey.did !== key) return not("A seat that signed is not shown taking the passkey that signed.");
    const signedAt = Date.parse((p.at as RowAt).claimedAt);
    // A passkey put in another's place signs nothing until its wait is over (the workspace plan's ruling 6).
    if (signedAt < signing.worksFrom) return not("A passkey put in a seat's place by another signed here before its wait was over.");
    const passkey = signing.passkey;
    const assertion = await checkAssertion(si.assertion as never, passkey, await passkeyChallengeFor(st), { origin: ctx.origin, rpId: ctx.rpId });
    if (!assertion.ok) return not("A passkey signature here does not verify.");
    // Under a mandate: the one granted to this seat's passkey, as the grant signed it, in the ledger this device holds.
    if (body.mandate !== null) {
      const granted = tk?.grant === null || tk?.grant === undefined ? null : await placed(tk.grant);
      const grant = granted === null ? null : bodyOf(granted);
      const m = (grant?.data as { mandate?: WorkMandate } | undefined)?.mandate;
      // A grant is known by what it carries, never by its act's name: a seat's signed entry whose data holds the very work mandate cited, delegated to this seat's passkey.
      if (granted === null || grant === null || grant.actor.kind !== "seat" || m === undefined || !(await signedBy(granted, grant.actor.device))) return not("A mandate cited here is not shown granted in the ledger this device holds.");
      // A mandate follows its seat (WS-10): granted to any passkey this seat is shown holding.
      if ((await mandateHashOf(m)) !== body.mandate.hash || !chain.some((c) => c.passkey.did === m.delegate?.key) || m.delegate?.kind !== "seat") return not("A mandate cited here was granted to another key, or is not the one granted.");
    }
    // When it was signed (OS-11r): the time the row shows for this act's moment is the row's own claimed time.
    const timeField = declared.madeAt !== undefined && Object.prototype.hasOwnProperty.call(declared.madeAt, act) ? declared.madeAt[act] : undefined;
    if (timeField !== undefined && Object.prototype.hasOwnProperty.call(shown.fields, timeField) && shown.fields[timeField] !== (p.at as RowAt).claimedAt) return not(`The row shows "${timeField}" other than when it was signed.`);
    // Under which rule (OS-11r): the rule the row shows is the one it was signed under.
    for (const f of declared.ruleFields ?? []) {
      if (body.rule === null || !Object.prototype.hasOwnProperty.call(shown.fields, f) || shown.fields[f] === null) continue;
      const r = shown.fields[f] as { id?: unknown; hash?: unknown };
      if (!isObj(r) || r.id !== body.rule.id || r.hash !== body.rule.hash) return not(`The row shows its rule at another version than it was signed under.`);
    }
    // Over this row, with these fields: what the row shows of what was signed is what was signed.
    for (const [k, v] of Object.entries((body.data ?? {}) as Record<string, unknown>)) {
      if (!Object.prototype.hasOwnProperty.call(shown.fields, k)) continue;
      const s = shownValue(shown.fields[k]);
      if ((typeof v === "string" || typeof v === "number" || typeof v === "boolean") && s !== v) return not(`The row shows "${k}" other than it was signed.`);
    }
    // Counted by who answers for each signature: a passkey another seat put in a seat's place counts as theirs (C13).
    signers.add(signing.answers);
    // And marked when a passkey put in its seat's place made it, by another seat or by the owner's recovery (WS-10r).
    if (signing.put) putSigned += 1;
  }
  return { checked: true, signatures: e.entries.length, signers: signers.size, put: putSigned };
}
