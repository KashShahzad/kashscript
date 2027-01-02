/**
 * Doors — a rule checked on the person's side first (ECOSYSTEM d84(a)). A door
 * publishes a rule; the wallet checks it against the records it holds, as a
 * checklist and never a score; the person sends a packet by choice, one copy
 * per viewer; the desk checks it free; the decision comes back as a receipt.
 *
 * - **open** — the rule verifies offline from its author's DID, passes the
 *   floor's validation, is in force, and the request's DCQL query is exactly
 *   the rule's own. At an anchor's door the anchor's adoption verifies too, and
 *   its local values are what the checklist reads (d85(b) rule 8). **A signed
 *   request** (TM-29r, ADR-0046) is a request object under
 *   `decentralized_identifier:` whose `did:key` this device reads itself; the
 *   signature must hold under that key, and the key must be the rule's
 *   author's or the anchor's. Its door is the full client identifier. Then the
 *   checklist, over this wallet's records. Nothing is written and nothing is
 *   sent, and no one is asked who the door is (d28).
 * - **choose** — where more than one record would answer a criterion by itself,
 *   the person says which (RW-46). It sends nothing and writes nothing, and the
 *   door is never told that there was a choice (d41, d49).
 * - **send** — on the person's yes only, after reading the request object the
 *   view came from again, so the answer goes only to the `response_uri` the door
 *   signed and a changed view is refused: copies this viewer has seen or no one
 *   has, never another viewer's (d62(d)3) — and to an unsigned request, which
 *   cannot show it is the door's, no copy kept as any door's at all (ADR-0046
 *   §5); the person's own word under a fresh
 *   key made for this viewer alone; a countersigned record only where this
 *   wallet holds the key the record names — and the view says such a record
 *   links (it cannot be re-keyed). Posted to the door as `vp_token` and `state`,
 *   and nothing else; the copies then become this viewer's. If the door's reply
 *   hands its decision back, that one copy is kept, for this door alone, under a
 *   key made for it (TM-29i, `door-decision.ts`) — the view says so first.
 * - **no** — nothing at all. No message, no record, no request (d49).
 */

import { credentialCopySha256, THANK_YOU_VCT, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { decodeDisclosure, decodeJws, parseSdJwt } from "@kashscript/attest/sd-jwt";
import { signBytes, type RawSigner } from "@kashscript/attest/signing";
import { canonicalize, isAlgorithmUnsupported } from "@kashscript/identity-core";
import {
  artifactHolderOf,
  buildPacket,
  checklist,
  criterionQueries,
  evaluateCriterion,
  matchCriterion,
  openRuleRequest,
  publicThresholds,
  readReceipts,
  PacketError,
  KASH_ARTIFACT_FORMAT,
  type Checklist,
  type DcqlCredentialQuery,
  type HeldReceipt,
  type ReceiptView,
  type PacketEntry,
  type ReadAdoption,
  type ReadRule,
  type RuleRequest,
} from "@kashscript/predicate";
import { base64UrlToBytes, buf, utf8 } from "./crypto/bytes";
import type { CarriedCopy, JsonResponse, WalletCore } from "./core";
import { couldNotRead, redeemDoorDecision, type DoorDecision } from "./door-decision";
import { isWalletError, WalletError } from "./errors";
import { fittingRecord, type Choice, type Fitting, type FittingRecord } from "./fitting";
import { beginHandoff, leaveHandoff, stopHandoff, type BegunHandoff } from "./handoff";
import type { HeldEntry } from "./records";
import { rethrowIfOutOfRoom } from "./runtimes-own";
import { said } from "./said";

export interface DoorView {
  readonly request: RuleRequest;
  readonly rule: ReadRule;
  /** The anchor's adoption, at a door that runs another author's rule with its own values. Null at the author's own door. */
  readonly adoption: ReadAdoption | null;
  /** The door — the rule's author, or the anchor that adopted it — and the audience every copy is bound to. */
  readonly door: string;
  readonly title: string;
  readonly purpose: string;
  /** Who decides: a role. */
  readonly decider: string;
  /** What a yes grants. */
  readonly grants: string;
  /** P4's first rule: the other way to show the same thing. */
  readonly anotherWay: string;
  readonly contest: string;
  readonly checklist: Checklist;
  /**
   * Where more than one of the person's records would each answer a criterion by itself, every one of them, for the
   * person alone (RW-46). `choose` takes one. The door is never told that there are others.
   */
  readonly fitting: Fitting;
  /** What the person chose, by criterion. Empty until they choose: the wallet's own pick then stands. */
  readonly chosen: Choice;
  /** What the rule takes on the person's own word, to ask before sending. */
  readonly ownWord: readonly { readonly criterion: string; readonly statement: string; readonly fields: Readonly<Record<string, string>> }[];
  /** Rows that would show a record two viewers could recognise — said before the person sends. */
  readonly links: readonly string[];
  /** Saying no costs only what a yes grants. */
  readonly declineCosts: string;
  /** Said before sending: a yes also keeps the door's decision, if it hands one back — one copy, for this door alone (TM-29i, Q3). */
  readonly decisionComesBack: string;
  /**
   * Whether the door signed its request (TM-29r, ADR-0046): only a signed request is known to be the door's own, so only
   * it is offered what this wallet keeps for that door, and its answer goes only where its signature says.
   */
  readonly signed: boolean;
  /** The request object as the door signed it; the yes reads it again. Null when the request is unsigned. */
  readonly requestObject: string | null;
  /** Said first when the request is unsigned (the time between, ADR-0046 §5). Null when it is signed. */
  readonly notSigned: string | null;
}

export type DoorSendResult = {
  readonly status: "sent";
  readonly door: string;
  /** The door's reply, read as JSON. Null where it is none, or this device had no memory to read it: `decision` says which. */
  readonly answer: unknown;
  /** The door's decision, when its reply handed one back: that door's one copy, kept on the yes. `none` when it handed none. */
  readonly decision: DoorDecision;
};

/** A signer that opens the wallet's key only for the one signature it makes, so keys never leave the wallet. */
async function deferredSigner(core: WalletCore, keyId: string): Promise<RawSigner & { readonly keyid: string }> {
  const k = await core.keys.find(keyId);
  if (k === null) throw new WalletError("NOT_FOUND", `no key ${keyId}`);
  const publicKey = base64UrlToBytes(k.publicKey);
  if (k.alg === "ES256") {
    return { alg: "ES256", keyid: k.keyId, publicKey, sign: (m: Uint8Array) => core.keys.withSigner(keyId, async (s) => ({ signature: await signBytes(s, m, "raw"), format: "raw" as const })) };
  }
  return { alg: "Ed25519", keyid: k.keyId, publicKey, sign: (m: Uint8Array) => core.keys.withSigner(keyId, (s) => signBytes(s, m, "raw")) };
}

const ARTIFACT_KINDS = new Set(["countersign-bundle", "dsse", "kash-event"]);

/**
 * Which copies are one record: the group a handoff gave them, or — after an
 * import, which keeps no groups — the same issuer, type, times and claims,
 * leaving out what differs per copy (its key, its status entry, its salts).
 */
export async function copyGroupOf(e: HeldEntry): Promise<string> {
  if (e.local.copyGroup !== null) return e.local.copyGroup;
  const p = parseSdJwt(e.artifact.value as string);
  const payload = p === null ? null : decodeJws(p.issuerJwt)?.payload ?? null;
  if (p === null || payload === null) return `slot:${e.slot}`;
  const { cnf: _cnf, credentialStatus: _status, _sd: _digests, _sd_alg: _alg, ...visible } = payload as Record<string, unknown>;
  const disclosed: unknown[] = [];
  for (const d of p.disclosures) {
    const dd = await decodeDisclosure(d);
    if (dd !== null) disclosed.push([dd.name, dd.value]);
  }
  disclosed.sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  return `content:${await sha256HexOf(canonicalize({ visible: stripDigests(visible), disclosed }))}`;
}

/** Array claims hold per-copy digests (`{"...": d}`); they are not content. */
function stripDigests(v: unknown): unknown {
  if (Array.isArray(v)) return v.filter((x) => !(typeof x === "object" && x !== null && "..." in x)).map(stripDigests);
  if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, stripDigests(x)]));
  return v;
}

async function sha256HexOf(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", buf(utf8(s)));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A door's request as `openRuleRequest` read it. */
type Opened = Awaited<ReturnType<typeof openRuleRequest>>;

export class Doors {
  constructor(private readonly core: WalletCore) {}

  /**
   * The records a door may read: one copy per group — this viewer's own, else a fresh one — and countersigned records.
   * To an unsigned request, which cannot show it comes from the door it names, no copy kept as any door's: only fresh ones.
   */
  private async held(door: string, signed: boolean): Promise<{ held: HeldReceipt[]; bySlot: Map<string, HeldEntry> }> {
    const all = await this.core.records.list();
    const mineFirst = [...all].sort((a, b) => Number(b.local.assignedVerifier === door) - Number(a.local.assignedVerifier === door));
    const groups = new Set<string>();
    const held: HeldReceipt[] = [];
    const bySlot = new Map<string, HeldEntry>();
    for (const e of mineFirst) {
      if (e.artifact.kind === "sd-jwt") {
        // A thank-you is a promise to one relationship, never shown elsewhere (d49).
        if (e.manifest.type.tag === THANK_YOU_VCT) continue;
        // A copy shown to another viewer would link this door to that one (d62(d)3).
        if (e.local.assignedVerifier !== null && e.local.assignedVerifier !== door) continue;
        // A copy kept as a door's goes only to a request that door signed (TM-29r, ADR-0046 §5).
        if (!signed && e.local.assignedVerifier !== null) continue;
        if (e.local.boundKey === null || (await this.core.keys.find(e.local.boundKey)) === null) continue;
        const group = await copyGroupOf(e);
        if (groups.has(group)) continue;
        groups.add(group);
      } else if (!ARTIFACT_KINDS.has(e.artifact.kind)) {
        continue;
      }
      held.push({ ref: e.slot, value: e.artifact.value });
      bySlot.set(e.slot, e);
    }
    return { held, bySlot };
  }

  private async list(rule: ReadRule, held: readonly HeldReceipt[], ownWord: Readonly<Record<string, Readonly<Record<string, unknown>>>> | undefined, adoption: ReadAdoption | null): Promise<Checklist> {
    const ctx = await this.core.trust.context();
    return checklist(rule, held, {
      asOf: this.core.now(),
      trustLists: ctx.trustLists,
      statusLists: ctx.statusLists,
      resolveKey: ctx.resolveKey,
      ...(ownWord !== undefined ? { ownWord } : {}),
      ...(adoption !== null ? { adoption } : {}),
    });
  }

  /** What a door reads of the records it is offered, as `checklist` reads them. */
  private async readOf(held: readonly HeldReceipt[], now: number) {
    const ctx = await this.core.trust.context();
    return { now, ctx, views: await readReceipts(held, { ...ctx, nowSec: now }) };
  }

  /**
   * The list as the person's choice leaves it, and what there is to choose between (RW-46). A record is a choice where it
   * meets the criterion alone and this wallet can show it as theirs. Where the wallet's own pick is several records, or
   * the desk's to read, it stands. A criterion nobody chose for rests on a chosen record where it can, so a choice of one
   * record never sends a second.
   */
  private async settled(
    { rule, adoption }: { readonly rule: ReadRule; readonly adoption: ReadAdoption | null },
    { held, bySlot }: { readonly held: readonly HeldReceipt[]; readonly bySlot: ReadonlyMap<string, HeldEntry> },
    list: Checklist,
    choice: Choice,
    read?: Awaited<ReturnType<Doors["readOf"]>>,
  ): Promise<{ readonly list: Checklist; readonly fitting: Fitting }> {
    const choices = new Map(Object.entries(choice));
    const open = list.rows.filter((r) => r.state === "answered" && r.receipts.length === 1 && (choices.has(r.criterion) || r.more.length > 0 || r.via === "predicate"));
    for (const id of choices.keys()) if (!open.some((r) => r.criterion === id)) throw new WalletError("NOT_ANSWERABLE", `${said(id)}: there is no record to choose for this`);
    if (open.length === 0) return { list, fitting: {} };

    const { now: nowSec, ctx, views } = read ?? (await this.readOf(held, this.core.now()));
    const thresholds = publicThresholds(rule.body, adoption?.body.parameters);
    const may = new Map<string, readonly string[]>();
    for (const row of open) {
      const c = rule.body.criteria.find((x) => x.id === row.criterion)!;
      const { queries } = criterionQueries(rule.body, rule.hash, c);
      const matched = matchCriterion(rule.body, rule.hash, c, views, { trustLists: ctx.trustLists, nowSec });
      const yes = row.via === "predicate";
      const fits: string[] = [];
      for (const m of yes ? matched.predicates : matched.receipts) {
        const { ref } = m.view;
        if (fits.includes(ref) || (!yes && !row.receipts.includes(ref) && !row.more.includes(ref))) continue;
        const alone = evaluateCriterion(rule.body, c, { receipts: yes ? [] : [m], predicates: yes ? [m] : [], word: null }, { asOf: nowSec, thresholds });
        if (alone.met !== true || alone.chosen.length !== 1) continue;
        const query = queries.find((q) => q.id === m.queryId);
        if (m.view.format === KASH_ARTIFACT_FORMAT && (query === undefined || (await this.artifactKey(query, m.view, bySlot.get(ref)!)) === null)) continue;
        fits.push(ref);
      }
      may.set(row.criterion, fits);
      const asked = choices.get(row.criterion);
      if (asked !== undefined && !fits.includes(asked)) throw new WalletError("NOT_ANSWERABLE", `${row.criterion}: the record chosen does not answer this`);
    }

    const named = new Set(choices.values());
    const rows = list.rows.map((row) => {
      const fits = may.get(row.criterion) ?? [];
      const pick = choices.get(row.criterion) ?? (row.receipts.some((r) => named.has(r)) ? undefined : fits.find((r) => named.has(r)));
      return pick === undefined || row.receipts.includes(pick) ? row : { ...row, receipts: [pick], more: row.via === "predicate" ? row.more : [...row.receipts, ...row.more].filter((r) => r !== pick) };
    });
    const fitting: [string, readonly FittingRecord[]][] = [];
    for (const row of rows) {
      const fits = may.get(row.criterion) ?? [];
      if (fits.length > 1) fitting.push([row.criterion, await Promise.all(fits.map((ref) => fittingRecord(this.core, bySlot.get(ref)!, row.receipts.includes(ref))))]);
    }
    return { list: { ...list, rows }, fitting: Object.fromEntries(fitting) };
  }

  /** Check a door's request and its rule against what this wallet holds. Sends nothing; writes nothing. */
  async open(input: string | object, opts: { readonly ownWord?: Readonly<Record<string, Readonly<Record<string, unknown>>>> } = {}): Promise<DoorView> {
    // A request, never a promise of one: a forgotten await would otherwise read as a refusal. Anything else is read, and refused there.
    if (typeof input === "object" && input !== null && typeof (input as { then?: unknown }).then === "function") throw new TypeError("doors.open takes a request, not a promise of one");
    return this.viewOf(await this.read(input), {}, opts.ownWord);
  }

  /**
   * The person says which of their records a criterion is answered with, by its slot in `fitting` (RW-46). A new view,
   * which `send` sends; the one given still stands, and so do its earlier choices. Nothing is signed, sent or written. A
   * choice that does not answer is `NOT_ANSWERABLE`. `ownWord` is as for `open`.
   */
  async choose(view: DoorView, choice: Choice, opts: { readonly ownWord?: Readonly<Record<string, Readonly<Record<string, unknown>>>> } = {}): Promise<DoorView> {
    return this.viewOf((await this.reread(view)).again, { ...view.chosen, ...choice }, opts.ownWord);
  }

  private async viewOf(opened: Opened, choice: Choice, ownWord: Readonly<Record<string, Readonly<Record<string, unknown>>>> | undefined): Promise<DoorView> {
    const { request, rule, signed } = opened;
    const adoption = opened.adoption ?? null;
    const offered = await this.held(request.client_id, signed !== null);
    const { held } = offered;
    const { list, fitting } = await this.settled({ rule, adoption }, offered, await this.list(rule, held, ownWord, adoption), choice);
    const body = rule.body;
    const links = list.rows.filter((r) => r.receipts.some((ref) => held.find((h) => h.ref === ref && typeof h.value !== "string"))).map((r) => r.criterion);
    return {
      request,
      rule,
      adoption,
      door: request.client_id,
      title: body.title,
      purpose: body.purpose,
      decider: body.decider.role,
      grants: body.outcome.grants,
      anotherWay: body.anotherWay,
      contest: body.contest.how,
      checklist: list,
      fitting,
      chosen: choice,
      ownWord: body.criteria.flatMap((c) => (c.answer.by === "own-word" ? [{ criterion: c.id, statement: c.answer.statement, fields: { ...c.answer.fields } }] : [])),
      links,
      declineCosts: `Saying no costs only this: ${body.outcome.grants}`,
      decisionComesBack: this.core.copy.doorDecisionComesBack,
      signed: signed !== null,
      requestObject: signed?.requestObject ?? null,
      notSigned: signed === null ? this.core.copy.doorNotSigned : null,
    };
  }

  /**
   * A door's request, read by predicate's `openRuleRequest`; any refusal is the person's `DOOR_REFUSED`, its reason in
   * `detail`. What this device could not do is no refusal (KS-B3): out of memory for a moment, its own error is thrown.
   */
  private async read(input: unknown): Promise<Opened> {
    try {
      return await openRuleRequest(input, this.core.now());
    } catch (e) {
      rethrowIfOutOfRoom(e);
      // Nothing was judged where the runtime cannot run the door's algorithm. Whatever else a stranger's request ends in,
      // it is a request that cannot be read (KS-W1): a number JCS cannot write is no error of the wallet's own.
      if (isAlgorithmUnsupported(e)) throw e;
      throw new WalletError("DOOR_REFUSED", e instanceof Error ? e.message : "the request cannot be read");
    }
  }

  /**
   * The request a view was opened from, read again before anything is sent (TM-29r): a signed one from its request
   * object, so the answer goes only to the `response_uri` the door signed and nothing the view says of itself is
   * trusted; an unsigned one from its fields, as before. A view that is not that request is refused, and so is one
   * whose kind is not the request's: a view that says it is signed is never sent as an unsigned request, nor the reverse.
   */
  private async reread(view: DoorView): Promise<{ again: Opened; request: RuleRequest; rule: ReadRule; adoption: ReadAdoption | null; door: string; signed: boolean }> {
    const again = await this.read(view.requestObject !== null ? { client_id: view.door, request: view.requestObject } : view.request);
    const adoption = again.adoption ?? null;
    const same =
      view.signed === (again.signed !== null) &&
      again.request.client_id === view.door &&
      canonicalize(again.request) === canonicalize(view.request) &&
      again.rule.hash === view.rule.hash &&
      (adoption?.hash ?? null) === (view.adoption?.hash ?? null);
    if (!same) throw new WalletError("DOOR_REFUSED", "the view is not the request it was opened from");
    return { again, request: again.request, rule: again.rule, adoption, door: again.request.client_id, signed: again.signed !== null };
  }

  /** Yes: send the packet. Only what the checklist chose, and the person's own word as they state it. */
  async send(view: DoorView, opts: { readonly ownWord?: Readonly<Record<string, Readonly<Record<string, unknown>>>> } = {}): Promise<DoorSendResult> {
    // Only what the door signed: its response_uri, nonce and state, its rule, and the door it is (TM-29r).
    const { request, rule, adoption, door, signed } = await this.reread(view);
    const now = this.core.now();
    const offered = await this.held(door, signed);
    const { held, bySlot } = offered;
    const picked = await this.list(rule, held, opts.ownWord, adoption);
    if (!picked.ready) throw new WalletError("NOT_ANSWERABLE", picked.rows.filter((r) => !(r.state === "answered" || r.state === "sealed" || (r.state === "own-word" && r.holds === true))).map((r) => r.criterion).join(", "));

    const read = await this.readOf(held, now);
    const { ctx, views } = read;
    // The person's choice is read again: one that no longer answers is refused, and nothing goes in its place (RW-46).
    const choice = view.chosen ?? {};
    const list = Object.keys(choice).length === 0 ? picked : (await this.settled({ rule, adoption }, offered, picked, choice, read)).list;
    /**
     * The own-word keys this send makes (TM-29y, ADR-0049 §5 A), their slots named in an entry before any is made
     * (KS-W1). A send refused before it leaves removes them: until its copies are claimed, nothing has the request, and
     * nothing else names them. An app stopped in between leaves the entry, which the next `resume` clears with its keys.
     * Once claimed, the entry goes and then the request is the transport's and may reach the door, so the keys stay, as
     * its copies are the door's (ADR-0047 §8).
     */
    const words = list.rows.filter((r) => rule.body.criteria.find((c) => c.id === r.criterion)?.answer.by === "own-word").length;
    const begun = words > 0 ? await beginHandoff(this.core, door, words) : null;
    let left = false;
    try {
      return await this.answer({ rule, request, adoption, door, signed, now, bySlot, list, views, ctx, ownWord: opts.ownWord }, begun, () => {
        left = true;
      });
    } catch (e) {
      // Only this send's own keys, by the slots its entry names, never one another send or a record names, and none now
      // where it was this device that could not go on. What is left goes at the next `resume`, and the send's own
      // refusal is what is thrown.
      if (!left && begun !== null) await stopHandoff(this.core, begun.name, e);
      throw e;
    }
  }

  /**
   * The packet, built and sent, once `send`'s checks have passed. Each own-word key is made in a slot `begun` named,
   * and `onLeft` is called once the copies are claimed and that entry is gone, just before the transport has the request.
   */
  private async answer(
    s: {
      readonly rule: ReadRule;
      readonly request: RuleRequest;
      readonly adoption: ReadAdoption | null;
      readonly door: string;
      readonly signed: boolean;
      readonly now: number;
      readonly bySlot: ReadonlyMap<string, HeldEntry>;
      readonly list: Checklist;
      readonly views: Awaited<ReturnType<typeof readReceipts>>;
      readonly ctx: Awaited<ReturnType<WalletCore["trust"]["context"]>>;
      readonly ownWord: Readonly<Record<string, Readonly<Record<string, unknown>>>> | undefined;
    },
    begun: BegunHandoff | null,
    onLeft: () => void,
  ): Promise<DoorSendResult> {
    const { rule, request, adoption, door, signed, now, bySlot, list, views, ctx } = s;
    const entries: PacketEntry[] = [];
    const keyIds: string[] = [];
    let nextSlot = 0;
    const sent = new Set<string>();
    /** What the holder's own log says each sent record was shown under: its key and the claims the door read. */
    const shown = new Map<string, { key: string; read: string[] }>();
    for (const row of list.rows) {
      const c = rule.body.criteria.find((x) => x.id === row.criterion)!;
      if (c.answer.by === "own-word") {
        // A fresh key for this viewer alone: the statement links to nothing else the person holds.
        const k = await this.core.keys.create("copy", { slot: (begun as BegunHandoff).keySlots[nextSlot++]! });
        keyIds.push(k.keyId);
        const signer = await deferredSigner(this.core, k.keyId);
        entries.push({ kind: "own-word", queryId: `${c.id}_word`, fields: s.ownWord?.[c.id] ?? {}, signer, keyType: k.alg === "ES256" ? "P-256" : "Ed25519" });
        continue;
      }
      const matched = matchCriterion(rule.body, rule.hash, c, views, { trustLists: ctx.trustLists, nowSec: now });
      for (const ref of row.receipts) {
        if (sent.has(ref)) continue; // one receipt answers every criterion that reads it — sent once
        sent.add(ref);
        const m = [...matched.receipts, ...matched.predicates].find((x) => x.view.ref === ref);
        const entry = bySlot.get(ref);
        if (m === undefined || entry === undefined) throw new WalletError("NOT_ANSWERABLE", `${c.id}: a chosen record no longer fits`);
        const query = criterionQueries(rule.body, rule.hash, c).queries.find((q) => q.id === m.queryId);
        const read = [...new Set((query?.claims ?? []).map((cl) => cl.path[0]).filter((p): p is string => typeof p === "string"))];
        if (m.view.format === KASH_ARTIFACT_FORMAT) {
          const named = query === undefined ? null : await this.artifactKey(query, m.view, entry);
          if (named === null) throw new WalletError("NOT_ANSWERABLE", `${c.id}: this wallet holds no key the record names, so it cannot be shown as yours`);
          keyIds.push(named);
          shown.set(ref, { key: named, read });
          entries.push({ kind: "artifact", queryId: m.queryId, artifact: entry.artifact.value as Record<string, unknown>, signer: await deferredSigner(this.core, named) });
        } else {
          const bound = entry.local.boundKey!;
          keyIds.push(bound);
          shown.set(ref, { key: bound, read });
          entries.push({ kind: "sd-jwt", queryId: m.queryId, held: entry.artifact.value as string, signer: await deferredSigner(this.core, bound) });
        }
      }
    }

    let packet;
    try {
      packet = await buildPacket({ rule, request, entries, iatUnix: now });
    } catch (e) {
      if (e instanceof PacketError) throw new WalletError("NOT_ANSWERABLE", e.message);
      throw e;
    }
    // Once the packet is leaving — every check passed, the transport about to have it — these copies are this
    // viewer's, and the holder's own log says so, whatever the door answers or if it never does (TM-29w, ADR-0047
    // §8). The log is also what rebuilds the assignment after an export and an import. One send at a time: under the
    // wallet's one lock each copy is read again, logged and then marked, and a copy another send took meanwhile stops
    // this one before the transport has it (TM-29x, ADR-0048 §2).
    const askRef = { key: rule.body.id, version: rule.body.version, sha256: rule.hash };
    const carried: CarriedCopy[] = [];
    const log: PresentationLogEntry[] = [];
    for (const ref of sent) {
      const e = bySlot.get(ref);
      const s = shown.get(ref);
      if (e === undefined || s === undefined) continue;
      if (e.artifact.kind === "sd-jwt") {
        const copySha256 = await credentialCopySha256(e.artifact.value as string);
        carried.push({ slot: e.slot, boundKey: e.local.boundKey as string, copySha256 });
        log.push({ kind: "presentation", atUnix: now, verifier: door, relationship: s.key, ask: askRef, credentials: [{ vct: e.manifest.type.tag, copySha256 }], disclosed: s.read, attachedRecordIds: [], linkedByHolder: false });
      } else {
        // A countersigned record cannot be re-keyed: showing it links, by the holder's choice.
        log.push({ kind: "presentation", atUnix: now, verifier: door, relationship: s.key, ask: askRef, credentials: [], disclosed: s.read, attachedRecordIds: [e.manifest.recordId], linkedByHolder: true });
      }
    }
    const leaving = async (): Promise<void> => {
      await this.core.claimCopies(door, carried, log, signed);
      // Claimed: from here the request is the transport's, and its own-word keys stay (TM-29y), named for clearing no more.
      if (begun !== null) await leaveHandoff(this.core, begun.name);
      onLeft();
    };
    // Read before anything is sent, and not again from what comes back.
    const { origin } = new URL(request.response_uri);
    let res: JsonResponse;
    try {
      res = await this.core.postForm(
        request.response_uri,
        { vp_token: JSON.stringify(packet.vp_token), ...(request.state !== undefined ? { state: request.state } : {}) },
        await this.core.allowed(keyIds),
        {},
        leaving,
      );
    } catch (e) {
      // Lost on the way, after it left: it may have reached the door, so what it carried is the door's.
      if (isWalletError(e, "SEND_FAILED")) throw new WalletError("SEND_UNCONFIRMED", e.detail);
      throw e;
    }
    if (res.status < 200 || res.status >= 300) throw new WalletError("SEND_UNCONFIRMED", `the door answered ${res.status}`);
    let answer: unknown;
    try {
      answer = res.json;
    } catch (e) {
      // The door has the answer, and this device had no memory to read its reply (KS-B3): sent, and nothing more is known.
      return { status: "sent", door, answer: null, decision: couldNotRead(origin, e) };
    }
    // The door's decision, if its reply hands one back: that door's one copy, kept on the person's yes at the door.
    const decision = await redeemDoorDecision(this.core, answer, { door, origin, rule, adoption });
    return { status: "sent", door, answer, decision };
  }

  /**
   * No. This does nothing — deliberately, and provably (`test/doors.test.ts`
   * compares every stored byte and every request before and after).
   */
  no(_view: DoorView): void {
    return;
  }

  /**
   * The key the query names as the record's holder — read by predicate's own
   * `artifactHolderOf`, as the desk reads it: the countersigner the bundle's
   * verified acceptance names (`holder: "countersigner"`, KS-Q11), the key at
   * `holder_path`, else the requester — and only when this wallet holds it. A
   * guest's key for a host is named by its own `did:kash`, which is the
   * acceptance's `countersignerDid`.
   */
  private async artifactKey(query: DcqlCredentialQuery, view: ReceiptView, entry: HeldEntry): Promise<string | null> {
    const named = artifactHolderOf(query, view, entry.artifact.value as Record<string, unknown>);
    return named !== null && (await this.core.keys.find(named)) !== null ? named : null;
  }
}
