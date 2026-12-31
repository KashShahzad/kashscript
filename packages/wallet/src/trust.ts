/**
 * What the wallet trusts, and what it carries so checking stays offline.
 *
 * - **Trust lists** (holder contract §3; d47(e)). Only a list whose publisher
 *   was pinned out of band makes a record "listed" — the app ships its
 *   publisher's identifier; this package ships none. It is a policy, not the
 *   format: an unlisted issuer's record may still be kept, by the holder's
 *   explicit choice, and it shows as unlisted.
 * - **Status lists** (§4) are carried. Fetching them is an explicit call the
 *   app schedules, never a side effect of presenting, and it is the only time
 *   checking touches the network.
 * - Both are kept bare (KS-W1): what DSSE defines of an envelope, and no member
 *   nobody signed. One an earlier version kept with more is read bare.
 * - A newer list is written before the older one goes (KS-W2's fresh read), so
 *   there is one at every moment, and after a stop between the two. Where both
 *   are there the newer is read: attest takes a trust list's highest version, and
 *   each issuer's newest status list. An older attest takes the first status list
 *   with an id, so the person's file holds them newest first.
 * - **A status list is its issuer's own (KS-B2),** as a trust list is its
 *   publisher's. Anybody can sign one under any address, so it takes the place of
 *   its own issuer's older one and of no other's. What a server sends is carried
 *   only under the address it was asked at.
 * - **What is newer only by its date, or says nothing, takes out no list that says
 *   something (KS-B3).** One dated ahead of the phone's clock is kept beside the
 *   newest of those that are not. So is one that has ended, or that cannot be read,
 *   beside the list before it. attest reads them by the same rule.
 * - **The ask library**: the wallet's copy of the public list of requests, so
 *   it can tell whether a request matches what was published (rule 5).
 */

import { canonicalize } from "@kashscript/identity-core";
import { bareEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import {
  CLOCK_SKEW_SEC,
  fetchStatusLists,
  issuerSignedList,
  makeKeyResolver,
  trustListKeyMap,
  verifyStatusList,
  verifyTrustList,
  currentTrustLists,
  stripFragment,
  type FetchLike,
  type HeldKey,
  type HeldRecordContext,
  type KeyResolver,
  type StatusListReport,
  type TrustListReport,
  typedKeyOf,
} from "@kashscript/attest/holder";
import { askSha256, validateAsk, type Ask } from "@kashscript/attest/exchange";
import type { SignedKashEvent } from "@kashscript/identity-core";
import { WalletError } from "./errors";
import { signerOf } from "./keys";
import type { Clock } from "./platform";
import { again } from "./readings";
import { PREFIX, type Vault } from "./vault";

interface AskEntry {
  readonly key: string;
  readonly version: number;
  readonly sha256: string;
}

export type LibraryState = "in-library" | "not-in-library" | "mismatch";

/** One name for one signer, under either spelling of its key; as it is written where it declares none. */
const oneName = (did: string): string => signerOf(did) ?? stripFragment(did);

/**
 * Read a list that is kept here. It was good when it came, so one that reads otherwise is read once more: attest takes
 * any error for a fault in what it reads, the runtime's own among them (KS-W2's fresh read).
 */
async function asKept<R>(read: () => Promise<R>, asItCame: (report: R) => boolean): Promise<R> {
  const report = await read();
  return asItCame(report) ? report : again(read);
}

/* ── which of one issuer's status lists a phone goes on keeping (KS-B3) ── */

/** The longest payload kept of a list that cannot be read: what the greatest list that reads takes. */
const MOST_UNREAD_CHARACTERS = 3_000_000;

const at = (r: StatusListReport): number => r.issuedAtUnix ?? 0;
/** Whether a list says anything now: its bits are read, and its validity has not ended. */
const says = (r: StatusListReport): boolean => r.current && r.bits !== null;
const withdrawsNothing = (r: StatusListReport): boolean => r.bits === null || r.bits.every((byte) => byte === 0);
/** Whether every record the one list withdraws, the other does too. */
const withdrawsAllOf = (r: StatusListReport, of: StatusListReport): boolean => of.bits === null || of.bits.every((byte, i) => (byte & ~(r.bits?.[i] ?? 0)) === 0);
const endsNoSooner = (r: StatusListReport, than: StatusListReport): boolean => r.validUntilUnix === null || (than.validUntilUnix !== null && r.validUntilUnix >= than.validUntilUnix);
const isAhead = (r: StatusListReport, nowSec: number): boolean => at(r) > nowSec + CLOCK_SKEW_SEC;

/**
 * Whether one list of an issuer's makes another of the same issuer's needless, both for one address and one purpose.
 *
 * The later one does, where it says something or neither does. Of one second, where both say something: one that an
 * address answered with does only where it withdraws all the other does, and for as long, so no answer lifts what the
 * phone holds as withdrawn. One that withdraws something goes before one that withdraws nothing, though it ends sooner.
 * One dated ahead of the phone's clock and one that is not never do, either way.
 *
 * Of two that are both ahead neither is known to be the later: on a phone whose clock is behind, the list its host made
 * this minute is one of them (KS-B3's fresh read). The one dated later does by the rule for one second alone.
 */
function over(r: StatusListReport, other: StatusListReport, by: { readonly nowSec: number; readonly answered: boolean }): boolean {
  const ahead = isAhead(r, by.nowSec);
  if (ahead !== isAhead(other, by.nowSec)) return false;
  if (!ahead && at(r) !== at(other)) return at(r) > at(other) && (says(r) || !says(other));
  if (at(r) < at(other) || says(r) !== says(other)) return false;
  if (!says(r)) return true;
  return (by.answered || at(r) > at(other)) && withdrawsAllOf(r, other) && (endsNoSooner(r, other) || (withdrawsNothing(other) && !withdrawsNothing(r)));
}

/** A list the phone keeps, by the name it is stored under; `same`, where it is the very one that has come again. */
interface Kept {
  readonly name: string;
  readonly r: StatusListReport;
  readonly same: boolean;
}

/**
 * What becomes of one issuer's lists for one address and one purpose when one more of them comes: which of them go, and,
 * where the one that came is not carried, which stands for it.
 *
 * It takes out those it makes needless ({@link over}), and is not carried where one of them makes it so. Two that say
 * something are kept of what an address answers with, of one second, and as many of those dated ahead. A third of one
 * second is not carried: one of the two would have to go, with a withdrawal the phone holds. A third dated ahead is
 * carried where it withdraws what neither of the two does, and then the one dated first goes: what the address withdraws
 * now is always known.
 */
function weigh(kept: readonly Kept[], come: StatusListReport, by: { readonly nowSec: number; readonly answered: boolean }): { readonly stands: Kept | undefined; readonly gone: readonly Kept[] } {
  const gone: Kept[] = [];
  // By the clock as it is now. One that was ahead when it came is one of the others once its day has come.
  for (const k of kept) {
    if (!isAhead(k.r, by.nowSec) && kept.some((o) => o !== k && !gone.includes(o) && over(o.r, k.r, { ...by, answered: false }))) gone.push(k);
  }
  const own = kept.filter((k) => !gone.includes(k));
  const needless = own.filter((k) => !k.same && over(come, k.r, by));
  const same = own.find((k) => k.same);
  if (same !== undefined) return { stands: same, gone: [...gone, ...needless] };
  const ahead = isAhead(come, by.nowSec);
  const rivals = own.filter((k) => !needless.includes(k) && says(k.r) && says(come) && (at(k.r) === at(come) || (ahead && isAhead(k.r, by.nowSec))));
  const room = !by.answered || rivals.length < 2;
  // One dated further ahead was there before it, so which of the two was made later nobody can say: both stay, if there is room.
  const stands = own.find((k) => over(k.r, come, by) && !(room && ahead && says(come) && at(k.r) > at(come)));
  if (stands !== undefined) return { stands, gone };
  if (room) return { stands: undefined, gone: [...gone, ...needless] };
  const more = come.bits?.some((byte, i) => (byte & ~rivals.reduce((all, k) => all | (k.r.bits?.[i] ?? 0), 0)) !== 0) === true;
  const first = more ? rivals.filter((k) => at(k.r) !== at(come)).sort((a, b) => at(a.r) - at(b.r))[0] : undefined;
  return first === undefined ? { stands: rivals[0], gone } : { stands: undefined, gone: [...gone, ...needless, first] };
}

export class TrustStore {
  constructor(
    private readonly vault: Vault,
    private readonly pinnedPublishers: readonly string[],
    private readonly now: Clock,
  ) {}

  /* ── trust lists ─────────────────────────────────────────────────────── */

  async addTrustList(envelope: DsseEnvelope): Promise<TrustListReport> {
    const report = await verifyTrustList(envelope, { pinnedPublishers: this.pinnedPublishers, nowSec: this.now() });
    if (!report.ok) return report;
    // Keep the highest version of each list. A list is its publisher's own: another publisher's list with the same id is a
    // different list, so a higher number from a publisher nobody pinned can never push out the pinned one (it would
    // otherwise be enough to hand the wallet a file — a restored backup, say — to make every sender read unlisted).
    const older: string[] = [];
    for (const { name, value } of await this.vault.all<DsseEnvelope>(PREFIX.trustList)) {
      const r = await verifyTrustList(value, { pinnedPublishers: this.pinnedPublishers, nowSec: this.now() });
      if (r.publisher !== report.publisher || r.listId !== report.listId) continue;
      if (r.pinned && !report.pinned) return r;
      if ((r.version ?? -1) >= (report.version ?? -1)) return r;
      older.push(name);
    }
    await this.replace(PREFIX.trustList, bareEnvelope(envelope), older);
    return report;
  }

  /** Keep a value in the place of older ones: written first, and only then are they removed. */
  private async replace(prefix: string, value: unknown, older: readonly string[]): Promise<void> {
    await this.vault.put(prefix + (await this.vault.newSlot()), value);
    for (const name of older) await this.vault.remove(name);
  }

  async trustEnvelopes(): Promise<readonly DsseEnvelope[]> {
    return (await this.vault.all<DsseEnvelope>(PREFIX.trustList)).map((e) => bareEnvelope(e.value));
  }

  async trustReports(): Promise<readonly TrustListReport[]> {
    const out: TrustListReport[] = [];
    for (const env of await this.trustEnvelopes()) out.push(await asKept(() => verifyTrustList(env, { pinnedPublishers: this.pinnedPublishers, nowSec: this.now() }), (r) => r.ok));
    return out;
  }

  /** The lists that can list anyone right now: pinned, current, highest version. */
  async currentLists(): Promise<readonly TrustListReport[]> {
    return currentTrustLists((await this.trustReports()).filter((r) => r.pinned));
  }

  /* ── keys a record may be signed with ────────────────────────────────── */

  async addHeldKey(key: HeldKey): Promise<void> {
    if (typedKeyOf(key) === null) throw new WalletError("IMPORT_INVALID", `held key ${key.keyid} is malformed`);
    if ((await this.heldKeys()).some((k) => k.keyid === key.keyid)) return;
    await this.vault.put(PREFIX.heldKey + (await this.vault.newSlot()), key);
  }

  async heldKeys(): Promise<readonly HeldKey[]> {
    return (await this.vault.all<HeldKey>(PREFIX.heldKey)).map((e) => e.value);
  }

  async resolver(): Promise<KeyResolver> {
    // Ed25519 or ES256 — each held key keeps its type, so it verifies only its own algorithm.
    const held = new Map<string, NonNullable<ReturnType<typeof typedKeyOf>>>();
    for (const k of await this.heldKeys()) {
      const key = typedKeyOf(k);
      if (key !== null) held.set(k.keyid, key);
    }
    return makeKeyResolver(trustListKeyMap(await this.trustReports()), held);
  }

  /* ── status lists, carried ───────────────────────────────────────────── */

  /**
   * Carry a list in the place of its issuer's older one, beside any other issuer's. Of two made in one second both are
   * carried, and attest reads the one that withdraws. One dated ahead of the phone's clock, one that has ended and one
   * its issuer signed that cannot be read each stand beside the older one ({@link over}). Gives back the list then
   * carried, or why this one is not.
   */
  async carryStatusList(envelope: DsseEnvelope): Promise<StatusListReport> {
    return this.carry(envelope, await this.readList(envelope), null);
  }

  private async readList(envelope: DsseEnvelope): Promise<StatusListReport> {
    return verifyStatusList(envelope, { resolveKey: await this.resolver(), nowSec: this.now(), source: "carried" });
  }

  /**
   * `signers`, for a list its address answered with: who signed the records that name the address. The answer is the
   * address's present word, so it takes the place of any list by somebody else. A signer's own is taken out by no
   * other's, so a server that signs under a new name each time neither fills a phone nor lifts what the host withdrew.
   * Of its own issuer's lists, {@link weigh} says which go.
   */
  private async carry(envelope: DsseEnvelope, report: StatusListReport, signers: ReadonlySet<string> | null): Promise<StatusListReport> {
    if (!issuerSignedList(report)) return report;
    if (!report.ok && envelope.payload.length > MOST_UNREAD_CHARACTERS) return report;
    const issuer = oneName(report.issuer ?? "");
    const gone: string[] = [];
    const own: Kept[] = [];
    for (const { name, value } of await this.vault.all<DsseEnvelope>(PREFIX.statusList)) {
      const r = await this.readList(value);
      if (r.id !== report.id || r.statusPurpose !== report.statusPurpose) continue;
      const who = oneName(r.issuer ?? "");
      if (who === issuer) own.push({ name, r, same: value.payload === envelope.payload });
      else if (signers !== null && !signers.has(who)) gone.push(name);
    }
    const weighed = weigh(own, report, { nowSec: this.now(), answered: signers !== null });
    const stands = weighed.stands;
    gone.push(...weighed.gone.map((k) => k.name));
    if (stands === undefined) await this.replace(PREFIX.statusList, bareEnvelope(envelope), gone);
    else for (const name of gone) await this.vault.remove(name);
    return stands?.r ?? report;
  }

  /** The lists carried and what each says: newest first, and after them those dated ahead of the phone's clock, which an attest from before KS-B2 would otherwise go by. */
  private async statusLists(): Promise<readonly { readonly envelope: DsseEnvelope; readonly report: StatusListReport }[]> {
    const resolveKey = await this.resolver();
    const out: { envelope: DsseEnvelope; report: StatusListReport }[] = [];
    for (const { value } of await this.vault.all<DsseEnvelope>(PREFIX.statusList)) {
      const envelope = bareEnvelope(value);
      out.push({ envelope, report: await asKept(() => verifyStatusList(envelope, { resolveKey, nowSec: this.now(), source: "carried" }), issuerSignedList) });
    }
    const ahead = (r: StatusListReport): number => (isAhead(r, this.now()) ? 1 : 0);
    return out.sort((a, b) => ahead(a.report) - ahead(b.report) || at(b.report) - at(a.report));
  }

  async statusEnvelopes(): Promise<readonly DsseEnvelope[]> {
    return (await this.statusLists()).map((l) => l.envelope);
  }

  async statusReports(): Promise<readonly StatusListReport[]> {
    return (await this.statusLists()).map((l) => l.report);
  }

  /**
   * Fetch the lists these URLs name and carry the good ones. The one networked
   * check, called by the app on its own schedule — never at the moment of
   * presenting. `fetchLike` carries no identifier: a list is shared by many
   * records, so its host learns only that someone checks that list.
   *
   * `asked` gives with each URL who signed the records that name it. An answer
   * that says it is another URL's list is not carried, and is not among what is
   * given back (KS-B2): it would let one record's host speak of another's. One its
   * issuer signed that cannot be read is held to the same, and is given back with
   * its reason (KS-B3).
   */
  async prefetchStatusLists(asked: ReadonlyMap<string, ReadonlySet<string>>, fetchLike: FetchLike): Promise<readonly StatusListReport[]> {
    const out: StatusListReport[] = [];
    for (const f of await fetchStatusLists([...asked.keys()], fetchLike)) {
      if (f.envelope === null) continue;
      const report = await this.readList(f.envelope);
      if (issuerSignedList(report) && report.id !== f.url) continue;
      out.push(await this.carry(f.envelope, report, new Set([...(asked.get(f.url) ?? [])].map(oneName))));
    }
    return out;
  }

  /* ── presented revocations ───────────────────────────────────────────── */

  async addRevocation(event: SignedKashEvent): Promise<void> {
    const text = canonicalize(event);
    if ((await this.revocations()).some((r) => canonicalize(r) === text)) return;
    await this.vault.put(PREFIX.revocation + (await this.vault.newSlot()), event);
  }

  async revocations(): Promise<readonly SignedKashEvent[]> {
    return (await this.vault.all<SignedKashEvent>(PREFIX.revocation)).map((e) => e.value);
  }

  /* ── the verification context, for attest ────────────────────────────── */

  async context(exportedAtUnix: number | null = null): Promise<HeldRecordContext> {
    return {
      resolveKey: await this.resolver(),
      trustLists: await this.trustReports(),
      statusLists: await this.statusReports(),
      revocations: await this.revocations(),
      nowSec: this.now(),
      exportedAtUnix,
    };
  }

  /* ── the ask library ─────────────────────────────────────────────────── */

  async rememberAsk(ask: Ask): Promise<void> {
    if (!validateAsk(ask).ok) throw new WalletError("ASK_REFUSED", "the ask breaks the rules");
    const entry: AskEntry = { key: ask.key, version: ask.version, sha256: await askSha256(ask) };
    await this.replace(PREFIX.ask, entry, (await this.remembered(ask)).map((e) => e.name));
  }

  /** What is remembered of this very ask. One entry, but for the moment another takes its place, or a stop in it. */
  private async remembered(ask: Ask): Promise<readonly { readonly name: string; readonly value: AskEntry }[]> {
    return (await this.vault.all<AskEntry>(PREFIX.ask)).filter(({ value }) => value.key === ask.key && value.version === ask.version);
  }

  /** `mismatch` where anything remembered of it says otherwise: such a request is refused. */
  async libraryState(ask: Ask, sha256: string): Promise<LibraryState> {
    const found = await this.remembered(ask);
    if (found.length === 0) return "not-in-library";
    return found.every(({ value }) => value.sha256 === sha256) ? "in-library" : "mismatch";
  }
}
