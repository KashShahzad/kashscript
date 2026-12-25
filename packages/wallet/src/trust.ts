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
 *   the first status list with an id, so those are given to it, and to the
 *   person's file, newest first.
 * - **The ask library**: the wallet's copy of the public list of requests, so
 *   it can tell whether a request matches what was published (rule 5).
 */

import { canonicalize } from "@kashscript/identity-core";
import { bareEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import {
  fetchStatusLists,
  makeKeyResolver,
  trustListKeyMap,
  verifyStatusList,
  verifyTrustList,
  currentTrustLists,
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
import type { Clock } from "./platform";
import { again } from "./readings";
import { PREFIX, type Vault } from "./vault";

interface AskEntry {
  readonly key: string;
  readonly version: number;
  readonly sha256: string;
}

export type LibraryState = "in-library" | "not-in-library" | "mismatch";

/**
 * Read a list that is kept here. It was good when it came, so one that reads otherwise is read once more: attest takes
 * any error for a fault in what it reads, the runtime's own among them (KS-W2's fresh read).
 */
async function asKept<R extends { readonly ok: boolean }>(read: () => Promise<R>): Promise<R> {
  const report = await read();
  return report.ok ? report : again(read);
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
    for (const env of await this.trustEnvelopes()) out.push(await asKept(() => verifyTrustList(env, { pinnedPublishers: this.pinnedPublishers, nowSec: this.now() })));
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

  async carryStatusList(envelope: DsseEnvelope): Promise<StatusListReport> {
    const report = await verifyStatusList(envelope, { resolveKey: await this.resolver(), nowSec: this.now(), source: "carried" });
    if (!report.ok) return report;
    const older: string[] = [];
    for (const { name, value } of await this.vault.all<DsseEnvelope>(PREFIX.statusList)) {
      const r = await verifyStatusList(value, { resolveKey: await this.resolver(), nowSec: this.now(), source: "carried" });
      if (r.id === report.id && r.statusPurpose === report.statusPurpose) {
        if ((r.issuedAtUnix ?? 0) >= (report.issuedAtUnix ?? 0)) return r;
        older.push(name);
      }
    }
    await this.replace(PREFIX.statusList, bareEnvelope(envelope), older);
    return report;
  }

  /** The lists carried and what each says, newest first. */
  private async statusLists(): Promise<readonly { readonly envelope: DsseEnvelope; readonly report: StatusListReport }[]> {
    const resolveKey = await this.resolver();
    const out: { envelope: DsseEnvelope; report: StatusListReport }[] = [];
    for (const { value } of await this.vault.all<DsseEnvelope>(PREFIX.statusList)) {
      const envelope = bareEnvelope(value);
      out.push({ envelope, report: await asKept(() => verifyStatusList(envelope, { resolveKey, nowSec: this.now(), source: "carried" })) });
    }
    return out.sort((a, b) => (b.report.issuedAtUnix ?? 0) - (a.report.issuedAtUnix ?? 0));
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
   */
  async prefetchStatusLists(urls: readonly string[], fetchLike: FetchLike): Promise<readonly StatusListReport[]> {
    const out: StatusListReport[] = [];
    for (const f of await fetchStatusLists(urls, fetchLike)) {
      if (f.envelope !== null) out.push(await this.carryStatusList(f.envelope));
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
