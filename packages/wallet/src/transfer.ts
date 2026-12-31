/**
 * Export and import — the holder contract's bundle, `kashscript-holder-export/1`
 * (§2). A wallet you cannot leave is custody under another name (d42 §2, rule 2).
 *
 * Export: sweeps expired records first, writes the byte-stable file, and has
 * attest verify it — offline — before handing it over. It carries every
 * record with its manifest, the lists the wallet carries, and the holder's own
 * presentation log. Keys go in only as the encrypted backup, and only when the
 * holder gives a passphrase. The switch is in no export: on a new device the
 * holder is asked again. A door's decision still waiting for a person is in no
 * export, nor is its key: the export counts it (TM-29i).
 *
 * Import: attest verifies the file offline first; records past their
 * retention are dropped (an export never resurrects a deleted record); each
 * record is sealed afresh under a new key; keys come back only with the
 * passphrase; which copy was shown to which verifier is rebuilt from the log,
 * so a copy is never shown to a second verifier after a move. The file's log
 * is merged before any record is held (TM-29y), so a merge refused holds none.
 */

import {
  isHolderExport,
  serializeHolderExport,
  verifyHolderExport,
  HOLDER_EXPORT_FORMAT,
  type HeldRecord,
  type HolderExport,
  type HolderExportReport,
} from "@kashscript/attest/holder";
import { canonicalize } from "@kashscript/identity-core";
import { credentialCopySha256, validatePresentationLog, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { sha256Hex, utf8 } from "./crypto/bytes";
import { decryptKeyBackup, encryptKeyBackup } from "./crypto/jwe";
import type { WalletCore } from "./core";
import { waitingCount, waitingKeys } from "./door-decision";
import { handoffKeys } from "./handoff";
import { WalletError } from "./errors";
import { asHeldNow, probeArtifact } from "./records";
import { exportedHelperSets, keepClaims, storedClaims } from "./recovery";
import { mustBeJudged, rethrowIfOutOfRoom } from "./runtimes-own";

/** Something this wallet keeps that is not in the file, and why, in attest's words. It stays in the wallet as it was. */
export interface LeftOut {
  readonly kind: "record" | "trust-list" | "status-list";
  /** A record's slot; a list's own id, or an empty string where it has none. */
  readonly id: string;
  readonly reasons: readonly string[];
}

export interface ExportResult {
  /** The file's exact bytes: RFC 8785, records sorted by id, no trailing newline. */
  readonly text: string;
  readonly report: HolderExportReport;
  readonly records: number;
  /**
   * What the file does not carry, each by name (KS-W1): a record this device can no longer open (`VAULT_CORRUPT`), a
   * record or a list an earlier version took that attest refuses today, or the lists past what one file may hold. The app says so (`copy.exportLeftOut`); nothing is left out silently.
   */
  readonly leftOut: readonly LeftOut[];
  readonly keysIncluded: boolean;
  /** Keys that live in the secure chip and so are in no file, ever — after a loss, helpers bring them back (PL-2). */
  readonly keysInChip: number;
  /**
   * Doors' decisions still waiting for a person (TM-29i): counted, never carried. A waiting decision is collected only
   * from this device, with its transaction and the key proved for it; neither is in the file, nor in the key backup.
   */
  readonly waitingDecisions: number;
}

export interface ImportResult {
  readonly records: number;
  readonly dropped: number;
  readonly keysRestored: number;
  /** True when the file carried a key backup that was not opened (no passphrase given). */
  readonly keysLeftLocked: boolean;
  readonly report: HolderExportReport;
}

/** Whether attest finds, in this record alone, a member that may be only inside a file's encrypted backup. */
async function holdsKeyName(record: HeldRecord, nowSec: number): Promise<boolean> {
  const alone: HolderExport = { formatVersion: HOLDER_EXPORT_FORMAT, exportedAtUnix: nowSec, records: [record], keySuccession: [], trustLists: [], statusLists: [], revocations: [], heldKeys: [], encryptedKeyBackup: null };
  return (await verifyHolderExport(alone, { nowSec })).reasons.includes("PLAINTEXT_PRIVATE_KEY");
}

/** The id a version before KS-W1's gave an artifact that is no text: over every member it has. Null where it has none. */
async function olderIdOf(value: unknown): Promise<string | null> {
  try {
    return await sha256Hex(utf8(canonicalize(value)));
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * A file's records as this version reads them (KS-W1): a file an earlier version wrote names an envelope by every member
 * it has, and attest now names it bare. Restated only where the manifest's id is exactly the older name of the very
 * artifact beside it, or the name it has now; two that are then one record are one. Every other record goes on as the
 * file has it, for attest to refuse.
 */
async function recordsNow(records: readonly HeldRecord[]): Promise<readonly HeldRecord[]> {
  const out: { readonly now: HeldRecord; readonly restated: boolean }[] = [];
  for (const r of records) {
    let now = r;
    try {
      const read = await asHeldNow(r);
      if (read.manifest.recordId === r.manifest.recordId || r.manifest.recordId === (await olderIdOf(r.artifact.value))) now = read;
    } catch (e) {
      rethrowIfOutOfRoom(e);
      // not a record this reads at all: attest says so
    }
    const restated = now !== r;
    if (!out.some((o) => (restated || o.restated) && o.now.manifest?.recordId === now.manifest?.recordId)) out.push({ now, restated });
  }
  return out.map((o) => o.now);
}

export class Transfer {
  constructor(private readonly core: WalletCore) {}

  async exportAll(opts: { readonly passphrase?: string } = {}): Promise<ExportResult> {
    await this.core.records.sweep();
    const now = this.core.now();
    const ctx = await this.core.trust.context();
    const { held, unreadable } = await this.core.records.read();
    const leftOut: LeftOut[] = unreadable.map((slot) => ({ kind: "record", id: slot, reasons: ["VAULT_CORRUPT"] }));
    const records: { readonly slot: string; readonly record: HeldRecord }[] = [];
    for (const e of held) {
      // The same record kept twice by a version that named it twice is one record in the file.
      if (records.some((r) => r.record.manifest.recordId === e.manifest.recordId)) continue;
      // Listing is re-read now: a list that has lapsed no longer vouches for anyone.
      const probe = await probeArtifact(e.artifact, ctx);
      const listed = probe.listing.evidence === "pinned-list";
      const kept = e.manifest.keptUnlistedAtUnix ?? e.manifest.receivedAtUnix;
      const manifest = {
        ...e.manifest,
        listing: listed ? ("listed" as const) : ("unlisted" as const),
        keptUnlistedAtUnix: listed || e.manifest.type.attestation === "device-asserted" ? null : kept,
      };
      records.push({ slot: e.slot, record: { manifest, artifact: e.artifact } });
    }
    const log = await this.core.log.list();
    const helperSets = await exportedHelperSets(this.core);
    // A waiting decision's key stays with its transaction, on this device: bound to nothing, it would bind nothing elsewhere.
    // So does a handoff's copy key that no held copy is bound to yet, as at an open keep choice (TM-29y, ADR-0049 §5 B).
    const waiting = new Set([...(await waitingKeys(this.core)), ...(await handoffKeys(this.core))]);
    const backupKeys = async () => (await this.core.keys.backupEntries()).filter((k) => !waiting.has(k.keyid));
    const whole: HolderExport = {
      formatVersion: HOLDER_EXPORT_FORMAT,
      exportedAtUnix: now,
      records: records.map((r) => r.record),
      keySuccession: await storedClaims(this.core),
      trustLists: [...(await this.core.trust.trustEnvelopes())],
      statusLists: [...(await this.core.trust.statusEnvelopes())],
      revocations: [...(await this.core.trust.revocations())],
      heldKeys: [...(await this.core.trust.heldKeys())],
      encryptedKeyBackup: opts.passphrase === undefined ? null : await encryptKeyBackup({ keys: await backupKeys() }, opts.passphrase, this.core.random),
      ...(log.length > 0 ? { presentationLog: log } : {}),
      // v1.3: each current key's helper set, with where it is used — what a new phone recovers from.
      ...(helperSets.length > 0 ? { recoveryHelpers: helperSets } : {}),
    };
    const slotOf = new Map(records.map((r) => [r.record.manifest.recordId, r.slot]));
    const { file, text, report } = await this.checked(whole, (id) => slotOf.get(id) ?? "", leftOut);
    return {
      text,
      report,
      records: file.records.length,
      leftOut,
      keysIncluded: file.encryptedKeyBackup !== null,
      keysInChip: await this.core.keys.hardwareKeyCount(),
      waitingDecisions: await waitingCount(this.core),
    };
  }

  /**
   * The file, checked by attest offline before it is handed over; what attest refuses in it is left out by name, and the
   * rest is checked again (KS-W1). A record left out stays in the wallet, listed and shown. Refused as before where nothing can be left out to make it hold.
   * Nothing is left out for what this device cannot check (KS-B3): where it lacks an algorithm one of them needs, it says that.
   */
  private async checked(whole: HolderExport, slotOf: (recordId: string) => string, leftOut: LeftOut[]): Promise<{ file: HolderExport; text: string; report: HolderExportReport }> {
    let file = whole;
    for (;;) {
      const text = serializeHolderExport(file);
      const read = JSON.parse(text) as HolderExport; // as written: its records in the file's own order, as the report has them
      const report = await verifyHolderExport(read, { pinnedPublishers: this.core.pinnedPublishers, nowSec: file.exportedAtUnix, rawText: text });
      if (report.ok && report.canonical === true) return { file, text, report };
      mustBeJudged(report.reasons.filter((r) => r === "RUNTIME_CANNOT_CHECK"));
      const out: LeftOut[] = [];
      const holds = (kind: LeftOut["kind"], id: string | null, r: { readonly ok: boolean; readonly reason: string | null; readonly notes: readonly string[] } | undefined): boolean => {
        if (r === undefined || r.ok) return true; // no report of it: nothing was judged
        out.push({ kind, id: id ?? "", reasons: r.reason === null ? r.notes : [r.reason, ...r.notes] });
        return false;
      };
      const trustLists = file.trustLists.filter((_, i) => holds("trust-list", report.trustLists[i]?.listId ?? null, report.trustLists[i]));
      const statusLists = file.statusLists.filter((_, i) => holds("status-list", report.statusLists[i]?.id ?? null, report.statusLists[i]));
      // A list that goes may have been what listed a record or gave its key, so records are judged over the lists that stay.
      const records: HeldRecord[] = [];
      for (const [i, r] of read.records.entries()) {
        const reasons: string[] = out.length > 0 ? [] : [...(report.records[i]?.reasons ?? [])];
        if (out.length === 0 && report.reasons.includes("PLAINTEXT_PRIVATE_KEY") && (await holdsKeyName(r, file.exportedAtUnix))) reasons.push("PLAINTEXT_PRIVATE_KEY");
        if (reasons.length === 0) records.push(r);
        else out.push({ kind: "record", id: slotOf(r.manifest.recordId), reasons });
      }
      if (out.length === 0) throw new WalletError("EXPORT_INVALID", report.reasons.join(", "));
      leftOut.push(...out);
      file = { ...file, records, trustLists, statusLists };
    }
  }

  async importAll(text: string, opts: { readonly passphrase?: string } = {}): Promise<ImportResult> {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch (e) {
      rethrowIfOutOfRoom(e);
      throw new WalletError("IMPORT_INVALID", "not JSON");
    }
    if (!isHolderExport(value)) throw new WalletError("IMPORT_INVALID", "not a holder export");
    if (Array.isArray(value.records)) value = { ...value, records: await recordsNow(value.records) } satisfies HolderExport;
    if (!isHolderExport(value)) throw new WalletError("IMPORT_INVALID", "not a holder export");
    const now = this.core.now();
    const report = await verifyHolderExport(value, { pinnedPublishers: this.core.pinnedPublishers, nowSec: now, rawText: text });
    mustBeJudged(report.reasons);
    if (!report.ok) throw new WalletError("IMPORT_INVALID", report.reasons.join(", "));

    // Keys first (only with the passphrase), so records can be bound to them.
    let keysRestored = 0;
    if (value.encryptedKeyBackup !== null && opts.passphrase !== undefined) {
      const plain = await decryptKeyBackup(value.encryptedKeyBackup, opts.passphrase);
      keysRestored = await this.core.keys.restoreAll(plain.keys);
    }
    for (const env of value.trustLists) await this.core.trust.addTrustList(env);
    for (const k of value.heldKeys) await this.core.trust.addHeldKey(k);
    for (const env of value.statusLists) await this.core.trust.carryStatusList(env);
    for (const r of value.revocations) await this.core.trust.addRevocation(r);
    await keepClaims(this.core, value.keySuccession);

    const log = value.presentationLog ?? [];
    if (!validatePresentationLog(log).ok) throw new WalletError("IMPORT_INVALID", "the presentation log is invalid");
    // The log first, then the records (TM-29y, ADR-0049 §7), as a door's decision is logged before it is held: a merge
    // the log refuses holds nothing, so no copy is held here marked with no line saying whose it is, which this
    // device's next export would carry as no one's.
    await this.mergeLog(log);
    const shownTo = new Map<string, string>();
    for (const entry of log) {
      if (entry.kind === "presentation") for (const c of entry.credentials) if (!shownTo.has(c.copySha256)) shownTo.set(c.copySha256, entry.verifier);
    }

    const slots = new Set<string>(); // each record once: a file an earlier version wrote may hold two copies of one (KS-W4)
    let dropped = 0;
    for (let i = 0; i < value.records.length; i++) {
      const rec = value.records[i]!;
      if (report.records[i]?.retention.pastNow) {
        dropped++;
        continue;
      }
      const copyHash = rec.artifact.kind === "sd-jwt" && typeof rec.artifact.value === "string" ? await credentialCopySha256(rec.artifact.value) : null;
      const boundKey = rec.manifest.relationship !== null && (await this.core.keys.find(rec.manifest.relationship)) !== null ? rec.manifest.relationship : null;
      const slot = await this.core.records.hold(rec, {
        counterparty: null,
        boundKey,
        copyGroup: null,
        assignedVerifier: copyHash === null ? null : shownTo.get(copyHash) ?? null,
      });
      slots.add(slot);
    }
    return { records: slots.size, dropped, keysRestored, keysLeftLocked: value.encryptedKeyBackup !== null && opts.passphrase === undefined, report };
  }

  private async mergeLog(incoming: readonly PresentationLogEntry[]): Promise<void> {
    const have = new Set((await this.core.log.list()).map((e) => JSON.stringify(e)));
    const fresh = incoming.filter((e) => !have.has(JSON.stringify(e)));
    if (fresh.length > 0) await this.core.log.append(...fresh);
  }
}
