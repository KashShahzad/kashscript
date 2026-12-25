/**
 * The presentation log — the holder's own record of what they showed, and to
 * whom (d42 §2; presentation §5). Kept in the vault, exported with the wallet,
 * never sent anywhere, and part of no presentation. It holds presentations and
 * the holder's own excessive-ask notes. **A decline has no entry**: declining
 * emits nothing and writes nothing (d49(a)).
 */

import { validatePresentationLog, type PresentationEntry, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { WalletError } from "./errors";
import { LOG, type Vault } from "./vault";

export class PresentationLog {
  /** The tail of the appends (TM-29x, ADR-0048 §2): in memory, so it ends with the run. */
  private appending: Promise<void> = Promise.resolve();

  constructor(private readonly vault: Vault) {}

  async list(): Promise<readonly PresentationLogEntry[]> {
    return (await this.vault.get<PresentationLogEntry[]>(LOG)) ?? [];
  }

  /**
   * Append, refusing anything that would make the log say a copy or key was shown to two verifiers. One append at a
   * time (TM-29x, ADR-0048 §2): each reads the list, checks it and writes it before the next reads it, so no writer —
   * a send, a door's decision, a thank-you, a note, an import — drops another's line.
   */
  append(...entries: readonly PresentationLogEntry[]): Promise<void> {
    return this.add(() => entries);
  }

  /**
   * Append a line for what was shown under a place's own key, which says that it links two names where the log has that
   * key under another one already (KS-W2). A place asks for a receipt with the key it signs with, and takes a thank-you
   * back under its address, so the one key it knows the person by is shown to both; the log refuses that unless the line
   * says so. Read and written in one step, like every append.
   */
  appendUnderPlaceKey(entry: Omit<PresentationEntry, "linkedByHolder">): Promise<void> {
    return this.add((so) => {
      const first = so.find((e): e is PresentationEntry => e.kind === "presentation" && e.relationship === entry.relationship);
      return [{ ...entry, linkedByHolder: first !== undefined && first.verifier !== entry.verifier }];
    });
  }

  private add(lines: (so: readonly PresentationLogEntry[]) => readonly PresentationLogEntry[]): Promise<void> {
    const run = this.appending.then(async () => {
      const so = await this.list();
      const next = [...so, ...lines(so)];
      const check = validatePresentationLog(next);
      if (!check.ok) throw new WalletError("VAULT_CORRUPT", check.violations.map((v) => v.code).join(", "));
      await this.vault.put(LOG, next);
    });
    this.appending = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}
