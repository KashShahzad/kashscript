/**
 * Relationships, and the proof switch (d49(a)).
 *
 * A relationship is the holder and one place: its own key (the only name that
 * place knows the holder by), its own mailbox token for a relay, and the
 * holder's choice about keeping records with it. Nothing here is shared
 * between relationships, so linking two of them is something the holder does,
 * never something done to them (d41).
 *
 * **The switch** is asked once per relationship, remembered on this device
 * only, and never pre-ticked: it starts `unset`. It is in no export, no backup
 * and no request. Off means the wallet sends nothing — no redemption, no
 * signature — and a decline leaves no trace, because there is nothing to leave.
 */

import { bytesToBase64Url, bytesToHex } from "./crypto/bytes";
import { signerOf, type KeyRegistry } from "./keys";
import type { Clock, Random } from "./platform";
import { rethrowIfOutOfRoom } from "./runtimes-own";
import { PREFIX, type Vault } from "./vault";

export type ProofChoice = "unset" | "on" | "off";

export interface Relationship {
  readonly slot: string;
  /** Local only; never sent anywhere. */
  readonly id: string;
  /** The place's own stable identifier — an https origin, or its identifier. */
  readonly counterparty: string;
  readonly label: string;
  /** The holder's key with this place, made on first use. */
  readonly keyId: string | null;
  /** The place's session identifier with the holder, once learned. */
  readonly theirDid: string | null;
  /** A random token for this relationship alone — a relay delivers to it without knowing who holds it. */
  readonly mailbox: string;
  readonly proof: ProofChoice;
  readonly createdAtUnix: number;
  /**
   * @internal The vault slot this place's key is about to be made in, named before it is made (KS-W1), so an app stopped
   * between the two finds the key again. Gone once `keyId` is written: a relationship that has its key has no `keySlot`.
   */
  readonly keySlot?: string;
}

/** An https URL's origin, so every link from one place names one relationship: never the whole link for want of memory to read it. */
export function counterpartyOf(value: string): string {
  try {
    const u = new URL(value);
    if (u.protocol === "https:") return u.origin;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    /* not a URL — an identifier */
  }
  return value;
}

/**
 * Of these places, the one a key names: by its identifier, in either spelling (KS-W2), and by nothing else. Such a place
 * was made for whoever holds that key, so the person's key for it was made for them. The one rule for a host's request
 * (`countersign`) and for a host's own address (`receive`, KS-W4). `signer` is a key's one name.
 */
export const namedBy = (places: readonly Relationship[], signer: string): Relationship | null =>
  places.find((r) => r.counterparty === signer) ?? places.find((r) => signerOf(r.counterparty) === signer) ?? null;

export class Relationships {
  /** Called once with each new relationship key — recovery names its helpers then (PL-2). */
  private onNewKey: ((r: Relationship & { keyId: string }) => Promise<void>) | null = null;
  /** The keys being made now, by relationship: two uses of a place at once make one key. */
  private readonly making = new Map<string, Promise<Relationship & { keyId: string }>>();
  /** The tail of the writes (KS-W2's fresh read): in memory, so it ends with the run. */
  private writing: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly vault: Vault,
    private readonly keys: KeyRegistry,
    private readonly random: Random,
    private readonly now: Clock,
  ) {}

  /** @internal — recovery registers here, so every place's key is covered as it is made. */
  whenKeyMade(fn: (r: Relationship & { keyId: string }) => Promise<void>): void {
    this.onNewKey = fn;
  }

  async list(): Promise<readonly Relationship[]> {
    return (await this.vault.all<Relationship>(PREFIX.relationship)).map((r) => r.value);
  }

  /** Every place, the first the wallet met first. */
  async inOrder(): Promise<readonly Relationship[]> {
    return [...(await this.list())].sort((a, b) => a.createdAtUnix - b.createdAtUnix || (a.slot < b.slot ? -1 : 1));
  }

  async find(counterparty: string): Promise<Relationship | null> {
    const c = counterpartyOf(counterparty);
    return (await this.list()).find((r) => r.counterparty === c) ?? null;
  }

  async findByKey(keyId: string): Promise<Relationship | null> {
    return (await this.list()).find((r) => r.keyId === keyId) ?? null;
  }

  private async save(r: Relationship): Promise<Relationship> {
    await this.vault.put(PREFIX.relationship + r.slot, r);
    return r;
  }

  /**
   * One read and write of a place at a time (KS-W2's fresh read): each reads what the one before it wrote. So the
   * person's choice, a place's key and the name learned for it are never written back as an earlier read had them, and
   * one place is never made twice. Held for the store alone, never while a key is made or a person is asked.
   */
  private alone<T>(step: () => Promise<T>): Promise<T> {
    const run = this.writing.then(step);
    this.writing = run.catch(() => undefined);
    return run;
  }

  /** The place as it is stored now, whatever its caller read before. */
  private async stored(r: Relationship): Promise<Relationship> {
    return (await this.vault.get<Relationship>(PREFIX.relationship + r.slot)) ?? r;
  }

  /** The relationship, made (switch unset, no key yet) if this is the first contact. */
  ensure(counterparty: string, label?: string): Promise<Relationship> {
    return this.alone(() => this.met(counterparty, label));
  }

  private async met(counterparty: string, label?: string): Promise<Relationship> {
    const found = await this.find(counterparty);
    if (found !== null) return found;
    const c = counterpartyOf(counterparty);
    return this.save({
      slot: await this.vault.newSlot(),
      id: bytesToHex(await this.random(16)),
      counterparty: c,
      label: label ?? c,
      keyId: null,
      theirDid: null,
      mailbox: bytesToBase64Url(await this.random(32)),
      proof: "unset",
      createdAtUnix: this.now(),
    });
  }

  /** The holder's key with this place, made the first time it is needed. */
  ensureKey(r: Relationship): Promise<Relationship & { keyId: string }> {
    if (r.keyId !== null) return Promise.resolve(r as Relationship & { keyId: string });
    const running = this.making.get(r.slot);
    if (running !== undefined) return running;
    const run = this.makeKey(r).finally(() => this.making.delete(r.slot));
    this.making.set(r.slot, run);
    return run;
  }

  /**
   * The slot is named in the relationship before the key is made in it (KS-W1). A slot an earlier run named and never
   * finished holds the key, which is taken as it is, or part of one, which goes before a key is made there again.
   */
  private async makeKey(given: Relationship): Promise<Relationship & { keyId: string }> {
    // As stored now: another use of the place may have made its key since the caller read it.
    let named = false;
    const r = await this.alone(async () => {
      const now = await this.stored(given);
      named = now.keySlot !== undefined;
      return now.keyId !== null || named ? now : this.save({ ...now, keySlot: await this.vault.newSlot() });
    });
    if (r.keyId !== null) return r as Relationship & { keyId: string };
    const slot = r.keySlot!;
    let key = named ? await this.keys.atSlot(slot) : null;
    if (named && key === null) await this.keys.removeSlot(slot);
    key ??= await this.keys.create("relationship", { slot });
    const { keyId } = key;
    // As stored now, not as it was before the key was made: the person may have changed their choice meanwhile (KS-W2).
    const saved = (await this.alone(async () => {
      const { keySlot: _made, ...now } = await this.stored(r);
      return now.keyId !== null ? now : this.save({ ...now, keyId });
    })) as Relationship & { keyId: string };
    // Helpers gave the place its new key meanwhile (PL-2): that one stays, and this one, shown to no one, goes.
    if (saved.keyId !== keyId) await this.keys.removeSlot(slot);
    else if (this.onNewKey !== null) await this.onNewKey(saved);
    return saved;
  }

  /** A recovered place moves to its successor key (PL-2). The switch is not carried: it stays as it is on this device. */
  adoptKey(r: Relationship, keyId: string): Promise<Relationship & { keyId: string }> {
    return this.alone(async () => {
      const { keySlot: _named, ...rest } = await this.stored(r);
      return (await this.save({ ...rest, keyId })) as Relationship & { keyId: string };
    });
  }

  async proof(counterparty: string): Promise<ProofChoice> {
    return (await this.find(counterparty))?.proof ?? "unset";
  }

  /** The holder's answer to "keep a record of this?" — stored on this device and nowhere else. */
  setProof(counterparty: string, choice: "on" | "off", label?: string): Promise<Relationship> {
    return this.alone(async () => this.save({ ...(await this.met(counterparty, label)), proof: choice, ...(label !== undefined ? { label } : {}) }));
  }

  learnTheirDid(r: Relationship, theirDid: string): Promise<Relationship> {
    return this.alone(async () => {
      const now = await this.stored(r);
      return now.theirDid === theirDid ? now : this.save({ ...now, theirDid });
    });
  }
}
