/**
 * The pieces every part of the wallet shares, the one guarded way out, and the one send at a time.
 */

import type { PresentationLogEntry } from "@kashscript/attest/exchange";
import { decompressP256PublicKey, deriveDidForKey, deriveDidKey } from "@kashscript/identity-core";
import type { Copy } from "./copy";
import { bytesToBase64, bytesToBase64Url, bytesToHex } from "./crypto/bytes";
import { WalletError } from "./errors";
import { typedKey, type KeyRegistry } from "./keys";
import type { PresentationLog } from "./log";
import type { Clock, HardwareRoot, HttpRequest, Random, Transport } from "./platform";
import type { HeldEntry, Records } from "./records";
import type { Relationship, Relationships } from "./relationships";
import { rethrowIfOutOfRoom } from "./runtimes-own";
import { guardedSend, type Identifiers } from "./transport";
import type { TrustStore } from "./trust";
import type { Vault } from "./vault";

export interface WalletConfig {
  /** Trust-list publishers pinned out of band. None by default: the app ships its publisher's identifier. */
  readonly pinnedPublishers?: readonly string[];
  /** Copies of a yes asked for at each handoff — one per future verifier. */
  readonly batchSize?: number;
  readonly copy?: Partial<Copy>;
  /**
   * Where an authorisation page sends the person back to (OpenID4VCI's
   * authorization-code grant, RW-16). Unset: the wallet sends nothing for that grant.
   */
  readonly authorizationRedirectUri?: string;
}

export interface JsonResponse {
  readonly status: number;
  /** The answer as it came. */
  readonly text: string;
  /**
   * The answer read as JSON, once it is asked for: null where it is empty, or none. Where this device has no memory to read
   * it, its own error is thrown at the one who asks (KS-B3), so a caller who needs the status alone is told it.
   */
  readonly json: unknown;
  /** The answer's `Retry-After`, as written, when the transport gave one (KS-W1). A stranger's word. */
  readonly retryAfter?: string;
}

/** An answer, from its status and its text. */
export function jsonResponse(status: number, text: string, retryAfter?: string): JsonResponse {
  let read: { readonly json: unknown } | null = null;
  return {
    status,
    text,
    get json() {
      read ??= { json: jsonOrNull(text) };
      return read.json;
    },
    ...(retryAfter !== undefined ? { retryAfter } : {}),
  };
}

function jsonOrNull(text: string): unknown {
  if (text.length === 0) return null;
  try {
    return JSON.parse(text);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/** An answer's JSON, or null where this device could not read it either: only for a caller to whom null says nothing wrong. */
export function readIfItCan(res: JsonResponse): unknown {
  try {
    return res.json;
  } catch {
    return null;
  }
}

/** A copy a send carries: its slot, the key it is bound to, and its digest as the holder's log names it. */
export interface CarriedCopy {
  readonly slot: string;
  readonly boundKey: string;
  readonly copySha256: string;
}

export class WalletCore {
  /** The tail of this wallet's one send at a time (TM-29x, ADR-0048 §2): in memory, so it ends with the run. */
  private sending: Promise<void> = Promise.resolve();

  constructor(
    readonly vault: Vault,
    readonly root: HardwareRoot,
    readonly keys: KeyRegistry,
    readonly relationships: Relationships,
    readonly records: Records,
    readonly trust: TrustStore,
    readonly log: PresentationLog,
    readonly copy: Copy,
    readonly random: Random,
    readonly now: Clock,
    readonly batchSize: number,
    readonly pinnedPublishers: readonly string[],
    private readonly transport: Transport | null,
    readonly authorizationRedirectUri: string | null = null,
  ) {}

  /** Every identifier the wallet holds, in each encoding a request could carry it in. */
  async identifiers(): Promise<Identifiers> {
    const all = new Set<string>();
    const root = this.root.publicKey();
    for (const s of [bytesToBase64Url(root), bytesToBase64(root), bytesToHex(root), bytesToBase64Url(root.slice(1, 33)), bytesToBase64Url(root.slice(33))]) all.add(s);
    for (const k of await this.keys.list()) for (const s of keyEncodings(k.keyId, k.publicKey)) all.add(s);
    for (const r of await this.relationships.list()) {
      all.add(r.mailbox);
      if (r.theirDid !== null) all.add(r.theirDid);
    }
    return { all: [...all] };
  }

  /** What one request may carry: these keys, and this relationship's own identifiers. */
  async allowed(keyIds: readonly string[], relationship: Relationship | null = null): Promise<readonly string[]> {
    const out: string[] = [];
    for (const id of keyIds) {
      const k = await this.keys.named(id);
      if (k !== null) out.push(...keyEncodings(k.keyId, k.publicKey));
    }
    if (relationship?.theirDid) out.push(relationship.theirDid);
    return out;
  }

  /**
   * Run `step` alone: after the step before it, whatever that one's outcome, and before the next. One chain per wallet,
   * held in memory with no timer, so a crash takes it with the run and nothing is ever left held (ADR-0048 §2).
   */
  oneAtATime<T>(step: () => Promise<T>): Promise<T> {
    const run = this.sending.then(step);
    this.sending = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * At `onSending`, one send at a time: the copies a send carries become `to`'s (TM-29x, ADR-0048 §2). Each is read
   * again, and the send is refused before the transport has it (`NOT_ANSWERABLE`) when one is gone, is bound to another
   * key, or was shown to anyone but `to` (by its mark, or by the holder's own log), or to anyone at all when `mayBeTos`
   * is false: an unsigned request gets fresh copies only. A copy the log names and its mark does not (an app stopped
   * between the two writes, or an import into a device that already held the copy) is first marked as the log says, so
   * the next opening chooses another. Then the log lines are written, and only then the copies marked. Both come before
   * the transport has the request, so a stop between them sends nothing; the log comes first so that a send the log's
   * own check refuses marks nothing. Held for these few writes alone, never across the transport.
   */
  claimCopies(to: string, copies: readonly CarriedCopy[], lines: readonly PresentationLogEntry[], mayBeTos: boolean): Promise<void> {
    return this.oneAtATime(async () => {
      const named = new Map<string, string>();
      for (const e of await this.log.list()) {
        if (e.kind === "presentation") for (const c of e.credentials) if (!named.has(c.copySha256)) named.set(c.copySha256, e.verifier);
      }
      const taking: HeldEntry[] = [];
      for (const c of copies) {
        const e = await this.records.get(c.slot);
        if (e === null || e.local.boundKey !== c.boundKey) throw new WalletError("NOT_ANSWERABLE", "a copy this answer carries is no longer held");
        const shown = e.local.assignedVerifier ?? named.get(c.copySha256) ?? null;
        if (shown !== null && (shown !== to || !mayBeTos)) {
          if (e.local.assignedVerifier === null) await this.records.updateLocal(e.slot, { ...e.local, assignedVerifier: shown });
          throw new WalletError(
            "NOT_ANSWERABLE",
            shown === to ? "a copy this answer carries was just shown to this party by another answer, and this request was not checked as theirs" : "a copy this answer carries was just shown to someone else",
          );
        }
        taking.push(e);
      }
      if (lines.length > 0) await this.log.append(...lines);
      for (const e of taking) await this.records.updateLocal(e.slot, { ...e.local, assignedVerifier: to });
    });
  }

  /** `onSending`: run once the guard has passed, just before the transport has the request (TM-29w, ADR-0047 §8). */
  async send(req: HttpRequest, allow: readonly string[], onSending?: () => Promise<void>): Promise<JsonResponse> {
    const res = await guardedSend(this.transport, req, await this.identifiers(), allow, onSending);
    return jsonResponse(res.status, res.text, typeof res.retryAfter === "string" ? res.retryAfter : undefined);
  }

  /** The same guarded way out, for an answer that is not JSON (a request object is a JWT). */
  async sendText(req: HttpRequest, allow: readonly string[] = []): Promise<{ readonly status: number; readonly text: string }> {
    const res = await guardedSend(this.transport, req, await this.identifiers(), allow);
    return { status: res.status, text: res.text };
  }

  getJson(url: string, allow: readonly string[] = []): Promise<JsonResponse> {
    return this.send({ url, method: "GET", headers: { accept: "application/json" }, body: null }, allow);
  }

  postForm(
    url: string,
    fields: Readonly<Record<string, string>>,
    allow: readonly string[] = [],
    headers: Readonly<Record<string, string>> = {},
    onSending?: () => Promise<void>,
  ): Promise<JsonResponse> {
    return this.send(
      { url, method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams({ ...fields }).toString() },
      allow,
      onSending,
    );
  }

  postJson(url: string, body: unknown, allow: readonly string[] = [], headers: Readonly<Record<string, string>> = {}): Promise<JsonResponse> {
    return this.send({ url, method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) }, allow);
  }
}

/** A key as it could appear on the wire: its id, the bare body of its `did:kash` and of its `did:key`, whichever it is
 *  kept under, its JWK `x` (and, for P-256, `y` and the uncompressed point), its base64 and its hex. */
export function keyEncodings(keyId: string, publicKeyB64u: string): readonly string[] {
  const key = typedKey(publicKeyB64u);
  const bytes = key.publicKey;
  const out = [keyId, publicKeyB64u, bytesToBase64(bytes), bytesToHex(bytes), deriveDidForKey(key).slice("did:kash:".length), deriveDidKey(key).slice("did:key:z".length)];
  if (key.type === "P-256") {
    const full = decompressP256PublicKey(bytes);
    out.push(bytesToBase64Url(full.slice(1, 33)), bytesToBase64Url(full.slice(33)), bytesToBase64Url(full), bytesToHex(full));
  }
  return out;
}
