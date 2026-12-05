// Audit exports (`oreoasis-audit-export/1`) for tests, made from generated practice keys: rows chained from genesis, each
// signed by its own key, and the export signed as a DSSE envelope. Every payload is practice; no private key leaves this
// module.

import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { signAuditBundle, AUDIT_EXPORT_FORMAT_VERSION, type AuditTrailExport } from "../../src/bundle";
import { bytesToHex, chainBlockHash, GENESIS_PREV_HASH } from "../../src/chain";
import type { DsseEnvelope } from "../../src/dsse";
import { signLedgerBlock, type LedgerBlockRecord } from "../../src/ledger";

/** A practice key: its pair, its own did:kash and its public key in hex. */
export interface Key {
  readonly kp: KashKeyPair;
  readonly did: string;
  readonly hex: string;
}

export async function key(): Promise<Key> {
  const kp = await generateKeyPair();
  return { kp, did: deriveDid(kp.publicKey), hex: bytesToHex(kp.publicKey) };
}

export const SESSION = "practice-audit-1";

/** Rows, each signed by `by` and written under `actor`, chained from genesis. */
export async function rowsOf(steps: ReadonlyArray<{ readonly actor: string; readonly by: Key }>): Promise<LedgerBlockRecord[]> {
  const rows: LedgerBlockRecord[] = [];
  let prev = GENESIS_PREV_HASH;
  for (let i = 0; i < steps.length; i++) {
    const { actor, by } = steps[i]!;
    const payloadMutation: Record<string, unknown> = { line: `Practice step ${i + 1}` };
    const signature = await signLedgerBlock({ sessionId: SESSION, stepIndex: i, actorDid: actor, previousBlockHash: prev, payloadMutation }, by.kp.privateKey);
    const current = await chainBlockHash({ sessionId: SESSION, stepIndex: i, actorDid: actor, payloadMutation, signature }, prev);
    rows.push({ sessionId: SESSION, stepIndex: i, previousBlockHash: prev, currentTransactionBlockHash: current, actorDid: actor, payloadMutation, signature, emittedAt: "2026-12-05T12:00:00.000Z", localId: i + 1 });
    prev = current;
  }
  return rows;
}

export interface RecordShape {
  /** The keyid the envelope's one signature is written under. */
  readonly name: string;
  /** The key that signs the envelope. */
  readonly by: Key;
  /** The ledger rows; by default two, by `by` under `name`. */
  readonly steps?: ReadonlyArray<{ readonly actor: string; readonly by: Key }>;
  /** The file's `dids`; by default each distinct name beside the key that signed under it. */
  readonly listed?: ReadonlyArray<readonly [string, string]>;
}

/** A signed audit export in the shape given. */
export async function recordAs(shape: RecordShape): Promise<DsseEnvelope> {
  const steps = shape.steps ?? [{ actor: shape.name, by: shape.by }, { actor: shape.name, by: shape.by }];
  const listed = shape.listed ?? (() => {
    const seen = new Map<string, string>([[shape.name, shape.by.hex]]);
    for (const s of steps) if (!seen.has(s.actor)) seen.set(s.actor, s.by.hex);
    return [...seen.entries()];
  })();
  const exp: AuditTrailExport & { readonly posture: { readonly simulated: true } } = {
    sessionId: SESSION,
    rows: await rowsOf(steps),
    dids: listed.map(([did, publicKeyHex]) => ({ did, publicKeyHex })),
    exportedAtIso: "2026-12-05T12:00:00.000Z",
    formatVersion: AUDIT_EXPORT_FORMAT_VERSION,
    posture: { simulated: true },
  };
  return signAuditBundle(exp, { keyid: shape.name, privateKey: shape.by.kp.privateKey, publicKey: shape.by.kp.publicKey });
}
