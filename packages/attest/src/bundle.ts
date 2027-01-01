/**
 * DSSE audit-bundle — sign + verify a self-contained, independently-verifiable
 * ledger export end to end (the Oreoasis `AuditTrailExport` format).
 *
 * `verifyAuditBundle` checks, offline: (1) the DSSE envelope signature, (2) the
 * full Ed25519 hash-chain (`importAndVerify` → `forensicConsistencyScan`, which
 * THROWS `TamperError` on tamper), and (3) the anchor Merkle root recompute + that
 * it binds this chain's tip. Public-log inclusion/timestamp is delegated to
 * `rekor-cli` / `ots verify`.
 *
 * Ported from Oreoasis `src/delivery/audit-export.ts` (the verify path; the
 * export-side `exportAuditTrail` — which needs a live store — stays venture/hudhud).
 */

import { rethrowIfOutOfRoom } from "@kashscript/identity-core";
import {
  DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE,
  signEnvelope,
  verifyEnvelope,
  type DsseEnvelope,
  type DsseSigner,
} from "./dsse";
import { hexToBytes } from "./chain";
import { bytesHeldToName } from "./check-keys";
import { AttestError } from "./errors";
import {
  InMemoryDidRegistry,
  forensicConsistencyScan,
  type ForensicScanReport,
  type LedgerBlockRecord,
} from "./ledger";
import { computeAnchorMerkleRoot, type AnchorRecord } from "./witness";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** Format id embedded in every export + DSSE payload — the stable contract. */
export const AUDIT_EXPORT_FORMAT_VERSION = "oreoasis-audit-export/1" as const;

export interface AuditTrailDidEntry {
  readonly did: string;
  /** Raw 32-byte Ed25519 public key, lower-hex (64 chars). */
  readonly publicKeyHex: string;
}

export interface AuditTrailExport {
  readonly sessionId: string;
  /** Signed ledger rows (ORIGINAL signatures + chain hashes — never re-signed). */
  readonly rows: ReadonlyArray<LedgerBlockRecord>;
  /** Every distinct actor DID's public key (+ the host DSSE signer). */
  readonly dids: ReadonlyArray<AuditTrailDidEntry>;
  readonly exportedAtIso: string;
  readonly formatVersion?: string;
  readonly anchor?: AnchorRecord | null;
}

/** Wrap an `AuditTrailExport` in a DSSE envelope signed by the host key. */
export async function signAuditBundle(
  exp: AuditTrailExport,
  signer: DsseSigner,
): Promise<DsseEnvelope> {
  return signEnvelope(exp, DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE, signer);
}

/** Rebuild a fresh DID registry from the export's keys and run the forensic scan
 *  over its rows — the offline chain re-verification. Throws `TamperError` on tamper.
 *  Each row is checked under the key the file lists for its actor; whether a name that
 *  is a key is listed beside that key is {@link verifyAuditBundle}'s check. */
export async function importAndVerify(exp: AuditTrailExport): Promise<ForensicScanReport> {
  const didRegistry = new InMemoryDidRegistry();
  for (const entry of exp.dids) {
    didRegistry.register({
      did: entry.did,
      publicKeyBytes: hexToBytes(entry.publicKeyHex),
      algorithm: "ed25519",
    });
  }
  return forensicConsistencyScan(exp.sessionId, exp.rows, didRegistry);
}

/**
 * Why a bundle whose envelope, chain and anchor may each be consistent is still refused (KS-H1; Indorania's WS-7
 * review, F4). `SIGNER_MISNAMED`: a name that is a key — a `did:kash` or `did:key`, with or without a `#fragment` —
 * listed in the file beside another key, or shown to have been signed under by another key. A name that names no
 * key (a label such as `visa:<hex>`, or a colon name) is read beside the key it is given, as it always was.
 * `PAYLOAD_TYPE_MISMATCH` (KS-B3): the envelope was signed as another kind of record than an audit export. DSSE signs
 * the type with the payload, so that bytes signed as one thing are never read as another. A caller that reads another
 * registered record of this form names its type (`payloadTypes`), and the report's `payloadType` says which it was.
 */
export type AuditBundleFailureReason = "SIGNER_MISNAMED" | "PAYLOAD_TYPE_MISMATCH";

export interface AuditBundleVerifyOptions {
  /**
   * Out-of-band trusted keys (`did` → 64-hex), for the envelope's signature: each overrides the key the file lists
   * for that name. The ledger rows are checked under the file's own keys, each name held by the file's `dids`. A name
   * that is a key is held to that key: given another, it verifies nothing, and if the signature checks under that
   * other key the report says `SIGNER_MISNAMED`.
   */
  readonly trustedKeysByDid?: ReadonlyMap<string, string>;
  /** Require this DID to be among the verified DSSE signers. */
  readonly requireSignerDid?: string;
  /**
   * The envelope types this caller reads, and no other; by default an audit export's own alone. For the registry's other
   * records of the same form: `DSSE_PAYLOAD_TYPES_MODEL_RECEIPT`, Indorania's receipts of a session in its model.
   */
  readonly payloadTypes?: readonly string[];
}

export interface AuditBundleVerifyReport {
  /** The envelope, the chain and the anchor are consistent with one another, no name is misused, and it was signed as a record this caller reads, an audit export by default (`reason` null). */
  readonly ok: boolean;
  /** The type the envelope says it was signed as, which its signature covers. */
  readonly payloadType: string;
  /** Why the bundle is refused when its parts are consistent but a name, or the type it was signed as, is not; null otherwise. A misused name is said first. */
  readonly reason: AuditBundleFailureReason | null;
  /**
   * A key that verified came from inside the file, or no trusted key was supplied:
   * `ok` then means the file is consistent with itself and nothing about who signed
   * it (AU-3, A7-06). False only when trusted keys were supplied and every key that
   * verified is one of them (KS-H1: a key given for one name lifts nothing from
   * another). Naming a `requireSignerDid` lifts nothing — that string is in the file
   * too. The CLI exits 3, INTEGRITY ONLY, on this.
   */
  readonly selfAsserted: boolean;
  readonly dsseOk: boolean;
  readonly dsseVerifiedKeyids: ReadonlyArray<string>;
  readonly requiredSignerVerified: boolean;
  readonly forensic: ForensicScanReport;
  readonly anchorPresent: boolean;
  readonly anchorRootMatches: boolean | null;
  readonly anchorBindsChain: boolean | null;
  readonly anchor: AnchorRecord | null;
}

/** Decode the (unauthenticated) payload just far enough to read `dids`. */
function decodeClaimedExport(envelope: DsseEnvelope): {
  dids?: ReadonlyArray<AuditTrailDidEntry>;
} {
  try {
    const bin = atob(envelope.payload);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes)) as { dids?: ReadonlyArray<AuditTrailDidEntry> };
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return {};
  }
}

/** Verify a signed audit bundle end to end (offline). */
export async function verifyAuditBundle(
  envelope: DsseEnvelope,
  options: AuditBundleVerifyOptions = {},
): Promise<AuditBundleVerifyReport> {
  const claimed = decodeClaimedExport(envelope);
  // Where each keyid's key came from: the caller's trusted keys, or the file. A name that is a key and was offered
  // another is kept aside, so that whether that other key made a signature under it can be asked.
  const given = new Set<string>();
  const offeredAnother = new Map<string, Uint8Array>();
  const resolve = (keyid: string): Uint8Array | null => {
    // audit r1 F3: a malformed hex key (attacker-controlled `publicKeyHex` /
    // trusted-map entry) must make the signature UNVERIFIABLE (→ ok:false), not
    // crash the verifier with an uncaught KashCryptoError. Fail closed to null.
    try {
      const trusted = options.trustedKeysByDid?.get(keyid);
      let bytes: Uint8Array;
      if (trusted !== undefined) bytes = hexToBytes(trusted);
      else {
        const entry = claimed.dids?.find((d) => d.did === keyid);
        if (entry === undefined) return null;
        bytes = hexToBytes(entry.publicKeyHex);
      }
      // A name that is a key verifies only under that key.
      if (!bytesHeldToName(keyid, bytes)) {
        offeredAnother.set(keyid, bytes);
        return null;
      }
      if (trusted !== undefined) given.add(keyid);
      return bytes;
    } catch (err) {
      rethrowIfOutOfRoom(err);
      return null;
    }
  };

  const dsse = await verifyEnvelope(envelope, resolve);
  // The payload must be an export object: anything else is malformed input, said as such
  // (AU-3, A7-04 — never a TypeError out of the chain scan).
  const claimedExport = dsse.payloadJson;
  if (
    typeof claimedExport !== "object" ||
    claimedExport === null ||
    Array.isArray(claimedExport) ||
    !Array.isArray((claimedExport as { rows?: unknown }).rows) ||
    !Array.isArray((claimedExport as { dids?: unknown }).dids)
  ) {
    throw new AttestError("MALFORMED_PAYLOAD", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("the audit bundle's payload is not an audit export (a JSON object with rows and dids)") : "");
  }
  const exp = claimedExport as AuditTrailExport;
  const noneGiven = options.trustedKeysByDid === undefined || options.trustedKeysByDid.size === 0;
  const selfAsserted = noneGiven || dsse.verifiedKeyids.some((k) => !given.has(k));

  // A name that is a key, listed beside another key — the signer's or a row's actor's — or shown to have been
  // signed under by the other key it was offered.
  let reason: AuditBundleFailureReason | null = null;
  for (const entry of exp.dids as ReadonlyArray<unknown>) {
    if (entry === null || typeof entry !== "object") continue; // malformed: the chain scan below refuses it, as before
    const { did, publicKeyHex } = entry as { did?: unknown; publicKeyHex?: unknown };
    if (typeof did !== "string" || typeof publicKeyHex !== "string") continue;
    let bytes: Uint8Array;
    try {
      bytes = hexToBytes(publicKeyHex);
    } catch (err) {
      rethrowIfOutOfRoom(err);
      continue;
    }
    if (!bytesHeldToName(did, bytes)) reason = "SIGNER_MISNAMED";
  }
  if (reason === null && offeredAnother.size > 0) {
    const underAnother = await verifyEnvelope(envelope, (keyid) => offeredAnother.get(keyid) ?? null);
    if (underAnother.ok) reason = "SIGNER_MISNAMED";
  }
  const reads: readonly string[] = options.payloadTypes ?? [DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE];
  if (reason === null && !reads.includes(envelope.payloadType)) reason = "PAYLOAD_TYPE_MISMATCH";
  const requiredSignerVerified =
    options.requireSignerDid === undefined
      ? true
      : dsse.verifiedKeyids.includes(options.requireSignerDid);

  // Chain integrity — throws TamperError on tamper.
  const forensic = await importAndVerify(exp);

  const anchor = exp.anchor ?? null;
  let anchorRootMatches: boolean | null = null;
  let anchorBindsChain: boolean | null = null;
  if (anchor !== null) {
    anchorRootMatches = (await computeAnchorMerkleRoot(anchor.tips)) === anchor.merkleRoot;
    const tail = [...exp.rows].sort((a, b) => a.stepIndex - b.stepIndex).at(-1) ?? null;
    const tip = anchor.tips.find((t) => t.sessionId === exp.sessionId) ?? null;
    anchorBindsChain =
      tail !== null &&
      tip !== null &&
      tip.latestHash === tail.currentTransactionBlockHash &&
      tip.latestStepIndex === tail.stepIndex;
  }

  const ok =
    reason === null &&
    dsse.ok &&
    requiredSignerVerified &&
    forensic.ok &&
    (anchor === null || (anchorRootMatches === true && anchorBindsChain === true));

  return {
    ok,
    payloadType: envelope.payloadType,
    reason,
    selfAsserted,
    dsseOk: dsse.ok,
    dsseVerifiedKeyids: dsse.verifiedKeyids,
    requiredSignerVerified,
    forensic,
    anchorPresent: anchor !== null,
    anchorRootMatches,
    anchorBindsChain,
    anchor,
  };
}
