/**
 * Which of a record's signers somebody is shown to hold (KS-H1). INTERNAL: not in the package's `exports` map; the
 * countersign verifier and the holder's note on a bare envelope use it.
 *
 * A P-256 (ECDSA) signature does not by itself show which key made it, so a key whose signature over a record verifies
 * is counted as a signer only when somebody is shown to hold it:
 *   • an Ed25519 key: its signature covers its key, and identity-core refuses the keys for which that would not hold;
 *   • a key that signed something naming it: the request that names it as the requester, or an acceptance that names it
 *     as the countersigner, whose own signature verifies under it;
 *   • a key the record's own bytes name: the base58 body of its `did:kash` occurs in them (for a P-256 key, the only
 *     kind this way is needed for, its `did:key` spelling carries the same body).
 * Bytes that name a key were signed with that key in mind, so each way shows that the key was in somebody's hand.
 */
import { resolveDidKey } from "./signing";

const DID_KASH = "did:kash:";

/** What can show, beside a key's own type, that somebody holds it. */
export interface HeldEvidence {
  /** The record's own bytes: the subject's payload. */
  readonly payload: Uint8Array;
  /** The canonical `did:kash` of each key that signed something naming it (the request, an acceptance), its own signature verified. */
  readonly signedTheirName: ReadonlySet<string>;
}

/** The keys, of those given in canonical `did:kash` form, that somebody is shown to hold, in the order given. */
export function heldSigners(keys: readonly string[], evidence: HeldEvidence): string[] {
  let text: string | undefined;
  const named = (key: string): boolean => {
    if (!key.startsWith(DID_KASH) || key.length === DID_KASH.length) return false;
    // Decoding keeps every ASCII byte as it is, so this is a search of the bytes themselves.
    text ??= new TextDecoder().decode(evidence.payload);
    return text.includes(key.slice(DID_KASH.length));
  };
  return keys.filter((key) => resolveDidKey(key)?.type === "Ed25519" || evidence.signedTheirName.has(key) || named(key));
}
