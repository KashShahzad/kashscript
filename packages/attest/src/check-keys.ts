/**
 * One check's keys (KS-H1). INTERNAL: not in the package's `exports` map; the attestation record's check and the
 * holder's note on a bare envelope use it.
 *
 * A check that takes the caller's resolver asks it once for each keyid it answers, and reads that key once: its
 * type, then its bytes, copied. It keeps the key that key's `did:kash` names — Ed25519 when the type says so, P-256
 * otherwise, as `verifyBytes` reads a key — and checks every signature with that key. So what the check then counts or
 * compares by name is the very key each signature was checked with, whatever the resolver does when asked again or
 * the key when read again. A key that names none verifies nothing.
 */
import { compressP256PublicKey, deriveDid, deriveDidP256 } from "@kashscript/identity-core";
import { typedKey, type KashPublicKey, type VerifyKey } from "./signing";

/** A key as one check holds it: the key its `did:kash` names, and that `did:kash`. */
export interface NamedKey {
  readonly key: KashPublicKey;
  readonly did: string;
}

/** The key a resolver's answer names, its type and its bytes each read once; null when it names none. */
export function namedKey(answer: VerifyKey): NamedKey | null {
  const k = typedKey(answer);
  const type = k.type;
  const read: unknown = k.publicKey;
  try {
    if (!(read instanceof Uint8Array)) return null;
    const bytes = Uint8Array.from(read);
    if (type === "Ed25519") return { key: { type, publicKey: bytes }, did: deriveDid(bytes) };
    const publicKey = compressP256PublicKey(bytes);
    return { key: { type: "P-256", publicKey }, did: deriveDidP256(publicKey) };
  } catch {
    return null;
  }
}

/**
 * A resolver asked once for each keyid it answers: every later ask gets that answer. An ask that throws is not kept,
 * so the next one asks again, as it always did; a signature verifies only under a keyid that answered.
 */
export function askedOnce<T>(resolve: (keyid: string) => T): (keyid: string) => T {
  const answers = new Map<string, T>();
  return (keyid) => {
    if (answers.has(keyid)) return answers.get(keyid) as T;
    const answer = resolve(keyid);
    answers.set(keyid, answer);
    return answer;
  };
}
