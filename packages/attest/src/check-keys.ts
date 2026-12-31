/**
 * One check's keys (KS-H1). INTERNAL: not in the package's `exports` map; the attestation record's check and the
 * holder's note on a bare envelope use it.
 *
 * A check that takes the caller's resolver asks it once for each keyid it answers, and reads that key once: its
 * type, then its bytes, copied. It keeps the key that key's `did:kash` names — Ed25519 when the type says so, P-256
 * otherwise, as `verifyBytes` reads a key — and checks every signature with that key. So what the check then counts or
 * compares by name is the very key each signature was checked with, whatever the resolver does when asked again or
 * the key when read again. A key that names none verifies nothing, and nor does a keyid that names a key answered with
 * another ({@link heldToItsName}).
 */
import { compressP256PublicKey, deriveDid, deriveDidP256, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import type { KeyResolver } from "./holder/keys";
import { canonicalSignerOf, resolveVerificationKey, typedKey, type KashPublicKey, type VerifyKey } from "./signing";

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
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}

/**
 * Characters a reader does not see, or sees as a space: whitespace (a no-break space too), zero-width characters and
 * joiners, direction marks and overrides, variation selectors, the byte-order mark, the soft hyphen.
 */
const UNSEEN = /[\s\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/gu;
/** Letters of other scripts drawn like the Latin letters of `did:kash:` and `did:key:`. */
const DRAWN_LIKE: Readonly<Record<string, string>> = {
  "\u0430": "a", "\u0251": "a", "\u0501": "d", "\u0435": "e", "\u04bb": "h", "\u0456": "i", "\u0131": "i", "\u03b9": "i",
  "\u043a": "k", "\u03ba": "k", "\u0455": "s", "\u0443": "y", "\u03b3": "y",
};
/** A name in a did's shape that names no key, which the founder's ruling keeps as it was: a word, or colon names, in plain ASCII. */
const DID_SHAPED_LABEL = /^did:(?:kash|key):[A-Za-z0-9._:%-]+(?:#[A-Za-z0-9._:%-]*)?$/;

/** What a keyid is, as a name: a key; a label; or written as a did:kash or did:key that it is not. */
export type NameStanding =
  | { readonly names: "a-key"; readonly did: string; readonly key: KashPublicKey }
  | { readonly names: "no-key" }
  | { readonly names: "a-key-it-is-not" };

/**
 * A `did:kash` or `did:key` keyid, with or without a `#fragment`, names a key. Any other keyid names none, unless it is
 * written to be read as one: without the characters nobody sees, in lower case, with other scripts' look-alike letters
 * read as Latin, it begins `did:kash:` or `did:key:`, and it is not a plain-ASCII name in a did's shape (a word, colon
 * names such as `did:kash:oreoasis:kernel:host`). A path or a query (`/`, `?`) after a key's name is such a name too.
 */
export function standingOf(keyid: string): NameStanding {
  if (typeof keyid !== "string") return { names: "no-key" };
  const key = resolveVerificationKey(keyid);
  const did = canonicalSignerOf(keyid);
  if (key !== null && did !== null) return { names: "a-key", did, key };
  const read = [...keyid.normalize("NFKC").replace(UNSEEN, "").toLowerCase().slice(0, 16)].map((c) => DRAWN_LIKE[c] ?? c).join("");
  if (!read.startsWith("did:kash:") && !read.startsWith("did:key:")) return { names: "no-key" };
  return DID_SHAPED_LABEL.test(keyid) ? { names: "no-key" } : { names: "a-key-it-is-not" };
}

/**
 * A keyid that names a key is held to that key (KS-H1; Indorania's WS-7 review, F4). A `did:kash` or `did:key`
 * keyid, with or without a `#fragment`, IS a key: answered with any other key, it is answered with nothing, so no
 * signature verifies under it; and so is a keyid written to be read as one that it is not ({@link standingOf}). A
 * keyid that names no key — a `did:web`, a label such as `visa:<hex>`, a colon name — is the caller's to answer, as it
 * always was.
 */
export function heldToItsName(keyid: string, named: NamedKey | null): NamedKey | null {
  const s = standingOf(keyid);
  if (s.names === "no-key") return named;
  if (s.names === "a-key-it-is-not") return null;
  return named !== null && named.did === s.did ? named : null;
}

/**
 * Whether these bytes, read as the type of key the keyid names, are that very key; true for a keyid that names no key,
 * false for one written as a key that it is not. For a file that lists a name beside a key (`dids[].publicKeyHex`),
 * where the bytes come without a type of their own.
 */
export function bytesHeldToName(keyid: string, bytes: Uint8Array): boolean {
  const s = standingOf(keyid);
  if (s.names === "no-key") return true;
  if (s.names === "a-key-it-is-not") return false;
  return heldToItsName(keyid, namedKey({ type: s.key.type, publicKey: bytes })) !== null;
}

/** A holder's resolver held to {@link heldToItsName}: an answer that gives a keyid a key it does not name is no answer. */
export function heldResolver(resolve: KeyResolver): KeyResolver {
  return (keyid) => {
    const r = resolve(keyid);
    if (r === null) return null;
    return heldToItsName(keyid, namedKey({ type: r.type, publicKey: r.publicKey })) === null ? null : r;
  };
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
