// ============================================================================
// A manifest, signed by its publisher (OS-4; OS-11 adds the trusted list, R3).
// A DSSE envelope over the manifest's canonical bytes, under its registered
// payload type, signed by the key the manifest's `publisher` names (a
// self-certifying did:kash or did:key).
//
// "Signed by the publisher it names" is true of any stranger's manifest, so
// it proves nothing by itself (the workspace plan's R3): the publishers a
// host or a renderer trusts are ITS OWN list, carried in its release, and a
// validly signed manifest of a publisher off the list is refused. A host may
// keep a practice publisher whose key is public on purpose: it stands behind
// nothing real, and a production host refuses it.
// ============================================================================

import { type DsseEnvelope, signEnvelope, verifyEnvelope } from "@kashscript/attest/dsse";
import { rethrowIfOutOfRoom } from "@kashscript/attest/errors";
import { resolveVerificationKey } from "@kashscript/attest/signing";

import { type Language, MANIFEST_PAYLOAD_TYPE, type Manifest, type Words, type WordsDoc, type ManifestFormat } from "./format.ts";
import { heldInForce, type InForce } from "./floor.ts";
import { lintManifest } from "./lints.ts";
import { readManifest } from "./read.ts";
import { checkWordsHashes, wordsTableOf } from "./words.ts";

export interface ManifestSigner {
  readonly keyid: string;
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/** Sign a manifest as its publisher. Its `publisher` must be the signing key's did. */
export async function signManifest(m: Manifest, signer: ManifestSigner): Promise<DsseEnvelope> {
  if (m.publisher !== signer.keyid) throw new Error("A manifest is signed by the key its publisher names.");
  return signEnvelope(m, MANIFEST_PAYLOAD_TYPE, signer, { canonical: true });
}

export type ManifestCheck = { readonly ok: true; readonly manifest: Manifest; readonly words: Words } | { readonly ok: false; readonly problems: readonly string[] };

export interface SignedManifestInput {
  /** The manifests it requires. */
  readonly others?: readonly Manifest[];
  readonly othersWords?: Words;
  /** Its words documents, one per language, whose hashes it carries. */
  readonly words: Readonly<Record<Language, WordsDoc>>;
  /** The publishers this release trusts (R3). A signature by any other key — however valid — is refused. */
  readonly trusted: readonly string[];
  /** The acts in force for whoever checks (R3, R8): their pinned classes and confirms, `NONE_IN_FORCE` when none. */
  readonly inForce: InForce;
  /** The formats the caller takes: the first alone where it does not say (`readManifest`). */
  readonly formats?: readonly ManifestFormat[];
}

/**
 * Check a manifest that arrived from outside: its envelope, signed once by the key its `publisher` names; that
 * publisher on the trusted list; its shape; its words, held by the hashes the signature covers; every lint.
 *
 * A runtime that judged nothing says nothing of the manifest: identity-core's `ALG_UNAVAILABLE`, where it cannot run the
 * publisher's algorithm, and its own out-of-memory error come through as themselves (KS-B3).
 */
export async function checkSignedManifest(envelope: DsseEnvelope, input: SignedManifestInput): Promise<ManifestCheck> {
  // The acts in force held to their shape before anything is read (OS-11t; §7.3): one TypeError for a missing table or a malformed one.
  heldInForce(input.inForce);
  if (envelope.payloadType !== MANIFEST_PAYLOAD_TYPE || envelope.signatures.length !== 1) return { ok: false, problems: ["a manifest is one envelope of its own type, signed once"] };
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(envelope.payload), (c) => c.charCodeAt(0))));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return { ok: false, problems: ["the envelope does not hold JSON"] };
  }
  const read = readManifest(value, input.formats);
  if (!read.ok) return read;
  const keyid = envelope.signatures[0]!.keyid;
  if (read.manifest.publisher !== keyid || resolveVerificationKey(keyid) === null) return { ok: false, problems: ["a manifest is signed by the self-certifying key its publisher names"] };
  if (!input.trusted.includes(keyid)) return { ok: false, problems: [`its publisher is not one this release trusts: a valid signature by a stranger's key is still a stranger's manifest (R3)`] };
  const verdict = await verifyEnvelope(envelope, (k) => resolveVerificationKey(k));
  if (!verdict.ok || !verdict.verifiedKeyids.includes(keyid)) return { ok: false, problems: ["the publisher's signature does not verify"] };
  const hashProblems = await checkWordsHashes(read.manifest, input.words);
  if (hashProblems.length > 0) return { ok: false, problems: hashProblems };
  const table = wordsTableOf(input.words);
  if (!table.ok) return table;
  const lints = lintManifest(read.manifest, { others: input.others, words: table.words, othersWords: input.othersWords, inForce: input.inForce });
  return lints.length > 0 ? { ok: false, problems: lints } : { ok: true, manifest: read.manifest, words: table.words };
}
