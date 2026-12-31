// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// Countersign bundles in the shapes WS-7 found (Indorania, packages/ui/test/fixtures/one-key.ts, 2026-12-02), remade from
// attest's own source and identity-core: REAL signatures over generated practice keys, so what the kernel lets through here it
// lets through for anybody. The keys nobody holds are computed from the record and the real signatures on it (p256.ts).
// Every payload is practice; no private key leaves this module.

import {
  deriveDid,
  deriveDidP256,
  ecdsaRawToDer,
  generateKeyPair,
  generateP256KeyPair,
  signEvent,
  signEventWith,
  signP256,
} from "@kashscript/identity-core";
import { sha256Hex } from "../../src/chain";
import {
  COUNTERSIGN_BUNDLE_FORMAT,
  DST_COUNTERSIGN_ACCEPTANCE,
  DST_COUNTERSIGN_REQUEST,
  countersignRequestDigest,
  type CountersignBundle,
  type CountersignRequestBody,
  type SignedCountersignAcceptance,
  type SignedCountersignRequest,
} from "../../src/countersign";
import { pae, signEnvelope, type DsseEnvelope } from "../../src/dsse";
import { bytesToBase64 } from "../../src/ed25519";
import { fromNobody, twinOf } from "./p256";

export const PRACTICE_TYPE = "application/vnd.indorania.practice+json";
export const AT = Math.floor(Date.UTC(2026, 8, 26, 12) / 1000);

/** A key, and the name it signs under here. */
export interface As {
  readonly id: string;
  readonly kind: "ed25519" | "p256";
  readonly keys: { readonly privateKey: Uint8Array; readonly publicKey: Uint8Array };
}

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = "";
  for (; n > 0n; n /= 58n) out = ALPHABET[Number(n % 58n)]! + out;
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}
export const didKeyP256 = (publicKey: Uint8Array): string => `did:key:z${base58(Uint8Array.from([0x80, 0x24, ...publicKey]))}`;

/** An organisation's or a person's Ed25519 key. */
export async function person(): Promise<As> {
  const keys = await generateKeyPair();
  return { id: deriveDid(keys.publicKey), kind: "ed25519", keys };
}
/** A phone's kind of key. */
export async function phone(): Promise<As> {
  const keys = await generateP256KeyPair();
  return { id: deriveDidP256(keys.publicKey), kind: "p256", keys };
}
/** The same key under another name: a place inside its own identifier. */
export const respelled = (a: As, fragment = "c"): As => ({ ...a, id: `${a.id}#${fragment}` });
/** The same key under the other method's name for it. */
export const otherMethod = (a: As): As => ({
  ...a,
  id: a.kind === "p256" ? didKeyP256(a.keys.publicKey) : `did:key:z${base58(Uint8Array.from([0xed, 0x01, ...a.keys.publicKey]))}`,
});

export type Ghost = "twin" | "twin, by its other name" | "nobody";

export interface Spec {
  readonly requester: As;
  readonly signers: readonly As[];
  readonly acceptors: readonly As[];
  /** Names the record carries, as a work record names who did the work (`actors`). */
  readonly names?: readonly string[];
  /** Signatures by keys nobody holds: twins of each P-256 signer's real signature, and one key made of a point and a number. */
  readonly ghosts?: readonly Ghost[];
  /** Put the keys nobody holds before the real signatures. */
  readonly ghostsFirst?: boolean;
  /** An extra acceptance in the name of the first key nobody holds, signed with this key instead (so it cannot verify). */
  readonly acceptanceInAGhostsNameSignedBy?: As;
  /** The requester is the first key nobody holds, and this key signs the request (so it cannot verify). */
  readonly requestInAGhostsNameSignedBy?: As;
  readonly openDays?: number;
}

export interface Made {
  readonly bundle: CountersignBundle;
  readonly requester: string;
  /** Every key that really signed the record, in canonical form. */
  readonly signed: readonly string[];
  /** Every key nobody holds whose signature over the record verifies, in canonical form. */
  readonly ghosts: readonly string[];
  /** The party whose acceptance makes the proof, where there is one. */
  readonly countersigner?: string;
}

const canonicalOf = (id: string): string => (id.startsWith("did:kash:") ? id.split("#")[0]! : id);
function event(header: Record<string, unknown>, body: unknown, a: As, dst: string) {
  return a.kind === "ed25519"
    ? signEvent(header, body, a.keys.privateKey, { dst: dst as never })
    : signEventWith(header, body, { alg: "es256", privateKey: a.keys.privateKey, publicKey: a.keys.publicKey }, { dst: dst as never });
}

export async function bundleOf(w: Spec, countersigner?: As): Promise<Made> {
  const record = { practice: true, note: "Practice record — not a real-world fact.", ...(w.names ? { actors: w.names } : {}) };
  const payload = new TextEncoder().encode(JSON.stringify(record));
  const message = pae(PRACTICE_TYPE, payload);
  const real: { keyid: string; sig: string }[] = [];
  const fake: { keyid: string; sig: string }[] = [];
  const ghosts: string[] = [];
  for (const s of w.signers) {
    if (s.kind === "ed25519") {
      const e: DsseEnvelope = await signEnvelope(record, PRACTICE_TYPE, { keyid: s.id, privateKey: s.keys.privateKey, publicKey: s.keys.publicKey });
      if (e.payload !== bytesToBase64(payload)) throw new Error("the fixture's bytes are not the kernel's");
      real.push(...e.signatures);
      continue;
    }
    const raw = await signP256(message, s.keys.privateKey, s.keys.publicKey);
    real.push({ keyid: s.id, sig: bytesToBase64(ecdsaRawToDer(raw)) });
    for (const g of w.ghosts ?? []) {
      if (g === "nobody") continue;
      const twin = await twinOf(message, raw, s.keys.publicKey);
      fake.push({ keyid: g === "twin" ? deriveDidP256(twin) : didKeyP256(twin), sig: bytesToBase64(ecdsaRawToDer(raw)) });
      if (g === "twin") ghosts.push(deriveDidP256(twin));
    }
  }
  if (w.ghosts?.includes("nobody")) {
    const n = await fromNobody(message, `a point nobody made, ${crypto.randomUUID()}`);
    fake.push({ keyid: deriveDidP256(n.publicKey), sig: bytesToBase64(ecdsaRawToDer(n.raw)) });
    ghosts.push(deriveDidP256(n.publicKey));
  }
  const signatures = w.ghostsFirst ? [...fake, ...real] : [...real, ...fake];

  const digest = await sha256Hex(payload);
  const requesterId = w.requestInAGhostsNameSignedBy !== undefined ? ghosts[0]! : w.requester.id;
  const body: CountersignRequestBody = {
    requestId: `csr_${bytesToHex(crypto.getRandomValues(new Uint8Array(16)))}`,
    requesterDid: requesterId,
    subjectPayloadType: PRACTICE_TYPE,
    subjectDigestSha256: digest,
    statement: "Practice: both sides sign this record.",
    disclosures: [],
    nonceB64: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))),
    issuedAtUnix: AT - 60,
    expiresAtUnix: AT - 60 + (w.openDays ?? 1) * 86_400,
    relationshipContext: "practice",
    withdrawalFeed: null,
  };
  const requestHeader = { type: "countersign-request", version: 1 };
  const requestSigner = w.requestInAGhostsNameSignedBy ?? w.requester;
  const request = { header: requestHeader, body, signature: await event(requestHeader, body, requestSigner, DST_COUNTERSIGN_REQUEST) } as unknown as SignedCountersignRequest;
  const acceptances: SignedCountersignAcceptance[] = [];
  const accept = async (name: string, signer: As): Promise<void> => {
    const header = { type: "countersign-acceptance", version: 1 };
    const accepted = {
      act: "countersign" as const,
      requestId: body.requestId,
      requestDigestSha256: await countersignRequestDigest(request),
      subjectPayloadType: PRACTICE_TYPE,
      subjectDigestSha256: digest,
      countersignerDid: name,
      keyCustody: "subject-generated" as const,
      signedAtUnix: AT,
    };
    acceptances.push({ header, body: accepted, signature: await event(header, accepted, signer, DST_COUNTERSIGN_ACCEPTANCE) } as unknown as SignedCountersignAcceptance);
  };
  for (const a of w.acceptors) await accept(a.id, a);
  if (w.acceptanceInAGhostsNameSignedBy !== undefined) await accept(ghosts[0]!, w.acceptanceInAGhostsNameSignedBy);

  return {
    bundle: { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: { payloadType: PRACTICE_TYPE, payload: bytesToBase64(payload), signatures }, request, acceptances },
    requester: canonicalOf(requesterId),
    signed: [...new Set(w.signers.map((s) => (s.kind === "p256" ? deriveDidP256(s.keys.publicKey) : deriveDid(s.keys.publicKey))))],
    ghosts,
    ...(countersigner ? { countersigner: canonicalOf(countersigner.id) } : {}),
  };
}

const bytesToHex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

/** Made once in a file: the arithmetic is slow in plain BigInt, and no test changes a bundle. */
export function once<T>(make: () => Promise<T>): () => Promise<T> {
  let it: Promise<T> | undefined;
  return () => (it ??= make());
}

/** Records that fewer than two holders signed, made to look signed by two (WS-7). Never countersigned, on this kernel. */
export const REFUSED = {
  "one key on the record, and the other key its one signature fits, asked for by a third": once(async () => {
    const s = await phone();
    const r = await person();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["twin"] });
  }),
  "the same, the key nobody holds written first": once(async () => {
    const s = await phone();
    const r = await person();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["twin"], ghostsFirst: true });
  }),
  "the same, and the key nobody holds is named by the other method": once(async () => {
    const s = await phone();
    const r = await person();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["twin, by its other name"] });
  }),
  "one key on the record, and a key nobody holds with a signature of its own, asked for by a third": once(async () => {
    const s = await person();
    const r = await person();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["nobody"] });
  }),
  "one phone on the record, and a key nobody holds with a signature of its own, asked for by a third": once(async () => {
    const s = await phone();
    const r = await person();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["nobody"] });
  }),
  "one key on the record and every key its signature can be made to fit, asked for by another phone": once(async () => {
    const s = await phone();
    const r = await phone();
    return bundleOf({ requester: r, signers: [s], acceptors: [s], ghosts: ["twin", "twin, by its other name", "nobody"] });
  }),
} as const;

/** Bundles that fail for another reason already, where a field of the report still must not name a key nobody holds. */
export const FIELDS = {
  "an honest record, and an acceptance in the name of a key nobody holds, which cannot verify": once(async () => {
    const a = await person();
    const b = await phone();
    return bundleOf({ requester: a, signers: [a, b], acceptors: [b], ghosts: ["twin"], acceptanceInAGhostsNameSignedBy: b }, b);
  }),
  "a request in the name of a key nobody holds, which cannot verify": once(async () => {
    const s = await phone();
    return bundleOf({ requester: s, signers: [s], acceptors: [s], ghosts: ["twin"], requestInAGhostsNameSignedBy: s });
  }),
} as const;

/** Records two holders really signed, in shapes a rule that is too eager would refuse. Each counts as it did. */
export const HONEST = {
  "two keys, and the other side's acceptance": async () => {
    const a = await person();
    const b = await person();
    return bundleOf({ requester: a, signers: [a, b], acceptors: [b] }, b);
  },
  "an organisation asks and does not sign: the two who signed are the proof": async () => {
    const r = await person();
    const a = await person();
    const b = await person();
    return bundleOf({ requester: r, signers: [a, b], acceptors: [b] }, b);
  },
  "the asker's own acceptance is listed first, and the other side's after it": async () => {
    const a = await person();
    const b = await person();
    return bundleOf({ requester: a, signers: [a, b], acceptors: [a, b] }, b);
  },
  "two phones: one asks, the other accepts": async () => {
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: a, signers: [a, b], acceptors: [b] }, b);
  },
  "an organisation asks about a phone's work, which names the phone, and another phone accepts": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [a, b], acceptors: [b], names: [a.id] }, b);
  },
  "the same, and the record names a place inside the phone's own identifier": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [a, b], acceptors: [b], names: [`${a.id}#phone`] }, b);
  },
  "the same, and the record names the phone by the other method": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [a, b], acceptors: [b], names: [didKeyP256(a.keys.publicKey)] }, b);
  },
  "the same, and the phone signs under a place inside its identifier": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [respelled(a), b], acceptors: [b], names: [a.id] }, b);
  },
  "an organisation asks, and two phones accept": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [a, b], acceptors: [a, b] }, a);
  },
  "three sign: the asker, a phone that accepts, and a phone the record names": async () => {
    const r = await person();
    const a = await phone();
    const b = await phone();
    return bundleOf({ requester: r, signers: [r, a, b], acceptors: [b], names: [a.id] }, b);
  },
} as const;
