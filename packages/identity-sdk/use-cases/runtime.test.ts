/**
 * What this runtime cannot do is said of the runtime (KS-B3). A link of a rotation, a claim of a recovery, a stored
 * identity or a passkey's answer that is read in a moment without memory was not judged: a good one is never answered as
 * a bad one, a person's stored identity is never called corrupt for it, and no second passkey is made because the first
 * could not be looked for. And a stranger's key is read only as far as a key can be long.
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { encodeBase58, encodeBase64Url, KashCryptoError, type SignedKashEvent } from "@kashscript/identity-core";
import { Signer } from "@kashscript/identity-core/signer";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { digitsDecoded } from "../../attest/test/helpers/digits";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { untrueOf } from "../../attest/test/helpers/no-room";
import { KashSdkError } from "../src/errors";
import { keyOf } from "../src/key-text";
import { KashAuthProvider, useKashAuthContext } from "../src/provider";
import { advisorAttestRecovery, advisorRefFromSigner, type AdvisorRef, buildRecoveryClaim, setRecoveryQuorum, verifyRecovery } from "../src/recovery";
import { checkCredential, InMemoryRevocationRegistry, signRevocation, verifyRevocation } from "../src/revocation";
import { KASH_ROTATION_DST, type KeyRotationEnvelope, signKeyRotation, verifyKeyRotation, verifyRotationChain } from "../src/rotation";
import { readStoredIdentity, writeStoredIdentity } from "../src/storage";
import { HeadlessIdentityStorage } from "../src/storage-adapter";
import type { KashAuthContextValue, KashIdentity } from "../src/types";
import { createPasskey, discoverExistingCredential, verifyClientData } from "../src/webauthn";

const SRC = join(import.meta.dir, "..", "src");
const ORIGIN = "https://shop.example";
const OUT = () => new RangeError("Out of memory");

/** The error a call ends in, by its class, its code and its words. */
async function refusalOf(call: () => unknown): Promise<string> {
  try {
    return `answered ${JSON.stringify(await call())}`;
  } catch (e) {
    return e instanceof KashSdkError || e instanceof KashCryptoError ? `${e.name} ${e.code}: ${e.message}` : String(e);
  }
}

/** A person's genesis key, and two rotations of it. */
async function rotated() {
  const [a, b, c] = [await Signer.generate(), await Signer.generate(), await Signer.generate()];
  return { genesis: a.publicKey, chain: [await signKeyRotation(a, b.publicKey, 0), await signKeyRotation(b, c.publicKey, 1)], a };
}

/** A recovery two of three advisors attested to; `named` is how the person wrote the first one's key. */
async function recovery(named: (ref: AdvisorRef) => AdvisorRef = (r) => r) {
  const [person, next, ...advisors] = [await Signer.generate(), await Signer.generate(), await Signer.generate(), await Signer.generate(), await Signer.generate()];
  const [first, ...others] = advisors.map(advisorRefFromSigner);
  const quorumEnvelope = await setRecoveryQuorum(person!, [named(first!), ...others], 2);
  const claim = buildRecoveryClaim(person!.did, next!.publicKey, "at://quorum");
  const attestations = [await advisorAttestRecovery(advisors[0]!, claim), await advisorAttestRecovery(advisors[1]!, claim)];
  return { did: first!.did, opts: { quorumEnvelope, userOriginalPublicKey: person!.publicKey, claim, attestations } };
}

/** What a browser wrote about a passkey's ceremony. */
const clientData = (challenge: Uint8Array): Uint8Array =>
  new Uint8Array(Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: Buffer.from(challenge).toString("base64url"), origin: ORIGIN }), "utf8"));

/* A page to stand in: its storage, and its passkeys, which answer as the test says. */
const page = {
  stored: new Map<string, string>(),
  made: 0,
  get: (): unknown => { throw new DOMException("no credential", "NotAllowedError"); },
};
const before = { window: Object.getOwnPropertyDescriptor(globalThis, "window"), navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator") };

beforeEach(() => {
  page.stored.clear();
  page.made = 0;
  page.get = () => { throw new DOMException("no credential", "NotAllowedError"); };
  const credentials = {
    get: async () => page.get(),
    create: async () => { page.made++; throw new DOMException("the test makes none", "NotAllowedError"); },
  };
  const navigator = { userAgent: "test", credentials };
  Object.defineProperty(globalThis, "navigator", { value: navigator, configurable: true, writable: true });
  Object.defineProperty(globalThis, "window", {
    value: {
      navigator,
      PublicKeyCredential: class {},
      location: { origin: ORIGIN, hostname: "shop.example" },
      localStorage: { getItem: (k: string) => page.stored.get(k) ?? null, setItem: (k: string, v: string) => void page.stored.set(k, v), removeItem: (k: string) => void page.stored.delete(k) },
    },
    configurable: true,
    writable: true,
  });
});
afterEach(() => {
  for (const name of ["window", "navigator"] as const) {
    if (before[name] === undefined) Reflect.deleteProperty(globalThis, name);
    else Object.defineProperty(globalThis, name, before[name]);
  }
});

/** The calls a page is given by the provider, before the page has read what is stored. */
function provided(): KashAuthContextValue {
  let value: KashAuthContextValue | null = null;
  const Take = () => {
    value = useKashAuthContext();
    return null;
  };
  renderToStaticMarkup(createElement(KashAuthProvider, null, createElement(Take)));
  return value!;
}

async function somebody(): Promise<KashIdentity> {
  const s = await Signer.generate();
  return { did: s.did as KashIdentity["did"], publicKey: s.publicKey, credentialId: Uint8Array.of(1, 2, 3) };
}

describe("a moment without memory", () => {
  test("says nothing of a rotation, a recovery or a revocation", async () => {
    const { genesis, chain } = await rotated();
    const { opts } = await recovery();
    const issuer = await Signer.generate();
    const header = { did: issuer.did, lexicon: "kash.civic.permit@1.0.0", iat: "2026-12-26T00:00:00Z" };
    const credential = { header, body: { zone: "F-7" }, signature: await issuer.sign(header, { zone: "F-7" }) } as SignedKashEvent;
    const revocation = await signRevocation(issuer, "zPermit", "lapsed" as never);
    expect(
      await untrueOf({
        verifyKeyRotation: () => verifyKeyRotation(chain[0]!, genesis),
        verifyRotationChain: () => verifyRotationChain(genesis, chain),
        verifyRecovery: () => verifyRecovery(opts),
        verifyRevocation: () => verifyRevocation(revocation, issuer.publicKey),
        checkCredential: () => checkCredential({ credential, credentialId: "zPermit", issuerPublicKey: issuer.publicKey, registry: new InMemoryRevocationRegistry() }),
      }),
    ).toEqual({});
  }, 120_000);

  test("does not call a person's stored identity corrupt, nor a passkey's answer another ceremony's", async () => {
    writeStoredIdentity(await somebody());
    const challenge = Uint8Array.from({ length: 32 }, (_, i) => i);
    const bytes = clientData(challenge);
    expect(
      await untrueOf({
        readStoredIdentity,
        writeStoredIdentity: () => writeStoredIdentity({ did: "did:kash:x" as KashIdentity["did"], publicKey: Uint8Array.of(1), credentialId: Uint8Array.of(2) }),
        verifyClientData: () => verifyClientData(bytes, { expectedType: "webauthn.get", expectedChallenge: challenge, expectedOrigin: ORIGIN }),
      }),
    ).toEqual({});
  });

  test("in the browser's own part of a ceremony is no answer of the authenticator's", async () => {
    page.get = () => { throw OUT(); };
    await expect(discoverExistingCredential({})).rejects.toThrow(OUT());
    const { create } = navigator.credentials;
    navigator.credentials.create = async () => { throw OUT(); };
    await expect(createPasskey({ challenge: new Uint8Array(32), userId: new Uint8Array(32), userName: "a", userDisplayName: "A" })).rejects.toThrow(OUT());
    navigator.credentials.create = create;
  });

  test("makes no second passkey because the first could not be looked for", async () => {
    page.get = () => { throw OUT(); };
    await expect(provided().detectExistingCredential()).rejects.toThrow(OUT());
    await expect(provided().register({ handle: "ayesha" })).rejects.toThrow(OUT());
    expect(page.made).toBe(0);
    // A person who closes the question is still taken to have none.
    page.get = () => { throw new DOMException("closed", "NotAllowedError"); };
    expect(await provided().detectExistingCredential()).toBeNull();
    expect(await refusalOf(() => provided().register({ handle: "ayesha" }))).toStartWith("KashSdkError WEBAUTHN_CANCELLED");
    expect(page.made).toBe(1);
  });

  test("does not let a new identity be written over the stored one, which could not be read at first", async () => {
    const mine = await somebody();
    writeStoredIdentity(mine);
    // As after a page that could not read it: the provider holds none.
    expect(await refusalOf(() => provided().register({ handle: "ayesha" }))).toBe(`KashSdkError ALREADY_REGISTERED: An identity (${mine.did}) is already registered. Call resetStorage() first.`);
    expect([page.made, readStoredIdentity()?.did]).toEqual([0, mine.did]);
    // One that is no identity at all still stands in nobody's way.
    page.stored.set([...page.stored.keys()][0]!, "{");
    expect(await refusalOf(() => provided().register({ handle: "ayesha" }))).toStartWith("KashSdkError WEBAUTHN_CANCELLED");
  });
});

describe("an algorithm the runtime does not have", () => {
  test("says nothing of a rotation, a recovery or a revocation", async () => {
    const { genesis, chain } = await rotated();
    const { opts } = await recovery();
    const issuer = await Signer.generate();
    const revocation = await signRevocation(issuer, "zPermit", "lapsed" as never);
    const calls: Record<string, () => unknown> = {
      verifyKeyRotation: () => verifyKeyRotation(chain[0]!, genesis),
      verifyRotationChain: async () => (await verifyRotationChain(genesis, chain)).ok,
      verifyRecovery: async () => (await verifyRecovery(opts)).ok,
      verifyRevocation: () => verifyRevocation(revocation, issuer.publicKey),
    };
    for (const [name, call] of Object.entries(calls)) {
      expect([name, await saidLacking("Ed25519", call), await saidLacking("P-256", call)]).toEqual([name, "ALG_UNAVAILABLE", true]);
    }
  });
});

describe("a stranger's key in base58", () => {
  /** One digit past the most that a key's 32 bytes take, a key a byte short, and what is no base58. */
  const NONE = ["2".repeat(45), encodeBase58(new Uint8Array(31).fill(7)), "0OIl"];

  test("that is no key makes no link of a rotation", async () => {
    const { genesis, a } = await rotated();
    for (const newPublicKeyB58 of NONE) {
      const body = { v: 1, priorDid: a.did, newDid: a.did, newPublicKeyB58, seq: 0, rotatedAt: "2026-12-26T00:00:00Z" };
      const header = { did: a.did, lexicon: "kash.identity.key-rotation@1.0.0", iat: body.rotatedAt };
      const link = { header, body, signature: await a.sign(header, body, { dst: KASH_ROTATION_DST }) } as unknown as KeyRotationEnvelope;
      expect(await verifyKeyRotation(link, genesis)).toBe(false);
      expect(await verifyRotationChain(genesis, [link])).toEqual({ ok: false, breakAt: 0, reason: "link 0 not signed by the prior key in the chain (or successor-key mismatch)" });
    }
  });

  test("that is no key counts for no advisor", async () => {
    for (const publicKeyB58 of NONE) {
      const { did, opts } = await recovery((ref) => ({ ...ref, publicKeyB58 }));
      expect(await verifyRecovery(opts)).toEqual({ ok: false, reason: `the quorum names no Ed25519 public key for "${did}"` });
    }
  });

  test("that is no key is no stored identity's", async () => {
    const mine = await somebody();
    for (const publicKeyB58 of NONE) {
      const envelope = { did: mine.did, publicKeyB58, credentialIdB64u: encodeBase64Url(mine.credentialId), updatedAt: "2026-12-26T00:00:00Z" };
      page.stored.set("kashscript.identity", JSON.stringify(envelope));
      expect(await refusalOf(readStoredIdentity)).toBe("KashSdkError STORAGE_CORRUPT: Stored identity is corrupted.");
      const device = new HeadlessIdentityStorage();
      device.importBundle({ envelope, keyJwk: {} as never });
      expect(await refusalOf(() => device.readEnvelope())).toBe("KashSdkError STORAGE_CORRUPT: Stored identity is corrupted.");
    }
  });

  test("is decoded in one place, and only where it is no longer than a key", async () => {
    const key = (await Signer.generate()).publicKey;
    expect([keyOf(encodeBase58(key)), await digitsDecoded(() => keyOf("z".repeat(44))), await digitsDecoded(() => keyOf("z".repeat(45)))]).toEqual([key, 44, 0]);
    const reads = (file: string): boolean => /\bdecodeBase58(?:UpTo)?\(/.test(readFileSync(join(SRC, file), "utf8"));
    expect(["rotation.ts", "recovery.ts", "storage.ts", "storage-adapter.ts", "provider.tsx", "revocation.ts", "webauthn.ts"].filter(reads)).toEqual([]);
  });
});

describe("the source", () => {
  /** Each `catch` that asks nothing of the runtime, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "provider.tsx: const wrapped = err instanceof Error ? err : new Error(String(err)); ×2": "keeps the very error for the page, and throws it again",
    'provider.tsx: if (err instanceof KashSdkError && err.code === "WEBAUTHN_ORPHANED_CREDENTIAL") {': "throws the very error again",
    'provider.tsx: setState({ status: "error", identity: null, error: err as Error });': "keeps the very error for the page",
    "ui/IdentityWidget.tsx: }": "copies a name to the clipboard, or does not",
    "ui/KashConnect.tsx: } ×2": "one copies a name; the other's error is in the provider's state already",
    'ui/ShadowFrame.tsx: console.error("[kash:identity-sdk] attachShadow failed; the host element already carries a shadow root.", e);': "draws a frame, and says why it could not",
    "ui/SignTransactionModal.tsx: const wrapped = err instanceof Error ? err : new Error(String(err));": "shows the very error, and signs nothing",
  };
  /** Those round an `await` that do not ask of an algorithm: a passkey's ceremony checks no record, and its errors keep the browser's own words. */
  const NO_ALGORITHM = [
    "provider.tsx: const wrapped = err instanceof Error ? err : new Error(String(err)); ×2",
    'provider.tsx: if (err instanceof KashSdkError && err.code === "WEBAUTHN_ORPHANED_CREDENTIAL") {',
    "provider.tsx: nothing",
    "provider.tsx: return null;",
    "ui/IdentityWidget.tsx: nothing",
    "ui/KashConnect.tsx: nothing ×2",
    "ui/SignTransactionModal.tsx: const wrapped = err instanceof Error ? err : new Error(String(err));",
    'webauthn.ts: if (err instanceof DOMException && (err.name === "NotAllowedError" || err.name === "AbortError")) {',
    "webauthn.ts: throw wrapBrowserError(err); ×2",
  ];

  test("no `catch` takes what the runtime cannot do for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(SRC)).toEqual(Object.keys(LEFT).sort());
    expect(untoldOfAnAlgorithmUnder(SRC)).toEqual([...NO_ALGORITHM].sort());
  });
});
