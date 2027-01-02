# @kashscript/identity-core

> **Zero-dependency cryptographic primitives + `did:kash` DID Document formatter + Kash-Event sign/verify.**

Pure deterministic logic — no network calls, no storage, no platform APIs.
Runs under Bun, in what a bundler builds (browsers, workers) and, from `0.5.0-alpha.2` on, in plain Node (tried on
Node 22). Node answers an earlier version with `ERR_MODULE_NOT_FOUND`.

```bash
bun add @kashscript/identity-core
# or
npm install @kashscript/identity-core
```

---

## What's in the box

| Subpath                            | Purpose                                           |
|------------------------------------|---------------------------------------------------|
| `@kashscript/identity-core`        | Default export — re-exports everything below; from here alone, the `did:key` and `did:web` helpers and `encodeUtf8`, a text's bytes |
| `@kashscript/identity-core/keys`   | Ed25519 keypair generation + serialization        |
| `@kashscript/identity-core/p256`   | P-256 / ES256: points, low-S signing and verifying, strict DER (PL-2) |
| `@kashscript/identity-core/runtime` | What this runtime cannot do, never "invalid": an algorithm its WebCrypto lacks (`ALG_UNAVAILABLE`), and memory it has not got (`isOutOfRoom`) |
| `@kashscript/identity-core/did`    | `did:kash` for Ed25519 (`<base58btc key>`) and P-256 (`Dn…`, multicodec `p256-pub`); `parseDidKey` returns the key with the type its DID declares |
| `@kashscript/identity-core/document` | W3C-compatible DID Document builder             |
| `@kashscript/identity-core/canonical` | RFC 8785 JSON Canonicalization (JCS)           |
| `@kashscript/identity-core/signatures` | Detached signatures over JCS bytes            |
| `@kashscript/identity-core/signer` | High-level `Signer` — keypair + DID + sign/verify |
| `@kashscript/identity-core/base58` | base58btc encode/decode (no deps); `decodeBase58UpTo` for a stranger's text |
| `@kashscript/identity-core/base64url` | base64url encode/decode                        |
| `@kashscript/identity-core/hex`    | hex encode/decode                                 |
| `@kashscript/identity-core/errors` | `KashCryptoError` + stable `KashCryptoErrorCode`  |
| `@kashscript/identity-core/types`  | DID/document types + resolver/registrar/PDS SPIs  |
| `@kashscript/identity-core/license` | Runtime license-token verifier (subpath only)    |

---

## Quickstart

```typescript
import { Signer } from "@kashscript/identity-core/signer";

// Generate a fresh identity — no registrar, no chain, no fee.
const signer = await Signer.generate();
console.log(signer.did);                          // did:kash:z6Mk...

// Sign a Kash-Event: sign(header, body). `kid` defaults to `${signer.did}#sig-1`.
const header = { did: signer.did, lexicon: "kash.app.note@1.0.0", iat: new Date().toISOString() };
const body = { msg: "hello", n: 42 };
const signature = await signer.sign(header, body);
const event = { header, body, signature };

// Verify on the other side (instance method, takes the whole event).
const ok = await signer.verify(event);            // true
```

The DID is derived deterministically from the public key — no registrar, no
chain, no fee. The signature is computed over the **RFC 8785 canonical JSON**
of `{ header, body }` (with a domain-separation tag), so two semantically-equal
events always produce the same signature target.

---

## Why a separate `identity-core`?

The Kash Identity Platform is split so that the **trust-free** core (this
package) can be embedded anywhere — including environments where Web APIs,
storage, or networking would be unsafe or unavailable. Higher layers
(`@kashscript/identity-sdk`, `@kashscript/identity-zkp`) bring in WebAuthn,
storage, ZK primitives.

- **No `window`, no `localStorage`, no `fetch` here.**
- **No third-party dependencies.** Audited line-by-line.
- **Deterministic.** Same inputs → same outputs, every time.

---

## Changelog

| Version | Date | Change |
|---|---|---|
| **0.5.0-alpha.2** | 2027-01-02 | **Plain Node loads it (RW-46).** The built files named each other `./x`, which Bun and a bundler read and Node does not (`ERR_MODULE_NOT_FOUND`); they now say `./x.js`. Of the open packages' 141 exports 18 loaded in plain Node, one of them here, `./errors`. A check packs every open package and loads each export in Node ([`scripts/check-node.ts`](../../scripts/check-node.ts)). No source changed but the version. |
| **0.5.0-alpha.1** | 2026-12-26, and 2026-12-27 | **What a stranger's text can do to a reader here (KS-B2).** **One too long to be what it stands for is refused by its length,** before any of it is decoded: a `did:kash` of more than 48 digits (`INVALID_KEY_BYTES`, as before), an event's signature of more than 88 (it matches nothing, as before), a multikey of more than 1,024 (`INVALID_KEY_FORMAT`; one that opened as a key of a type read here said `INVALID_KEY_BYTES`). `decodeBase58UpTo` is the decoder that asks how long a text may be. **One that ends in half a character has bytes on every runtime:** `encodeUtf8`, now the encoder of a caller's text here and in the packages that stand on this one, gives it the Encoding standard's, where a runtime's own encoder may end the process or drop the half. Every other text has the bytes it had. **What the runtime cannot do is never taken for a no.** Where it has no memory, every reader throws its error as it is: `isOutOfRoom` tells it from a fault in the input by the runtime's own words and codes, zlib's among them, and never by a caller's text that an error repeats; `rethrowIfOutOfRoom` lets it through a `catch`. WebCrypto may hide a shortage of its own, and nothing outside it can tell. Where it lacks an algorithm, `verifyBatch` throws `ALG_UNAVAILABLE`, as `verifyEvent` does; it answered `false`. **So do six more (KS-B3).** They called the key a bad one: `importKey`, `p256PublicKeyFromScalar` and `signP256` said `KEY_IMPORT_FAILED`, `verifyLicense` said `REGISTRY_PUBKEY_INVALID`, and `verifyP256`, and `verifyEvent` of an ES256 event, said `INVALID_KEY_BYTES` (`verifyBatch` of one answered `false`). A key that is none is still said to be none. `isOutOfRoom` knows the operating system's own code for a shortage too (`ENOMEM`). No format, tag or key changed. |
| **0.5.0-alpha.0** | 2026-11-26 | `did:key` and `did:web` helpers, from the package's root (RW-19 B). Nothing removed. |
| **0.4.0-alpha.3** | 2026-11-18 | **A key service signs Kash-Events (KS-Q4; Indorania ADR-0003's first finding).** `EventSigner` gains an Ed25519 variant with `publicKey` and `sign(bytes)` beside the seed; `signEventWith` signs through it and verifies the answer under the public key before returning, so a service answering with another key is refused before anything is made. The bytes equal the seed path's. Test: `src/external-signer.test.ts`. **81 tests green.** **Not published.** |
| **0.4.0-alpha.2** | 2026-11-13 | **A Buffer handed in is read, never written (found during AU-3b).** On a Node Buffer `.slice()` is a view of the caller's memory, not a copy: `ed25519-strict` "copied" a key that way and cleared bit 255 of it, so every later check under a key with that bit set failed (Oreoasis refused agent tokens for those organisations). The same pattern rewrote a high-S signature in place in `normaliseLowS`, and handed WebCrypto a pooled Buffer's whole pool in the licence check. All three now copy with `new Uint8Array(…)`. Test: `src/buffer-input.test.ts`, keys and signatures as Buffer views at an offset. **78 tests green.** **Published by hand under `alpha` on 2026-11-13, without provenance (d97(n)); `latest` moved to it the same day.** attest `0.2.0-alpha.10` and predicate `0.3.0-alpha.2` pin it (published and made `latest` the same day); the earlier attest `0.2.0-alpha.9` and predicate `0.3.0-alpha.1` pin `0.4.0-alpha.1`. |
| **0.4.0-alpha.1** | 2026-11-12 | **The Ed25519 acceptance rule, pinned (AU-3, A7-07; AUDIT-2026-11-11).** `./ed25519-strict`: before WebCrypto is asked, `S < L`, `A` and `R` decoded strictly (canonical `y`, on the curve, no sign bit on `x = 0`), and neither `A` nor `R` of small order — libsodium's rule, so a signature of zeros under the identity key no longer verifies every message on BoringSSL. `verifyEvent` / `verifyEventForKey` apply it; attest's raw layer applies the same one. Exposes `ed25519Precheck`, `decodeEd25519Point`, `encodeEd25519Point`, `addEd25519Points`, `isSmallOrderEd25519Point`, `isCanonicalEd25519Scalar`, `ED25519_ORDER_L`. Vectors and the pinned verdicts: `attest/test/vectors/ed25519` (Wycheproof, ed25519-speccheck, attest's own), asserted under bun, node and Chromium. Every honest signature is unchanged. **Published by hand under `alpha` on 2026-11-12, without provenance (d97(n)).** Superseded by 0.4.0-alpha.2: on a Node Buffer key it clears the caller's bit 255. |
| **0.4.0-alpha.0** | 2026-10-01 | **P-256 beside Ed25519 (PL-2, ADR-0020).** A P-256 `did:kash` — `did:kash:Dn…`, multicodec `p256-pub` and the compressed point, the bytes `did:key` carries — read through `parseDidKey` / `didKeyType` / `deriveDidP256` / `deriveDidForKey`; `parseDid`, `deriveDid` and `isKashDid` keep their exact Ed25519 meaning, so every older path fails closed on a P-256 identifier. The reserved `es256` signature slot is implemented: raw `r ‖ s`, low-S on signing, high-S rejected on verifying; `signEventWith` takes a hardware signer; `verifyEventForKey` takes the algorithm from the key. DID documents carry a P-256 `Multikey`. `./p256` (points, signing, strict DER) and `./runtime` (`ALG_UNAVAILABLE` — not checked, never invalid). Every Ed25519 identifier is unchanged (RFC 8032's test key keeps its DID). **63 tests green.** **Prerelease, not published** — founder-terminal. |
| 0.3.1 | — | The published version members pin (STACK verified it `[v 07-27]`); earlier history is in git. |

## License

Apache-2.0. Also covered by SSLA v1.0 Schedule A (Permissive). See [LICENSE](./LICENSE).
