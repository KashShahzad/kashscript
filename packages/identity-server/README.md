# @kashscript/identity-server — the countersign ceremony, server identity, and the agent-identity profile

**Identity is free.** Apache-2.0. The server-side half of the Passport, the mechanic that gets a
second signature onto a record, and the auth surface agents talk to MCP servers with.

Built in phase **M2** of the protocol Manifestation
([ADR-0016](../../docs/adr/0016-protocol-manifestation.md)). Where
[`@kashscript/identity-core`](../identity-core) is pure `did:kash` crypto with no I/O, this package
is the **server** perimeter — and it adds a `did:kash`-rooted, **MCP-conformant** token for agents.
Every server-identity API is derived from the `@duedale/identity-kernel` seed; the agent-identity
profile is derived from the MCP authorization spec + its RFC stack — never invented. Full contract:
[`specs/identity-server.md`](../../specs/identity-server.md).

## Install

```bash
bun add --exact @kashscript/identity-server@alpha
```

Say `@alpha`, or a version: npm's `latest` has been 0.2.0, an older line with older dependencies. It runs under Bun,
in what a bundler builds and, from `0.3.0-alpha.3` on, in plain Node. Two organisations signing one piece of work, start
to finish: [`examples/two-companies/`](../../examples/two-companies).

## Three layers

**1 · The countersign ceremony** — *a link, one click, signed. No install, no account, no password.*

A record signed only by the party it describes is self-attestation (ECOSYSTEM d26). This is how a
second, independent signature gets onto one — over **the byte-identical `PAE` bytes the first
signature covered**, so the result is an ordinary DSSE envelope with two entries in `signatures[]` and
**no new format for anything a member already signs**.

```ts
// the holder, who already signed something
const created = await createCountersignRequest({
  subject, requesterDid, requesterPrivateKey,
  statement: "Confirm you received the delivery for order A-77.",
  disclosures: [{ label: "Order", value: "A-77" }],
});
created.linkFor("https://your-own-host.example");  // or created.capabilitySecretB32, read aloud

// the counterparty, on their own device, with a key that never leaves it
const signingKey = await generateOneTimeSigningKey();
const answer = await acceptCountersignRequest({ request, subject, signingKey });
if (answer.ok) keep(answer.envelope, answer.acceptance);
else say(answer.reason); // nothing was signed: the window, another record, already signed, or a request its maker did not sign
```

Four properties are load-bearing, not conveniences:

- **A signing DID is never reused across requesters.** With a wallet seed, it is derived per
  relationship (`HKDF` over a salt built from the **requester's** DID); without one, a fresh key per
  request. The counterparty contributes no stable input, so nothing about them links across books.
- **Declining records nothing at all** — no artifact, no store write, no state change. A decline is
  indistinguishable from silence.
- **Key custody travels inside the signed bytes.** A key somebody else minted is labelled
  `delegated-mint` and is **not subject-held**, permanently; `claimCountersignKey` moves future
  authority only.
- **There is no lookup.** The store has no listing, and acceptances are never persisted here — so
  *"what has this counterparty signed"* has nothing to answer with.

Verification is free and lives in [`@kashscript/attest`](../attest) (`attest verify bundle.json`, no
`--key`, no network). Spec: [`specs/countersign.md`](../../specs/countersign.md) · decision:
[ADR-0018](../../docs/adr/0018-countersign-primitive.md).

**2 · Server identity** (ported from the kernel seed, refit onto injectable stores)

- **Guest DIDs** — `issueGuestDid()`: server-generated Ed25519 keypair → self-certifying
  `did:kash`, private seed surrendered **once**, 7-day expiry cap. Never self-asserted.
- **Handshake** — `buildHandshakeChallenge()` (`chal_…`, 300 s) + one-time
  `consumeHandshakeChallenge()` + `verifyHandshakeSignature()` (DST-free raw Ed25519 / ECDSA-P256). Where
  this runtime cannot run the algorithm it throws `ALG_UNAVAILABLE`, and says nothing of the signature.
- **Resolution** — self-certifying `resolveDidPubkey()` (pubkey from `parseDid`; store gates
  `NOT_FOUND`/`REVOKED`) + `revokeGuestDid()`.
- **PDS contract** — `writePdsRecord()`/`readPdsRecord()` with content-addressed CIDs + optimistic
  revisions. The **durable** PDS is [`@kashscript/muffler`](../muffler) (M3); this ships the contract
  + an in-memory reference.
- `createIdentityServer({ challengeStore, metadataStore, pdsStore, countersignStore })` composes it
  into one instance. **Prisma/Redis/muffler adapters stay venture-side** — inject them via the store
  interfaces.

**3 · The agent-identity profile** (net-new, MCP-conformant)

A `did:kash` root ("owner") mints an OAuth 2.1 access token a delegated agent presents to an MCP
server:

```ts
const { token } = await mintAgentToken({
  owner: { did: ownerDid, privateKey },   // sub + signer (did:kash root)
  agent: agentDid,                        // act.sub — the agent→owner binding
  audience: "https://mcp.example.com/mcp",// aud (RFC 8707)
  issuer, clientId, scope, expiresInSeconds: 300,
});

const res = await verifyAgentToken(token, { expectedAudience: "https://mcp.example.com/mcp" });
// res.ok, res.audienceOk, res.ownerBinding = { owner, agent }
```

- **RFC 9068** JWT access token (`typ:"at+jwt"`, `alg:"EdDSA"`), signed raw-Ed25519 by the owner.
- **RFC 8707** `aud` audience binding — the MCP server MUST validate it is the audience
  (`verifyAgentToken` enforces it; wrong `aud` → `AUDIENCE_MISMATCH`).
- A token this runtime could not check is not a bad one: with no Ed25519, `verifyAgentToken` throws an
  error whose code is `ALG_UNAVAILABLE`. Answer that you could not check, never that the token is invalid.
- **RFC 8693** `act.sub` delegation — the agent acting for the owner.
- Signer key resolves via an explicit key, a **JWKS** `kid→x`, or — by default — the owner
  **`did:kash`** self-certifying (no network).
- **PKCE** S256 only (`pkce`), **JWKS** publish/parse public-only (`jwks`), RFC 8414 + 9728
  discovery metadata (`metadata`), RFC 8707 resource canonicalization (`agent/resource`).

## Provider-neutral

Errors are `KS_IDENTITY_*` codes only — a consuming venture maps them to its own envelope at its
perimeter (e.g. Duedale's `DD_*`). That mapping, the durable store adapters, and issuance policy
(rate-limits, denylists, origin allow-lists) **stay venture-side** (ADR-0016 guard b).

## Status

`0.x` — the API stays `0.x` until the venture consumer (Duedale) swaps onto the published package
and stays green (consumer-as-acceptance, ADR-0016). Depends on
[`@kashscript/identity-core`](../identity-core) + [`@kashscript/attest`](../attest).

Licensed Apache-2.0 — see `LICENSE`.

## Changelog

| Version | Date | Change |
|---|---|---|
| **0.3.0-alpha.3** | 2027-01-02 | **Plain Node loads it (RW-46).** The built files named each other `./x`, which Bun and a bundler read and Node does not (`ERR_MODULE_NOT_FOUND`); they now say `./x.js`. Of the open packages' 141 exports 18 loaded in plain Node, three of them here (`./errors`, `./types`, `./countersign-page`), and not `./countersign`. A check packs every open package and loads each export in Node ([`scripts/check-node.ts`](../../scripts/check-node.ts)). Takes `@kashscript/attest` `0.3.0-alpha.16` (from `0.3.0-alpha.14`) and `@kashscript/identity-core` `0.5.0-alpha.2`. No source changed but the version. |
| **0.3.0-alpha.2** | 2026-12-26, and 2026-12-27 | **A key signs only for a request that would be taken (KS-B3; [`specs/countersign.md`](../../specs/countersign.md) v1.7).** `acceptCountersignRequest` answers `REQUEST_SIGNATURE_INVALID` where the requester named did not sign the request as it stands, and `REQUEST_WINDOW_TOO_LONG` where it is open for longer than ninety days; it signed for both, and every reader refused what came of it. A `did` that names another key than the public key beside it throws `KashscriptIdentityMalformedPayloadError`, on `signingKey`: the record would have carried another's name. So does a seed that is not that public key's, whose signature nobody could have checked. A key's earlier signature is known under a name that names no key too (`ALREADY_COUNTERSIGNED`). A caller with a sentence for each `reason` needs two more. **What this runtime could not judge is no verdict (KS-B3):** with no Ed25519 (or no P-256, for a handshake) `verifyAgentToken` (`SIGNATURE_INVALID` until then) and `verifyHandshakeSignature` (`INVALID_SIGNATURE_FORMAT`) throw an error whose code is `ALG_UNAVAILABLE`. **One key signs one record once (KS-B2; [`specs/countersign.md`](../../specs/countersign.md) v1.6).** `acceptCountersignRequest` compares names by the key they name: a key that signed under its `did:kash` is `ALREADY_COUNTERSIGNED` under its `did:key`, and the requester's own key too. It reads the clock again after each signature and hands nothing back once the window has ended; leave `nowSec` out, unless a test needs it. A window that is not two numbers is `REQUEST_EXPIRED` or `REQUEST_NOT_YET_VALID` before the key is asked. A record with no list of signatures is the malformed-payload error, where it was a `TypeError`. **`sha256HexOfUtf8` and every other function here that takes a caller's text** give one that ends in half a character the Encoding standard's bytes, where a runtime's own encoder may end the process. **Where the runtime has no memory its own error is thrown,** and is no verdict. Takes `@kashscript/attest` `0.3.0-alpha.14` (from `0.3.0-alpha.13`) and `@kashscript/identity-core` `0.5.0-alpha.1` (from `0.5.0-alpha.0`). No format changed. |
| **0.3.0-alpha.1** | 2026-12-24 | Takes `@kashscript/attest` `0.3.0-alpha.13` (from `0.3.0-alpha.0`), and with it `@kashscript/identity-core` `0.5.0-alpha.0` (from `0.4.0-alpha.3`: `did:key` and `did:web` helpers added, nothing removed). One change of its own: `IDENTITY_SERVER_VERSION`, which `probeAvailability()` reports, is the package's version (it said `0.2.0`). This package takes its signing, its hashing and its base64 from attest, and those give what they gave: nothing attest's readers now refuse reaches a caller through it. A caller who also reads tokens or bundles with attest meets that in attest. |
