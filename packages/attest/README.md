# @kashscript/attest — the Evidence Commons

**Verification is free.** Apache-2.0. The base every other KashScript protocol signs with.

One package that **signs, canonicalizes, witnesses, hash-chains, and verifies** the three
signing families the ecosystem uses — plus a standalone CLI and offline compat verifiers for the
artifacts the ventures already ship. Built in phase **M1** of the protocol Manifestation
([ADR-0016](../../docs/adr/0016-protocol-manifestation.md)); every API is derived from the venture
code that seeds it (Oreoasis, Duedale, Indusland), never invented.

## The three signing families

| Family | Signed bytes | Used by |
|---|---|---|
| **Kash-Event** | `Ed25519( DST\n ‖ JCS({header,body}) )` (via `@kashscript/identity-core`) | Duedale `kash-report-v1`/`kash-grant-v1`, Oreoasis ledger rows, Indusland org labels and Tehzeeb marks (`indus.label.v1`, `indus.mark.v1`, `indus.mark.revoke.v1`) |
| **DSSE + PAE** | `Ed25519( PAE(payloadType, bytes) )` — Sigstore-compatible | Oreoasis audit bundles |
| **Indus token** | `Ed25519( DST ‖ 0x00 ‖ headerB64u ‖ "." ‖ bodyB64u )` | Indusland IPOE1 / IVFC1 / IBPS1 / IGEO1 |

## What's inside

- **`dsse`** — DSSE envelopes + PAE (`signEnvelope` / `verifyEnvelope`). A member DSSE does not define is
  ignored, as DSSE says it must be, and never kept, shown, exported or hashed: `bareEnvelope` gives an
  envelope without it. `parseEnvelope` reads one from its text, and refuses a member DSSE defines when it
  is named twice there, which a parsed value cannot show (KS-A1b).
  `verifyEnvelope(envelope, resolvePublicKey)` takes the function that gives a signer's key. For `did:kash` and
  `did:key` names, which hold their own key: `makeKeyResolver(new Map(), new Map())` from `./holder`.
- **`dst`** — the canonical Domain-Separation-Tag registry (new DSTs are registered here first).
- **`chain`** — RFC-8785 canonicalization + `chainBlockHash` + `sha256Hex` hash-chain helpers.
- **`witness`** — the public witnesses, read offline: OpenTimestamps proofs byte for byte, every operation recomputed (RIPEMD-160 included), and a supplied Bitcoin header's proof of work checked; RFC 3161 tokens read from their DER. Whoever hands an OpenTimestamps proof over chose its bytes, a calendar included, so what they can make the reader compute, the merge keep and the upgrade ask is limited ([`specs/trust-log.md`](../../specs/trust-log.md) §8); how long a calendar may take, how much it may send and where it may send you on to are your `fetch`'s to say. The two networked clients, `stampOpenTimestamps` / `upgradeOpenTimestamps` and `rfc3161Stamp`, each take `fetch` explicitly. RFC 6962 trees, with inclusion and consistency proofs (`rfc6962Tree`, `rfc6962VerifyInclusion`, `rfc6962ConsistencyProof`, `rfc6962VerifyConsistency`). The older anchor client (Rekor → OpenTimestamps → offline `none`, a flat anchor root, a receipt store) stays for Oreoasis's audit anchor and verifies nothing.
- **`log`** — the trust log ([`specs/trust-log.md`](../../specs/trust-log.md)): four closed entries behind a guard, the salted record hash, checkpoints signed by the log's key, inclusion and consistency proofs, the time verdict that catches a backdated claim (`CLAIMED_BEFORE_WITNESS`), and `auditLog`, which rebuilds a log from its entries alone and compares a mirror. Pure: no file, no socket. **`log-files`** reads and writes a log's folder, and **`openssl`** checks an RFC 3161 token's signature against a root you name; both are Node only.
- **`signing`** — the one seam every DSSE and JWS signature goes through: Ed25519 or ES256, from a key's own bytes or through a callback for a key held elsewhere — a phone's chip, a key service — whose signature is checked before it is used. `SIGNATURE_PROFILES` names what may sign, and every JOSE header is checked against it before a key is touched; ML-DSA-65 is reserved, not built.
- **`ledger`** — verify a signed action-ledger row + the forensic chain scan (`forensicConsistencyScan`).
- **`bundle`** — verify a DSSE audit bundle end to end (its envelope's own type, signature + chain + anchor).
- **`errors`** — attest's error types, and what tells the runtime's own failure from a record's fault: `isOutOfRoom`,
  `rethrowIfOutOfRoom`, `isAlgorithmUnsupported`, `rethrowIfUnavailable` and `notJudged` (KS-B3).
- **`countersign`** — the two-signature bundle and its offline verifier. A record signed only by the
  party it describes is self-attestation; `verifyCountersignBundle` checks that a *second, independent*
  key signed the same bytes, with no key material, no service and no lookup (ECOSYSTEM d26, d41).
- **`holder`** — the holder contract ([`specs/holder-contract.md`](../../specs/holder-contract.md)): the
  export bundle a wallet writes, the trust list it admits issuers by, and status lists aligned to the
  W3C Bitstring Status List. Offline, except `fetchStatusLists`, which takes `fetch` explicitly. A list is
  unpacked in parts, to 1 MiB at the most (`STATUS_LIST_MAX_BYTES`), and an unzipper you hand in with
  `setInflate` is given that bound beside the bytes: stop there, since attest can only measure what comes back.
  `bareArtifact` gives an artifact as the export writes it and `recordIdOf` names it: a wallet that keeps
  one through it keeps the bytes it will export.
- **`sd-jwt`** — SD-JWT VC issuance, holder-bound presentation (KB-JWT) and offline verification, plus
  `linkabilityBetween`, which lists anything two presentations share that could link them. Since
  KS-A1 the reader judges a credential's own `nbf` and `exp`, read from the issuer-signed payload
  alone, with no leeway. It refuses either when disclosed or when it is no NumericDate, and judges a
  binding's own `exp` and `nbf` where it judges its `iat`. It refuses a disclosure of any claim SD-JWT VC
  says is never disclosed, or of a part of one, a token that names a member twice, and one nested past 64
  levels ([`specs/presentation.md`](../../specs/presentation.md) §3, §3.1). Every other reader here that
  walks what a stranger sent, and answers with a report, takes the same 64 levels. A member that is not of
  the kind its reader takes gets the reader's word for what it cannot read, and never an exception (KS-A1d).
  Each part of a token is read in the one spelling RFC 7515 gives it, so one token has one name (KS-A1e, §3.2).
- **`exchange`** — the ask and its eight rules ([`specs/presentation.md`](../../specs/presentation.md)), the
  predicate credential and its presentation, the holder's presentation log, the session receipt
  ([`specs/session-receipt.md`](../../specs/session-receipt.md)) and the thank-you
  ([`specs/thank-you.md`](../../specs/thank-you.md)). A session anchored in a batch carries the batch's
  root and its own path, and nothing of any other session (`kashscript-session-anchor/2`, `sessionAnchorBatch`).
- **`profiles`** — registered types reused with their open slots pinned, instead of new tags:
  `kashscript-cohort/1`, station zero's record of a finished cohort over the Oreoasis work record
  ([`specs/cohort-profile.md`](../../specs/cohort-profile.md)). `verifyCohortRecord` checks the two
  organisations' countersignatures, the profile, and who signed; the record carries no grade, score or rank.
- **`attestation`** — d91(a)'s one record type and its mandate ([`specs/attestation/README.md`](../../specs/attestation/README.md)):
  `kash.attestation@1.0.0` and `kash.mandate@1.0.0` as closed shapes, the rules a shape cannot write
  (`checkAttestation`, `checkMandate`, each fault naming its decision), the stranger's offline check of a record of truth
  (`verifyAttestationRecord`, with the mandates it cites presented beside it), and the copy's and the projection's mappings — `copyClaimsOf`, which copies only a record that checks, and `projectVc`.
  **RW-15:** the records already in use get the same copy — `copyClaimsOfCountersigned` reads a countersign bundle as *receipt · accepted*, its artefact reference (the digest the acceptance bound) behind its own fresh salt, issued only by a party to the record — so two verifiers' copies share nothing to join on; `openRecordCommitment` and `recordHashOf` open the commitment; `shownOnPage` is the page's rule (the artefact only to the holder of the disclosure) and `pageOf` / `openPage` seal the artefact under the `record` disclosure (JWE `dir`/A256GCM, HKDF). A copy without a holder key is a page copy, which nobody can present. Pure;
  the one subpath that reads `@kashscript/lexicons`, so the root export stays as light as it was.
  **PY-5:** `kash.attestation@1.1.0` lets a receipt carry a batch accepted on a sample (`batch`, below); `copyClaimsOf` refuses one.
  **KS-A1:** a declared decision, the profile `decision.declared/1` ([§2.6a](../../specs/attestation/README.md), [ADR-0050](../../docs/adr/0050-a-declared-decision-is-an-organisations-own-assurance-on-one-receipt-and-the-sd-jwt-reader-judges-a-credentials-nbf-and-exp.md)): an organisation's own *accepted* on one receipt by its content address, under no published rule, signed by it alone as itself. `checkDeclaredDecision` and `declaredDecisionFaults` read the body; `verifyDeclaredDecision` checks the record offline and gives back the declarer and, with the receipt beside it, the receipt's issuer, as two values; `isDeclaredDecision` tells one apart. No new tag. It is signed under its declarer's bare name, a real one never stands on a practice receipt, both records may be given as their text, and `receipt.resolveKey` gives a `did:web` receipt's key for the receipt alone (KS-A1b).
- **`batch`** — a batch accepted on a sample ([`specs/attestation/batch.md`](../../specs/attestation/batch.md)): one root over
  many items (`itemTree`, `verifyItemPath`, `verifyBatchItems`; the leaf `kash-batch-item-v1`), the seal (`sealDigestOf`),
  the draw from a Bitcoin block named in the stamped seal (`checkDrawBlocks`, `drawSeed`, `drawPositions`; at least 76
  bits of work per header; the draw block's height from its first transaction, BIP34 — `checkDrawCoinbase`,
  `heightPush`), the exact arithmetic (`boundOf`, `isExactBound`, `boundVerdict`, `limitOf`, `limitVerdict`, `planFor` —
  BigInt, no floating point; a checker certifies with two evaluations and never searches), the hashing checks
  `verifyAttestationRecord` runs for a batch (`verifyBatch`), and the words a person reads (`batchWords`). The fetchers
  for the tip, the headers and the draw block's coinbase take `fetch` injected; no check calls them. Reads
  `@kashscript/lexicons` too.
- **`compat`** — verify shipped venture formats: the Duedale Every-Rupee report, Indus tokens, and the
  presented revocation of a Tehzeeb mark.
- **`ed25519`** — raw Ed25519 over arbitrary bytes (WebCrypto; the layer identity-core doesn't expose).
- **`ids`** — the canonical `ulid()` and `sha256Hex()` every venture imports instead of keeping its own.

## `ids` — one ULID, one digest, ecosystem-wide

```ts
import { ulid, isUlid, ulidTimeMs, sha256Hex, sha256HexOf } from "@kashscript/attest/ids";

const receiptId = ulid();                    // 26-char Crockford base32, time-sortable
await sha256Hex(bytes);                      // lowercase hex digest
await sha256HexOf("a string or bytes");      // the UTF-8 convenience
```

**Ventures consume these; they do not keep local copies.** ECOSYSTEM-AUDIT §2.1 found `ulid()`
implemented three times and §2.2 found `sha256Hex` re-implemented across the stack — and ECOSYSTEM
decision 13 (single source of truth) bans exactly that. This is attest's concern rather than a new
utility package because **an id that appears in a signed claim, and a digest a signature is taken
over, are part of the wire format**: a hash that drifts between the signer and the verifier is a
signature bug.

Pending venture swaps (delete the local copy in the same change — git remembers):

| Session | Venture | Local copy to delete |
|---|---|---|
| **OA-A5** | Oreoasis | `packages/sdk/src/receipt.ts` → its `ulid()` (its `sha256Hex` wrapper becomes `sha256HexOf`) |
| **OA-A5** | Oreoasis | `apps/oreoasis-core-host/src/ulid.ts` → `generateUlid()`; `ULID_ALPHABET` / `ULID_PATTERN` are re-exported here unchanged |
| **DD-A1** | Duedale | `ks-adapters/identity` → its local `sha256Hex` |

`ulid(nowMs?)` is signature-compatible with the Oreoasis SDK's copy, so each swap is an import line
plus a deletion. Indusland's Deno edge copies stay — decision 13's one documented exception, pinned
by a contract test. `packages/kash`'s `ulidFor(seed)` also stays: it mints a **deterministic**
ULID-shaped id from a content hash and is a different primitive, not a duplicate.

## The verifier CLI

```bash
attest verify <file> [--key <hex|host-key.txt|jwks.json>] [--signer-did <did>] [--offline]
                     [--trust-publisher <did>]... [--check-status]
                     [--audience <id>] [--nonce <n>] [--at <unix>] [--max-age <s>]
                     [--status-list <file>]... [--artifact <file>] [--batch <file>]
                     [--receipt <file>] [--receipt-key <hex|file>] [--trust-list <file>]...
                     [--header <file>]... [--tsa-root <pem>] [--max-batch-delay <s>]
attest log verify <dir> [--mirror <dir>] [--header <file>]... [--tsa-root <pem>]
```

Auto-detects and verifies **offline** a countersign bundle (a cohort record is one, checked against its
profile as well), a holder export, a trust list, a status list, an SD-JWT (a predicate or thank-you,
held or presented), an attestation copy or record of truth, a declared decision, a session receipt, an
ask, a DSSE audit bundle, an Every-Rupee report, or an Indus token. Exit codes: `0` PASS · `1`
verification FAILED (tamper) · `2` usage/IO, or this runtime cannot run a signature algorithm the file
needs: nothing is printed about the file then, and nothing is said against it · `3` INTEGRITY ONLY — a DSSE audit bundle or an
Every-Rupee report checked with no `--key` is consistent with itself, and its only key came from
inside the file, so it says nothing about who signed it (AU-3, A7-06). Public-log inclusion
(`rekor-cli` / `ots verify`) is delegated and printed as next-steps. `--check-status` is the only flag
that touches the network: it fetches the status lists a holder export points at and did not carry.

Since AU-3 (2026-11-12, AUDIT-2026-11-11) the verifier reports only what it verified: an SD-JWT's key
is `iss`'s and a `kid` must name `iss` (`KID_NOT_ISSUER`); countersign signers are counted and named by
the key a keyid resolves to, the requester's own acceptance is never a countersignature
(`independent`, `COUNTERSIGNER_IS_REQUESTER`); a record has one content identity for counting
(`contentIdOf`); every verifier that says *never throws* never throws; unstated custody is `unknown`;
and the Ed25519 acceptance rule is pinned (identity-core `ed25519-strict`, vectors under
`test/vectors/ed25519`). See [`docs/adr/0027`](../../docs/adr/0027-the-verifier-binds-the-issuer-to-the-key.md).

Since KS-H1 (2026-12-04) a countersign bundle counts only keys somebody is shown to hold. A P-256
signature does not by itself show which key made it, so a key counts when it is Ed25519, when it signed
the request or an acceptance that names it, or when the record names it; two or more keys over the bytes
with fewer than two shown to be held fail as `KEY_NOT_SHOWN_HELD`. See
[`specs/countersign.md`](../../specs/countersign.md) v1.5. One key is one party elsewhere too: a session
receipt compares its two parties by the key each names, never by its spelling, and an attestation
record's issuer side and counterparty side, each its party and the delegate that signed for it, share
no key, compared by name and by the key each signature was checked with. A name that is a key — a
`did:kash` or `did:key` — is held to that key wherever attest reads one (an audit bundle reports
`SIGNER_MISNAMED`), and a key read from the file is always reported as one (`selfAsserted`). An audit
bundle signed under another envelope type than its own is `PAYLOAD_TYPE_MISMATCH` (KS-B3), and the report's
`payloadType` says which. Two other registered records have its form, Indorania's receipts of a session in
its model (its visa and its working day): a caller reads them by naming them, `payloadTypes:
DSSE_PAYLOAD_TYPES_MODEL_RECEIPT`, and `attest verify` reads them beside an audit bundle and prints `signed as`.
0.3.0-alpha.14 refuses both.

Since KS-Q4 (2026-11-18) a presented SD-JWT is checked only with `--audience` and `--nonce`, the
identifier you are and the nonce you sent, and its binding must be within `--max-age` seconds
(default 600) of now, or of `--at` for a file you check later. A header naming an algorithm outside
the profile registry is refused before any key is touched. A trust list's standing, class, grade and
scope are read, and a status verdict names its cache time. The trust log's checkpoint, inclusion proof
and consistency proof are detected and checked with the time verdict. `attest log verify <dir>`
audits a whole log from its files and compares a mirror; `--tsa-root` hands openssl the root an RFC 3161
witness must chain to, and `--header` hands in a Bitcoin block header for an OpenTimestamps witness.
See [`docs/adr/0030`](../../docs/adr/0030-the-trust-log-and-hardened-checking.md).

Since KS-A1 (2026-12-23) a declared decision (`decision.declared/1`) prints its declarer and how it
was shown to be an organisation, the receipt it names, and, with `--receipt <file>`, that receipt's
issuer beside the declarer. `--key` gives a `did:web` declarer's Ed25519 key, which you fetch from its
domain yourself, and is held to the declarer's name; `--receipt-key` gives a `did:web` receipt issuer's,
for the receipt alone (KS-A1b). Each is 64 hex characters, or a file that holds them, and never a JWKS.
A declarer signs under its bare name: for a fragment its DID document lists, the file names the keyid,
`<keyid> <hex>`. A `did:kash` declarer is read only as a pinned list lists it (`--trust-list <file>`
with `--trust-publisher <did>`). An SD-JWT is now refused before its `nbf` and from the second its `exp`
names, judged at now or at `--at`. See
[`docs/adr/0050`](../../docs/adr/0050-a-declared-decision-is-an-organisations-own-assurance-on-one-receipt-and-the-sd-jwt-reader-judges-a-credentials-nbf-and-exp.md).

A countersign bundle needs **no `--key` at all** — `did:kash` is self-certifying, so every public key
is already inside the artifact:

```bash
attest verify countersign-bundle.json
#   signatures on it   : 2 distinct key(s) over the same bytes
#   two-signature proof: yes
#   key custody        : subject-generated
#   RESULT: PASS
```

It also prints what it *cannot* know — that no withdrawal being presented is not evidence that none
exists, and that signing times are the signers' own claims. See [`specs/countersign.md`](../../specs/countersign.md).

**Every verdict ends with the plain layer.** Just before the `RESULT:` line, three more lines say it in
words — *who signed*, *what was checked*, and *what this does not prove* (the ecosystem's law 9: a
tick is never alone). A failing check says *claims signed by* instead of *who signed*, because the
names are then only what the file says. A `did:kash` is a key, not a person, and the layer says so.
These are extra lines of text, nothing more: every line the CLI printed before still prints, the
exit codes are unchanged, and `RESULT:` is still the last line. There is no JSON output mode.

```bash
attest verify countersign-bundle.json
#   …
#   who signed         : did:kash:3gnt…, did:kash:Dnae…
#   what was checked   : the request signature; each acceptance — …; two keys over the same bytes
#   does not prove     : who holds a key, or whether what it signed is true; that nobody has withdrawn …
#   RESULT: PASS
```

## In a bundle

A release that bundles this package gets the smaller size by defining `KASH_DIAG` as `false` in its build (`define: { KASH_DIAG: "false" }` in Bun or esbuild): every browser export, minified and gzipped, is then 96,125 bytes in `0.3.0-alpha.16`. One that does not define it behaves as before, and carries 104,503 bytes.

## Changes

| Version | Date | Change |
|---|---|---|
| **0.3.0-alpha.16** | 2027-01-02 | **Plain Node loads it (RW-46).** The built files named each other `./x`, which Bun and a bundler read and Node does not (`ERR_MODULE_NOT_FOUND`); they now say `./x.js`. Of the open packages' 141 exports 18 loaded in plain Node, none of them here; the command line `attest` ran there, as one bundled file. A check packs every open package and loads each export in Node ([`scripts/check-node.ts`](../../scripts/check-node.ts)).<br>**`verifyEnvelope` called without its second argument says what to pass,** a function that gives a signer's key, such as `resolveVerificationKey`. It threw a `TypeError` before too, in the same cases, about a name inside this package.<br>Takes `@kashscript/identity-core` `0.5.0-alpha.2` and `@kashscript/lexicons` `0.10.0-alpha.1`, which changed in the same way. No verdict, format, tag or signature moved. |
| **0.3.0-alpha.15** | 2027-01-01 | **Reads Indorania's visa and day for a caller that names them; alpha.14 refused every honest one** (KS-B3, a mend; ADR-0053, §8's note). `verifyAuditBundle` takes `payloadTypes`, the envelope types its caller reads, and its report gains `payloadType`, the one it met. `DSSE_PAYLOAD_TYPES_MODEL_RECEIPT` names the two. A caller that names nothing reads an audit export alone, as in alpha.14. `attest verify` reads all three and prints `signed as`.<br>**One more format id,** `module-manifest/3`, in `FORMAT_REGISTRY` (OS-M1 (2/2)): the module manifest's second format, read beside the first. No tag, payload type or frozen sample changes, and no reader here looks the id up. |
| **0.3.0-alpha.14** | 2026-12-26, and 2026-12-27 | **What counts as a checked acceptance (KS-B2; [`specs/countersign.md`](../../specs/countersign.md) v1.6, [`specs/holder-contract.md`](../../specs/holder-contract.md) v1.4.11).** **A countersign report says more:** `reasons`, every fault with the bundle, and in each acceptance's entry `index`, its place in `bundle.acceptances`. Name a countersigner only from an entry whose own `ok` and `independent` are both true (the requester's own acceptance can have `ok` too), and find its bundle's entry by `index`, never by its place in the report. **What a caller can meet:** a withdrawn bundle in which something else is wrong is refused for that, and is no longer kept as withdrawn · a request whose window is not two numbers was never open · a party may be named by `did:key` · of one issuer's status lists the newest decides, and of two issuers' the more careful reading, whatever order they come in · **where the runtime has no memory its own error is thrown,** and no record is judged by it (`isOutOfRoom` in `@kashscript/identity-core` knows it) · **where it lacks an algorithm,** a bundle in an export is `RUNTIME_CANNOT_CHECK`, where it was `SIGNATURE_INVALID`, and `verifyAttestationRecord` and `findMarkRevocation` throw `ALG_UNAVAILABLE`, where they answered `MALFORMED` and that nobody had revoked it. `./holder` exports `DEEPEST_JSON` and `nestsTooDeep`, its bound on nesting. Takes `@kashscript/identity-core` `0.5.0-alpha.1` (from `0.5.0-alpha.0`). No format, tag, code or signature changed.<br>**What its fresh read left (KS-B3; [`specs/attest.md`](../../specs/attest.md) lists it whole).** **What a caller can meet:**<br>• **More readers say that this runtime lacks an algorithm,** where they blamed the record. `verifyPredicatePresentation`, `verifyThankYou`, `verifyRedemption`, `shownOnPage`, `openPage`, `verifyLogInclusion`, `verifyLogConsistency` and `auditLog` have a new reason, `RUNTIME_CANNOT_CHECK`: a caller that shows any reason as a failure of the record shows this one as *not checked*. `verifyLedgerSignature`, `forensicConsistencyScan`, `verifyAuditBundle`, `verifyHeldRecord`, `verifyTrustList`, `verifyStatusList`, `verifyEnvelope` and `copyClaimsOfCountersigned` throw an error whose code is `ALG_UNAVAILABLE`. Catch it apart from the rest, and never as *no*.<br>• **`attest verify`** ends with exit 2 for such a file, where it printed `FAIL` and ended with 1.<br>• **`checkStatus`** given `nowSec` reads a list dated more than 300 seconds ahead beside the newest of the others, and an older list's withdrawal stands beside a newer list that says nothing.<br>• **`verifyAuditBundle`** answers `PAYLOAD_TYPE_MISMATCH` for an export signed under another envelope type.<br>• **`verifyCountersignBundle`** refuses a withdrawal that is no object, and a window whose ends no clock reaches.<br>• **`opensslRfc3161Check`**'s check throws where openssl was not started or gave no verdict, where it answered `false`.<br>New exports: `notJudged` and identity-core's four helpers from `./errors`, `CLOCK_SKEW_SEC` and `issuerSignedList` from `./holder`, `NOT_JUDGED_HERE` from `./attestation`. |
| **0.3.0-alpha.13** | 2026-12-24 | **A host's release may fold the developer sentences (KS-B1; ADR-0043, point 4).** One that defines `KASH_DIAG` false gets a coded error as its code with no sentence, a refusal's words empty beside its code, and a report's note that quotes a thrown error ending at its colon. Every verdict, code and field name is the same. **A release that defines nothing meets no change:** no condition, code, format or signature moved. |
| **0.3.0-alpha.12** | 2026-12-24 | **Not published by itself: `0.3.0-alpha.13` carries it, so what follows is new to a caller of `0.3.0-alpha.11`.** A declared decision (`./attestation`, the profile `decision.declared/1`), and readers that refuse inputs `alpha.11` read: a credential's own `nbf` and `exp`, a member named twice, anything nested past 64 levels, a status list longer than the reader's bound. An envelope member DSSE does not define is ignored, so such a record has a new id. See [`specs/attest.md`](../../specs/attest.md) and [ADR-0050](../../docs/adr/0050-a-declared-decision-is-an-organisations-own-assurance-on-one-receipt-and-the-sd-jwt-reader-judges-a-credentials-nbf-and-exp.md). |

## Status

`0.x` — the API stays `0.x` until each venture consumer swaps onto the published package and stays
green (consumer-as-acceptance, ADR-0016). The write-side action ledger lands in `@kashscript/hudhud`
(M5); issuance policy, storage adapters, and JWKS hosting stay venture-side.

Licensed Apache-2.0 — see `LICENSE`.
