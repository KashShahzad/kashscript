# The holder contract — what a wallet holds, how a record arrives, how it leaves, whom it trusts, how a withdrawal is known

**`specs/holder-contract.md` — v1 · 2026-09-24 · PL-1 · verification in `@kashscript/attest/holder` (Apache-2.0).**
Decisions: ECOSYSTEM d27, d28, d41, d42 §2, d44, d47 (a, e, f, g), d49 · related: [countersign](countersign.md), [ADR-0018](../docs/adr/0018-countersign-primitive.md).

> **What exists, and what does not.** The formats and every verification step below are built in attest, with conformance vectors. **attest has been on npm with the holder contract since `0.2.0-alpha.1`, published 2026-09-25** `[v 12-25, npm view]`; the changelog says what each later version of this contract changed, and `npm view @kashscript/attest versions` says which releases are there. When v1 was written (2026-09-24), no wallet (PL-6), issuer offer endpoint, trust-list publisher (PL-7) or status-list host existed. A wallet, `@kashscript/wallet`, has been on npm since 2026-09-26. Nothing here has run with a person.

This contract is written so that **a stranger can build a competing wallet** from it (d42 §2, rule 3). Everything a wallet must *check* is in attest, free and offline. Everything a wallet or issuer must *do* is stated here.

## 0. The rule: records stay what they are

A wallet holds each artifact **exactly as its issuer signed it**, beside a small **holding manifest** the wallet writes itself. Nothing is re-wrapped, re-signed or re-encoded. The manifest is unsigned and **trusted for nothing**: every field is either recomputed from the artifact and compared, or reported as the holder's own assertion. Presentation (PL-3) derives answers from records; it never replaces them.

*(v1.4.7, KS-A1b)* **What its issuer did not sign, and DSSE does not define, is no part of an artifact.** DSSE's `envelope.md`: *"Consumers MUST ignore unrecognized fields."* A wallet ignores such a member of an envelope or of a signature: it never keeps, shows, exports or hashes it. What it holds of an envelope is the bare form, `payloadType`, `payload` and `signatures`, each `{keyid, sig}` ([attestation](attestation/README.md) §2.3; attest's `bareArtifact`).

### What a wallet holds today

| Kind (`artifact.kind`) | Examples | How the signing key resolves |
|---|---|---|
| `dsse` | Oreoasis agent receipts, work records, predicates; Indorania visas and days | the signature's `keyid` |
| `countersign-bundle` | any subject with two signatures ([countersign](countersign.md)) | inside the `did:kash` identifiers, no lookup |
| `kash-event` | Indusland org labels, Tehzeeb marks | the header's `iss` |
| `indus-token` | IPOE1, IGEO1, IVFC1, IBPS1 | the token header's `kid` |
| `sd-jwt` *(v1.1)* | predicate credentials, thank-yous ([presentation](presentation.md), [thank-you](thank-you.md)) | the issuer JWT's `kid` or `iss` |
| `session-receipt` *(v1.1)* | a session both parties signed ([session receipt](session-receipt.md)) | the two parties' `did:kash`; complete is `countersigned`, pending never is |

**Keys resolve in one order**, and every report names the step that answered:

1. **self-certifying** — a `did:kash:<base58>` carries its own key.
2. **trust-list** — a key named by a verified, current trust list whose publisher the verifier pinned. From an unpinned list it is reported as `unpinned-trust-list`.
3. **held-key** — a public key the holder kept (for example their own device key). It verifies a signature; it never makes the signer listed.

Signers are not uniformly self-certifying today — agent receipts sign as `did:kash:agent:<hex>`, work records as an opaque actor id, Indus tokens by JWKS `kid` — which is why steps 2 and 3 exist.

### The attestation class, computed from the bytes

| Class | When | Consequence |
|---|---|---|
| `countersigned` | a countersign bundle whose two-signature proof verifies | the only class that is proof under d41 |
| `device-asserted` | signed only by the holder's own device or browser: **IGEO1**, Indorania visas and days | never passes as countersigned; never earns a thank-you (d49 rule 5); needs no listing |
| `issuer-signed` | everything else that verifies | one signature: a claim by its issuer |

A manifest that claims a stronger class than the bytes show fails (`MANIFEST_CLASS_MISMATCH`).

## 1. The handoff

Built on **OpenID for Verifiable Credential Issuance 1.0 (OID4VCI)**, pre-authorized code flow. Nothing is invented where that standard already speaks. *It is not conformant:* the OpenID Foundation's suites were run on 2026-10-10 and again on 2026-11-23, and do not pass (`docs/conformance/2026-10-10`, `docs/conformance/2026-11-23`); HAIP's wallet attestation is the one thing below this contract refuses.

**2026-11-23 (RW-16, at the founder's ruling): the authorization-code grant, as far as it is built.** A wallet may read an offer whose only grant is `authorization_code` (with an optional `issuer_state`), or start from an issuer the person picks (OpenID4VCI's wallet-initiated flow, gated by the switch like an offer by reference). It then sends a pushed authorisation request (RFC 9126) with PKCE `S256`, as a public client. **Its `client_id` is random, made for that one request, never stored and never reused** — OAuth requires one, and this one names nothing; the rule *no wallet `client_id` is ever sent* below still holds for the pre-authorized flow. **No wallet attestation is sent**, so an issuer that requires it refuses, and the wallet reports the refusal. No key is made and nothing is stored on this path; the authorisation page, the code exchange, DPoP and the credential request after it are not built yet.

1. **The offer.** The issuer creates a Credential Offer (`credential_issuer`, `credential_configuration_ids`, `grants` → `urn:ietf:params:oauth:grant-type:pre-authorized_code`). It renders the **same offer three ways**: a QR code, an `openid-credential-offer://` deep link, and an `https` link for SMS or a claimable file (d42 §7, d47(f)). OID4VCI offers carry no signature and this contract adds none: the wallet establishes authenticity on receipt, by verifying the record.
2. **Redeem.** The wallet exchanges the pre-authorized code at the issuer's token endpoint, then sends a Credential Request whose **key proof** (`typ: openid4vci-proof+jwt`, over the issuer's nonce) is signed by **the relationship key** — a key the wallet made for this issuer alone (d41, d47(g)). Its `kid` is that key's `did:kash`. **Never a global identifier, never a wallet-instance id.** Issuers MUST allow anonymous pre-authorized access (`pre-authorized_grant_anonymous_access_supported: true`), so no wallet `client_id` is ever sent.
3. **Receive.** The Credential Response carries the artifact **unmodified** under one format profile, **`kash-artifact`**, defined here through OID4VCI's extension point for formats. Its credential configuration names the registered DST (`dst`). The response MAY carry `kash_retention_until` (unix seconds) — the issuer's retention (d27.5), which the wallet records as `issuer-declared`.
4. **Verify, then store.** The wallet runs `verifyHeldRecord` before it stores anything, and stores the artifact beside its manifest.

**Offers are single-use and expire.** The pre-authorized code is consumed on first redemption. Recommended lifetimes: minutes for a QR shown at a counter, at most days for a link sent by SMS. An expired or consumed offer returns the standard error and nothing else.

**No third party learns the relationship key.** The offer carries no key. A `credential_offer_uri`, if used, points only at the issuer's own host. The wallet talks to the issuer directly — no relay, no wallet-provider backend, no analytics. A push notification may say "you have something to collect", never the offer or the key. Wallet attestation, which would identify the wallet instance, is not used.

**Minors — the handoff must not become a side door.** An issuer mints an offer only through the same gates as issuance itself. Indusland's triple gate means **no presence records for `is_minor`**, so no presence offer may be minted for such an account. There is no generic "send any record to a wallet" endpoint. The wallet collects no age, name or origin.

Not in v1: deferred issuance, batch issuance, the notification endpoint.

**2026-12-22 (TM-29i): what is built of those since.**
- **Batch issuance** is built, and has been since d62(d)3. For an SD-JWT that a door may read, the wallet sends one key proof per copy in OID4VCI 1.0's `proofs.jwt`, up to the issuer's `batch_credential_issuance.batch_size`, and each copy is bound to its own fresh key. A thank-you stays one copy, on the relationship key.
- **Deferred issuance** is built for one thing only: a door's decision. A desk that decides may put an offer for the decision's copy in its reply to the answer, under `decision_offer`. The wallet redeems it at once, and only from the origin the answer went to. It makes one fresh key, sends one proof, and keeps exactly one copy, bound to that key and read as the door's decision. If a person has still to decide, the desk answers `202` with a `transaction_id` and an `interval`, both required. The wallet keeps them, with the access token, sealed on the device. On the app's own schedule, never by push and never sooner than the interval, it asks the issuer's `deferred_credential_endpoint` (§9). A transaction that ends without a copy removes its key. Any other offer answered `202` is refused. A waiting decision is in no export, and its key is in no backup; the export counts it.
- **The notification endpoint** is not built.

**2026-12-22 (TM-29r, ADR-0046): where a door's decision offer is redeemed.** Only from the origin of the `response_uri` the door signed. A door signs its request (an OpenID4VP request object under `decentralized_identifier:` with its `did:key`, [rule.md](rule.md) §6); on the yes the wallet reads that request object again, posts the answer only to the `response_uri` inside it, and refuses a view changed since it was opened. A request that names a door's full identifier without being signed by it is refused unread. An unsigned request naming the door's bare DID, which anyone can write, still sends its answer wherever it says (with nothing kept for a door in it), and an offer is redeemed from that address only when the decision inside is the door's own, signed under its rule; it is kept under the bare identifier and offered to no request after. The decision's copy from a signed request is kept under the door's full client identifier (OpenID4VP §14.8), and `doors` offers it only to a request that door signed. *(Narrowed by TM-29r's fresh read: the sentence before said such a request could neither send the answer elsewhere nor hand back an offer from elsewhere.)* A decision handed back to an unsigned request, which the engine's desk and Indusland's doors send until their own blocks, is still kept, under its bare identifier, and offered to no request after.

**2026-12-22 (TM-29w, ADR-0047): a door's decision copy, from the yes to its end.**
- **Its key proof names the key by `jwk`** (OpenID4VCI 1.0 F.1).
  - The JOSE header is `{"typ": "openid4vci-proof+jwt", "alg", "jwk"}`, and `jwk` is the public key alone: `{"kty": "OKP", "crv": "Ed25519", "x"}` (RFC 8037 §2, `alg` `EdDSA`), or `{"kty": "EC", "crv": "P-256", "x", "y"}` from a chip (`alg` `ES256`).
  - There is never a `kid` or an `x5c` beside it.
  - The payload is `{"aud": <credential_issuer>, "iat", "nonce": <c_nonce>}`, with no `iss`, since access is anonymous and pre-authorized.
  - The handoff above (step 2) still names the relationship key by its `did:kash` `kid`, because the engine's handoff reads only that.
- **The wallet keeps one sealed entry per copy, version 2** (`specs/wallet.md` §6, *the waiting entry*).
  - It is never exported and never put in a backup.
  - It is written before the copy's key is made, and names the key's vault slot. It has four kinds: `asking`, `request`, `transaction` and `choice`.
  - **It ends 30 days after the yes.** That is the founder's number of 2026-12-22, not a standard's. The end is found only when the wallet next reads the entry, and its key and access token go with it.
  - Version 1 (wallet `0.1.0-alpha.12` and `.13`, a transaction naming its key) is read as a transaction that began when it is first read.
- **A credential endpoint that answers 408, 429 or 5xx at the yes has bound nothing** (RFC 9110 §15.5.9, §15.6; RFC 6585 §4). The wallet keeps the access token and the key, and waits. It asks again no sooner than 60 s later, until 30 days from the yes: a fresh `c_nonce` from the nonce endpoint, then a fresh proof by the same key, under the same token (OpenID4VCI 1.0 §7.1, §8.3.1.2).
  - A `202` makes a transaction, collected as before.
  - Any other answer ends the wait.
- **An issuer that hands back a door's decision must:**
  - keep the access token usable for up to 30 days from the yes;
  - answer 408, 429 or 5xx only when it bound nothing;
  - answer a repeated request by a key it has already bound with that same copy (§8.3: a key binds one credential);
  - answer `202` with both `transaction_id` and `interval`;
  - list both `EdDSA` and `ES256` in the configuration's `proof_signing_alg_values_supported` (OpenID4VCI 1.0 §12.2.4: *"The Wallet uses one of them to sign the proof."*). The wallet does not read that list: it signs with `EdDSA` in software and `ES256` in a chip *(added by TM-29w's fresh read, 2026-12-23)*.
- **An export counts as waiting** only a credential request or a transaction within its 30 days. It carries no entry's key unless a held copy is bound to that key.

**2026-12-23 (TM-29x, ADR-0048): a copy leaves to one party, a decision is kept as the wallet made it, and a store has one run at a time.** Nothing an issuer or a verifier receives changed, and nothing stored changed shape.
- **A copy from a batch goes to one party, even when two sends run at once** (d62(d)3). When the person says yes to an ask or a door, the wallet reads each copy again just before the transport has it, under one lock per wallet held in memory, and checks it against its mark and the holder's log. It then writes the log line and marks the copy.
  - A copy another send took is refused (`NOT_ANSWERABLE`) and nothing is sent. The request, opened again, offers another copy.
  - The lock is never held across the transport, and it ends with the run.
- **A door's decision waiting on the person's choice** (the `choice` entry above) is kept or discarded only as the wallet made it.
  - `keep` takes the door, the key and the log line from the wallet's own text of the choice, never from the app's copy.
  - `discard` removes only that choice's entry and its own keys, never a key a held copy is bound to.
  - A choice that ended, was already settled or was not made by this wallet is refused (`CHOICE_ENDED`), and nothing is kept, written or removed.
- **One run at a store** (TM-29x step 2, at the founder's answer of 2026-12-23). A wallet that does not hold its store never opens, so a copy being collected is never ended by a second run, such as a second tab over the same store, and no key is removed by one. On the web the tab holds its store by a Web Lock for the life of the page, and a second tab says the wallet is open in another tab and does nothing else. A browser without the Web Locks API does not open the wallet. Nothing an issuer sees changed. *Narrowed by TM-29x's fresh read:* this holds where the platform asks a hold, as the web and headless adapters do, and on the web where every backend over the store names one lock. Expo asks none, so an app makes its wallet once per process. Two wallets made over one phone's store at once are two runs, and two yeses at once, one in each, can show one copy to two parties (`specs/wallet.md` §9).

**2026-12-23 (TM-29y, ADR-0049): a decision is logged before it is held, a store has one run in a process too, and no key is left that nothing names.** Nothing a verifier receives changed, and the export's format did not change. What an issuer sees changed in one place: a busy nonce endpoint at a door's yes is asked again.
- **A door's decision is logged before it is held,** on the yes and at a keep choice alike, as a copy is logged before it is marked (the note above). A line the log refuses holds nothing, so a copy is never held and marked with no line saying whose it is, and after an export and an import it is still the deciding door's alone (d62(d)3). An import merges the file's log before it holds any record, for the same reason.
- **One run at a store, on a phone too.** The Expo adapter holds its store for the life of the app's process, so a second wallet over it is refused at once (`OPEN_ALREADY`) and touches nothing, and `wallet.close()` gives the hold back. On the web every wallet also takes the origin's one lock name, so a backend that names no lock never opens beside one that names its own. *What stays open:* two backends over one store that name two different locks, and two processes of one app at once (`specs/wallet.md` §9).
- **No key is left that nothing names** (never a sweep). The handoff's copy keys are named in a sealed entry before they are made, once the token is live and every configuration the offer asks for has been read; a configuration the issuer's metadata lacks is refused before any key is made. So a handoff the app stopped part way leaves no key after the next `resume`. A door's send refused before it leaves removes the keys it made for the person's own word. A key such an entry names that no held copy is bound to is in no backup. *What stays open:* the handoff path's key proofs still name their key by `kid` (a `did:kash`), since the engine's handoff reads only that. *Narrowed by TM-29y's fresh read:* two keys can still be left that nothing names, neither ever sent: a chip key made in the instant before its handle is sealed, and an own-word key made by a door's send that the app stopped before the send left (`specs/wallet.md` §9).
- **A nonce endpoint that answers 408, 429 or 5xx at a door's yes** is waited on and asked again no sooner than a minute later, as a busy credential endpoint is (the third note): a fresh nonce, a fresh proof by the same key, within the same 30 days. So an issuer that hands back a decision may see a nonce request and a credential request again after a busy nonce endpoint, under the token it gave. Any other answer from the nonce endpoint is still a refusal.

**2026-12-31 (KS-W4, ADR-0052): which key proves, where a wallet knows a host in two ways.** A wallet may have one key for an issuer's web address, and another for the host behind it, made when the person accepted a receipt of that host's ([countersign.md](countersign.md)). An issuer that hands a receipt only to the key that accepted it has to be met with the second. **The wallet proves with a host's key only where the issuer's metadata, asked for signed (OpenID4VCI 1.0 §12.2.2), is signed by that very key, for this very issuer and this very endpoint.** Everywhere else it proves with its key for the address. Nothing in the offer or in the plain metadata chooses the key. What is asked of the statement, and what an issuer does to make one, is in [wallet.md](wallet.md) §6, *Which key proves at a hand-over*.

## 2. The holding manifest and the export bundle

### The holding manifest

| Field | Meaning | What the verifier checks |
|---|---|---|
| `recordId` | SHA-256 hex over RFC 8785 JCS of the artifact, each envelope in it in the bare form *(v1.4.7)* (over the UTF-8 of a token string). Local to the wallet; never sent anywhere. **Counting is by content identity, not record id** (`contentIdOf`; AU-3, A7-03): the PAE bytes a DSSE or countersign subject's signers signed, a Kash-Event's JCS of `{header, body}`, an SD-JWT's issuer JWT — so a copy re-wrapped with a member added to the bundle or a junk signature, or shown bare and countersigned, is one record wherever records are counted | recomputed — `RECORD_ID_MISMATCH` |
| `issuer` | the signer the record is attributed to | must equal the signer the bytes name — `MANIFEST_ISSUER_MISMATCH` |
| `relationship` | the holder's relationship identifier for this issuer, or null | holder's assertion |
| `type` | `{tag, family, attestation}` | tag and family from the bytes; class computed — `MANIFEST_TYPE_MISMATCH`, `MANIFEST_CLASS_MISMATCH` |
| `receivedAtUnix` | when the wallet stored it | holder's assertion |
| `expiresAtUnix`, `retentionSource` | when the wallet deletes it; `record` / `issuer-declared` / `none-declared` | never later than an expiry signed into the record; an SD-JWT's `exp` that is a fraction is read as the whole second at or before it *(v1.4.7)* — `RETENTION_EXTENDED`, `RETENTION_SOURCE_UNSUPPORTED` |
| `status` | a copy of the record's own signed `credentialStatus`, or null | must equal the signed value — `MANIFEST_STATUS_MISMATCH` |
| `listing`, `keptUnlistedAtUnix` | `listed` / `unlisted`, and when the holder chose to keep an unlisted record | `listed` needs a presented list — `LISTING_CLAIM_UNSUPPORTED`; unlisted needs the choice — `UNLISTED_WITHOUT_CHOICE` (device-asserted records excepted) |

### The export bundle — `kashscript-holder-export/1`

One file, the whole wallet: `formatVersion`, `exportedAtUnix`, `records[{manifest, artifact}]`, `keySuccession[]` (`kash-key-claim-v1` pairs), `trustLists[]`, `statusLists[]` (prefetched), `revocations[]` (presented), `heldKeys[]` (public only) and `encryptedKeyBackup`. *(v1.1)* An optional `presentationLog[]` — the holder's own log ([presentation §5](presentation.md)), exported with the wallet and never sent anywhere; an invalid log fails the file (`PRESENTATION_LOG_INVALID`).

*(v1.3, PL-2)* **Keys of either type.** A held key's `alg` is `Ed25519` (32-byte `publicKeyHex`) or `ES256` (the 33-byte compressed P-256 point in hex); every key verifies only its own algorithm (ADR-0020). **`keySuccession[]` holds either kind of claim** — a prior-key pair, or a helper-quorum claim carrying its helper set ([recovery.md](recovery.md)) — and every claim in the file is verified together: two successors for one key fail the file (`KEY_SUCCESSION_CONFLICT`). **An optional `recoveryHelpers[]`** carries, for each of the holder's current keys, `{counterparty, helperSet}`: the `kash-recovery-helpers-v1` set the key signed in advance, and the holder's own unsigned label of where that key is used — so a new phone knows which place to show each succession to. The label is the holder's assertion, like a manifest's `relationship`, and **never goes to a helper**. A set that does not verify fails the file (`HELPER_SET_INVALID`). Absent when empty, so every v1 file and vector is unchanged.

- **Byte-stable.** Records sorted by `recordId`, then RFC 8785 JCS, no trailing newline (`serializeHolderExport`). Every envelope in it, a record's, a trust list or a status list, is written in the bare form *(v1.4.7)*. The same holdings always give the same bytes. This is safe because every artifact in use signs payload bytes, canonical bytes or a verbatim string — never the JSON around it.
- **Private keys only in the backup, only on request.** A private key in the clear anywhere else fails the file, inside a member a reader of the record ignores too; the report names the envelope, never the member *(v1.4.7)*. `encryptedKeyBackup` is null unless the holder asked. When present it is JWE flattened JSON (RFC 7516): `PBES2-HS256+A128KW` under a passphrase, or a key-wrap under the account's end-to-end key (d47(f)), with `A256GCM`. The hardware root key is non-extractable and is never in it. Recovery by succession stays the default (d47(g)); the backup is an escape hatch the holder chooses. *(v1.3)* **A key held in a secure chip is never in it** — it cannot leave the chip; after a lost phone it is succeeded, never copied. The plaintext stays Ed25519 seeds. *(v1.2)* Its plaintext is UTF-8 JSON, `{"keys":[{"keyid","alg":"Ed25519","privateKeyHex"}]}` — each key's 32-byte seed in lowercase hex, `keyid` its `did:kash` or the id it was held under — exactly as the v1 vector writes it. A PBES2 backup's `p2c` is at least 1,000; `@kashscript/wallet` writes 600,000 and reads up to 10,000,000. A private key anywhere else (`privateKey*`, `secretKey`, `seed`, `masterSeed`, a JWK `d`) fails the file: `PLAINTEXT_PRIVATE_KEY`.
- **Expiry is real (d27.5).** The wallet deletes a record at `expiresAtUnix`. Importing an export drops what has expired. An export can never carry a record past its retention: `RECORD_PAST_RETENTION` if it expired at or before `exportedAtUnix`.
- **An export is not a presentation.** It carries every relationship identifier the holder has. It goes to the holder's own next wallet, never to a verifier.

**Verifying:** `attest verify export.json [--trust-publisher <did>]`. No key on the command line, and nothing fetched. Exit 0 = PASS, 1 = FAIL, 2 = usage (attest's 3, INTEGRITY ONLY, is for an audit bundle or a report checked with no key; an export's keys are self-certifying or carried in the file, never that). A revoked record is a status, not a broken file: the file still passes and the record says *revoked*. One record that cannot be read — a payload that is not JSON, a container nobody could have signed — is `MALFORMED_ARTIFACT` on that record alone; every other record is still judged (AU-3, A7-04).

*(v1.4.8, KS-A1c)* **How deep a held record may nest.** A verifier reads 64 levels and refuses the next, as for a token ([presentation §3.1](presentation.md)):
- **An artifact past it,** in the bare form, is `MALFORMED_ARTIFACT`, and it has no record id in the report, since naming it would walk it. An SD-JWT is counted as presentation §3.1 says, and keeps its id, which is over its text.
- **A manifest past it** is `MALFORMED_MANIFEST`.
- **Every other record is judged as before.**
- **The search for a private key in the clear has no such bound,** since a key that left a wallet has left it however deep it lies. It finds one at any depth.

*(v1.4.9, KS-A1d)* **A record that does not read is one bad record, whatever it is.** An artifact that has no `value`, that is no object, or that holds a number no double can (so it has no canonical form), and a record that is no object, are each `MALFORMED_ARTIFACT` on that record alone. It has no record id in the report, and every other record is judged as before.
- **Two records with no id are two bad records,** and not one record twice (`DUPLICATE_RECORD`).
- **A manifest** whose `status` holds such a number is `MALFORMED_MANIFEST`.
- **A status list** whose `issuedAtUnix` no date can hold is `MALFORMED_STATUS_LIST`, and gives no record a verdict.
- **A key claim** that is no object, or whose `priorDid` or `successorDid` is no string, is `MALFORMED_CLAIM`, and the file's other claims are judged as before.

*(v1.4.10, KS-A1e)* **One token has one record id, and the lists of one file have a size.** An SD-JWT or an Indus token is named by its text, so each is read in one spelling ([presentation §3.2](presentation.md)). One with a part written another way is `MALFORMED_ARTIFACT`, one with a disclosure written another way is `SIGNATURE_INVALID`, and every other record is judged as before. The status lists of one file, carried and fetched, come to at most 64 MiB together once unpacked (§4).

*(v1.4.11, KS-B2)* **A reader that has no memory says so.** Where the runtime itself cannot make room, `verifyHeldRecord` and `verifyHolderExport` throw the runtime's own error, and no record is judged by it: *could not read* is never *no*. Every file a stranger can send still returns a report. Of a countersign bundle whose algorithm the runtime does not have, the report says `RUNTIME_CANNOT_CHECK`, as of any other record, and no longer `SIGNATURE_INVALID`.

*(v1.4.12, KS-B3)* **So does a held SD-JWT, and a held session's receipt:** each was `SIGNATURE_INVALID` where the runtime does not have the algorithm it is signed with. In a file's report it is `RUNTIME_CANNOT_CHECK` on that record alone. `verifyHeldRecord`, which checks one record, throws an error whose code is `ALG_UNAVAILABLE`, so a wallet says that it could not check, and never that the record is bad.

## 3. The trust list

A DSSE envelope, `payloadType` **`application/vnd.kash.trust-list+json`**, signed by its publisher's self-certifying `did:kash`: `format: kashscript-trust-list/1`, `listId`, monotonic `version`, `publisher`, `issuedAtUnix`, a validity window, and `issuers[{issuerId, label, keys[], dsts[], window}]`. Signed, versioned, cacheable offline.

- **It is a policy, not the format (d47(e)).** The record format stays holdable by any wallet. A holder may keep a record from an unlisted issuer **by explicit choice**, and it is marked `unlisted`.
- **Grants are exact tags.** Each issuer is listed for the registered DSTs it names, never a family — a `dsse-type` grant would let one member vouch for another's payloadType. An unregistered tag makes the list invalid.
- **An unlisted issuer never renders as trusted.** Only a list whose publisher the verifier **pinned out of band** makes a record listed. attest ships no pin (no ecosystem publisher key exists until PL-7); the wallet ships with its publisher's DID. An unpinned list is reported as that publisher's word, and every record shows as unlisted.
- **Honest limit:** offline, a verifier cannot know that a newer version exists. It uses the highest version presented, and a list outside its window lists nobody.
- **2026-11-16 (KS-N1):** the same payload is a public record, `kash.trust-list@1.0.0` ([`public-records.md`](public-records.md) §2.5), with d91's three assertions written on it — identity (`class`, `grade`), standing (`listed · suspended · removed`), scope (`dsts`, `references`) — and the floor version. The format literal is unchanged, so this verifier reads such a list as it reads any other; it does not yet read the standing, so a suspended or removed entry ends its window (`STANDING_WINDOW`). Reading standing, class and scope here is KS-Q4's.
- **2026-11-18 (KS-Q4):** the checker reads the three assertions. Only `listed` lists. A `suspended` or `removed` entry is a refusal with its reason (`lookupListing`'s `refused`), and a suspension or removal in any pinned list stands over a listing elsewhere. The report carries the issuer's class, the grade its key was shown at, the scope — the exact tag, and `in-scope · out-of-scope · unscoped · not-checked` against the reference the caller names — and the floor. The holder export and the wallet's words carry them too. Each version of a list can be anchored in the trust log with its key events ([`trust-log.md`](trust-log.md)), so a list's history has a witnessed time.

## 4. Status and revocation — the one check that may touch the network

**Standard: W3C Bitstring Status List v1.0.** A record carries a `BitstringStatusListEntry` as `credentialStatus` inside its own signed payload (`statusPurpose`, `statusListIndex` as a decimal string, `statusListCredential` = the list URL). The issuer publishes a DSSE envelope, `payloadType` **`application/vnd.kash.status-list+json`**, whose payload mirrors `BitstringStatusList`: `encodedList` is `u` + base64url of the GZIP'd bitstring, and index 0 is the left-most bit. The envelope is ours, so this is *aligned to* the standard, never a Verifiable Credential. It was chosen over the IETF OAuth Token Status List because it is a published W3C specification with the size floor built in. PL-3 may map to the IETF form for SD-JWT presentations.

**Status lists correlate, so:**
- **never a per-record status URL.** One list is shared by all of an issuer's records of a kind and period.
- **at least 131,072 entries** — the standard's own floor, enforced when signing and when verifying (`STATUS_LIST_TOO_SMALL`).
- *(v1.4.10)* **at most 8,388,608 entries** — a bound of this reader and not of the format, said below.
- **indexes assigned at random**, never in issue order.
- **the holder prefetches** the lists its records point at on its own schedule, never at the moment of presenting, and carries them. A carried list is checked exactly like a fetched one.

**The verdict always names what it rests on:**

| State | Text |
|---|---|
| `not-revoked` | *valid unless revoked, as of \<list time\>* (carried, or fetched from the issuer) |
| `revoked` / `suspended` | *revoked as of \<list time\>* |
| `withdrawn` | a presented withdrawal that predates the countersignature |
| `unknown` | the list was not presented, or is past its `validUntil` — *not checked*, never a guess |
| `no-status-entry` | the signed record carries no entry — withdrawable only by expiry or a presented revocation |

The list time is the issuer's own claim. **`fetchStatusLists` is the only function in attest that takes a `fetch`**, and the CLI calls it only for `--check-status`. Everything else is offline.

**How this squares with ADR-0018**, which rejected a hosted status endpoint under d28: the list is the **issuer's**, never ours; a record's signature verifies without it; status is a separate verdict with its own time; and a list can be carried as well as fetched. Indorania's uptime is never a condition of checking anything.

**The existing withdrawals, mapped unchanged:**
- **Countersign withdrawal** (`kash-countersign-withdrawal-v1`) — presented inside its bundle. If it predates the signing, the record's signatures still verify and its status is `withdrawn`. If it is dated after, the record stands, and the report says so. *(v1.4.11)* A bundle is kept as withdrawn only where nothing else is wrong with it: with an acceptance that nobody signed, or any other fault, it is `SIGNATURE_INVALID`, or `MALFORMED_ARTIFACT` where the first such fault is something that is no acceptance at all. *(v1.4.12)* What stands in a withdrawal's place and is no object does not verify, as an altered withdrawal does not. One its requester signed whose time is no number withdraws nothing, and the report says that its time does not read. It no longer says of that one that it came after the signing.
- **Tehzeeb mark revocation** (`indus.mark.revoke.v1`) — presented in `revocations[]`. It revokes the mark whose `SHA-256(canonicalJson(mark))` equals its `markSha256`, signed by the mark's own issuer. A revocation of another mark, or signed by anyone else, revokes nothing.
- **Finding, not changed here:** Indusland answers mark status per mark id (`/api/tehzeeb/marks/[id]`) — a per-record status URL, which this contract forbids for new work.

Records already signed carry no entry. They cannot gain one without re-signing, which is forbidden, so their verdict says `no-status-entry`.

**2026-11-16 (KS-N1):** the same payload is a public record, `kash.status-list@1.0.0` ([`public-records.md`](public-records.md) §2.6), as it is here; the record's CID is the hash of the bytes the envelope signs. d91's three terminal states — expired · superseded · withdrawn — are KS-Q4's, because this verifier must learn them too.

**2026-11-18 (KS-Q4):** status lists gain the purposes `supersession` and `withdrawal` beside `revocation` and `suspension` (`kash.status-list@1.1.0`). Verdicts gain d91's three terminal states: `expired`, from the record's own signed expiry, which no list is needed to say; `superseded`, by a later attestation that cites it; and `withdrawn`. **Every verdict names its cache time:** the list's `ttl`, capped by its `validUntil`, or a day when it states none (`DEFAULT_STATUS_CACHE_SEC`). Checked past it, the verdict says `stale`, and the reading stands as of the list's time, because W3C's `ttl` does not override validity. A verifier that wants a bound sets `maxAgeSec`, and an older list then decides nothing (`unknown`). With `withdrawalWindowSec` and the record's signing time, a withdrawal's verdict says whether its list is dated inside the window. The window is the founder's number (d84 P4.4) and unset by default, and the verdict then says it was not checked. A status list's version can be anchored in the trust log, so a withdrawal has a witnessed time ([`trust-log.md`](trust-log.md)).

**2026-12-24 (KS-A1e): how long a list may be.** What is packed can hold hundreds of times its own length, and anyone can sign a list with a key of their own. So a list is unpacked in parts, and stopped at **1 MiB: 1,048,576 bytes, which is 8,388,608 entries of one bit** (`STATUS_LIST_MAX_BYTES`, `STATUS_LIST_MAX_ENTRIES`).
- **It is this reader's bound, and not the format's.** W3C's text gives a least size, *"The uncompressed bitstring MUST be at least 16KB in size"*, and no greatest. The number is sixty-four times that least size, and a hypothesis one edit changes. Another reader may set another. An issuer that needs more entries publishes another list.
- **A longer one is `STATUS_LIST_UNDECODABLE`,** and the report says that it was the size and which list it was. So is one whose `encodedList` is longer than 2,097,152 characters. Either decides nothing: a record that points to it is `unknown`.
- **What a list says of its own length is not believed.** The end of a gzip text says how long it was. That can refuse a list before it is unpacked, and never admits one.
- **An unpacker the caller hands in** (`setInflate`, or a check's `inflate`) is given the bound as its second argument, and what it gives back is measured. attest cannot stop it while it runs, so it should stop there by itself.
- **attest's own writer makes no longer one:** `createStatusBitstring` and `signStatusList` refuse it.
- **The lists of one export, carried and fetched, come to at most 64 MiB together.** One past that is `STATUS_LIST_UNDECODABLE`, so the file is `STATUS_LIST_INVALID`, and the report says why. Nothing more is unpacked once they have come to it. A list that was begun and is refused counts as the greatest there may be, since it may have been unpacked so far. The number is a hypothesis too. A caller that checks many lists one by one, with `verifyStatusList`, bounds what they come to by itself. So does one that fetches them: `fetchStatusLists` reads whatever its caller's `fetch` brings back.
- **`encodedList` is read in its one spelling** ([presentation §3.2](presentation.md)). Another is `STATUS_LIST_UNDECODABLE`.

**2026-12-26 (KS-B2): which list decides.** A record's reader may hold more than one list for it: an older one the holder carries, and a newer one just fetched.
- **Of one issuer's lists the newest decides** (`issuedAtUnix`), in whatever order they come. Of two of the same second, it is the one whose bit is set. Before this the first one decided, so a record its issuer had withdrawn read as standing from a file that held an older list before the newer one.
- **Where two issuers' lists stand under the entry's address, the more careful reading stands:** a bit that is set, then *unknown*, then a bit that is clear. A reader knows a list by its address and its signature, and anyone can sign one under any address. So somebody else's list never lifts a withdrawal, however new it says it is.
- **A withdrawal's window** (`withdrawalWindowSec`) is judged by the earliest of that issuer's lists that shows the withdrawal. The verdict's *as of* is the newest's.
- **What this does not settle:** one list by somebody else, with none of the issuer's own beside it, is read as before. The report names who signed it. Whose list it should be is the reader's to know.

**2026-12-27 (KS-B3): newest by whose clock, and a newer list that says nothing.** A list's date is its issuer's own claim, and a list may be there and not be readable. Neither may hide a withdrawal.
- **A list is *ahead*** where the reader gives its own clock (`nowSec`) and the list is dated more than 300 seconds later (`CLOCK_SKEW_SEC`: the allowance the trust log gives a witness's clock, and the only number of its kind here). At exactly the allowance it is not. A reader that gives no clock has no list ahead of it.
- **One issuer's lists are read in two groups,** those that are not ahead and those that are, and of the two readings the more careful stands. So a list dated a year ahead no longer hides what its issuer withdraws in that year. Alone, it says what it says.
- **Of several that are ahead none is known to be the later.** A reader whose own clock is behind has the list its issuer made this minute among them, and one dated a year ahead is no newer than that. So all of them are read, as those of one second are: what any of them withdraws stands, and *not revoked* never stands beside one that says nothing.
- **A reader whose own clock is behind** hears of a withdrawal at once. It hears that a suspension was lifted only when its clock comes to that list's time, less the allowance. Nothing is dropped.
- **Those that are not ahead are read from the newest to the older, until one says something of the record.** A list its issuer signed says nothing where it cannot be unpacked, or is below the least size · where it is past its `validUntil` · where the record's place is outside it · where it is older than the reader's `maxAgeSec`. A list whose signature is not its issuer's counts for nothing, as before.
- **A withdrawal that an older list shows stands,** and its text goes on: *— another list of its issuer's, of \<time\>, says nothing of it*.
- ***Not revoked* from an older list never stands in the place of a newer one that says nothing.** The answer is *unknown*, in the newer one's words. For one that cannot be read they are *status unknown — the list its issuer made at \<time\> cannot be read*.
- **The newest that says something decides over all before it,** so what it lifted is not brought back. Of one second, a list that says nothing is read as if it were the newer.
- **What this does not settle:** once a wrongly dated list's day has come it is the newest, until its issuer makes one dated later. A person's file does not say that a newer list could not be read: a file that holds such a list is refused whole, as before, so a wallet leaves it out and says so ([wallet.md](wallet.md) §2).

**Conformance cases:** [`tck/status-list@1/cases.json`](tck/status-list@1/cases.json), 13 signed lists, of which a reader with this bound must take 3 and refuse 10: the least size and one byte less, the greatest and one byte more, lists that say they are shorter than they are, and an `encodedList` written in other ways. `make-cases.mjs`, beside them, wrote each once with Node's built-ins and none of our packages, and threw its key away.

## 5. The DSTs

Registered in `@kashscript/attest/dst` before anything signed under them:

| DST | Family | Signed by |
|---|---|---|
| `application/vnd.kash.trust-list+json` | `dsse-type` | the trust list's publisher |
| `application/vnd.kash.status-list+json` | `dsse-type` | the issuer of the records it covers |

## 6. The edges, and where each one holds

| Edge | Where it holds |
|---|---|
| Every existing artifact verifies untouched | each kind goes to its existing verifier unchanged; the vectors copy the existing fixtures and Oreoasis envelopes byte for byte, and a test pins the fixtures' hashes |
| Status lists correlate | §4: no per-record URL, 131,072-entry floor, random indexes, holder prefetch |
| The handoff leaks no relationship key | §1: no key in the offer, direct to the issuer, anonymous pre-authorized access |
| Expiry is real | §2: `RETENTION_EXTENDED`, `RECORD_PAST_RETENTION`, import drops expired |
| An unlisted issuer never renders as trusted | §3: only a pinned list lists; the CLI never prints *listed* otherwise |
| IGEO1 is device-asserted | §0: the class comes from the bytes; `MANIFEST_CLASS_MISMATCH` |
| Minors | §1: offers only through issuance's own gates |

## 7. What comes later, and what this does not do

- **PL-2** adds ES256 beside Ed25519. Keys here already carry `alg`, and attest will take the algorithm from the key, never from the envelope. *(Done 2026-10-01 — v1.3.)*
- **PL-3** adds presentation, the ask exchange, the session receipt and the thank-you as formats. A presentation derives from held records; it never replaces or re-signs them.
- **Not built:** the wallet (PL-6), issuer offer endpoints, the trust-list publisher and its key (PL-7), and status-list hosting.

## 8. Conformance vectors

In `packages/attest/test/vectors/holder/` (see its README): a trust list, a 131,072-entry status list, a twelve-record export holding every kind above, and an export with a real JWE backup. They are generated once and never regenerated.

## Changelog

| Version | Date | Change |
|---|---|---|
| **v1.4.13** | 2026-12-31 | KS-W4 (ADR-0052's three notes of that day), no format change and no new code. §1, a dated note: which of a wallet's keys proves at a hand-over, where it knows a host by its web address and by its own identifier. |
| **v1.4.12** | 2026-12-27 | KS-B3, no format change and no new code.<br>• §4: a status list dated more than 300 seconds ahead of the reader's clock is read beside the newest of the others, never in its place, and of several that are ahead all are read. A newer list that says nothing lifts no withdrawal, and an older one's *not revoked* never stands for it.<br>• §4: what stands in a withdrawal's place and is no object does not verify. A signed one with no time that reads is said to have none.<br>• §2: a held SD-JWT and a held session's receipt are `RUNTIME_CANNOT_CHECK` where the runtime does not have their algorithm.<br>• `CLOCK_SKEW_SEC` and `issuerSignedList` are exported from `@kashscript/attest/holder`.<br>attest `0.3.0-alpha.14`, **not published.** |
| **v1.4.11** | 2026-12-26 | KS-B2 (what counts as a checked acceptance), no format change and no new code.<br>• §4: of one issuer's status lists the newest decides, and where two issuers' stand under one address the more careful reading does.<br>• §4: a countersign bundle is kept as withdrawn only where nothing else is wrong with it.<br>• §2: a manifest may name its issuer under either spelling of its key. The runtime's own failure to make room is thrown, and is no verdict. A bundle whose algorithm the runtime does not have is `RUNTIME_CANNOT_CHECK`.<br>• `DEEPEST_JSON` and `nestsTooDeep`, §2's bound of 64 levels, are exported from `@kashscript/attest/holder`.<br>attest `0.3.0-alpha.14`, **not published.** |
| **v1.4.10** | 2026-12-24 | KS-A1e (ADR-0050's dated note), no format change and no new code. §4: a status list is unpacked in parts, to 1 MiB at the most, and a longer one is `STATUS_LIST_UNDECODABLE`. The bound is this reader's. The lists of one export come to at most 64 MiB together, and attest's writer makes no list its reader refuses. §2: an SD-JWT and an Indus token are read in one spelling, so each has one record id.<br>• 13 conformance cases, `tck/status-list@1`.<br>Our own lists are of the least size. attest `0.3.0-alpha.12`, **not published.** |
| **v1.4.9** | 2026-12-24 | KS-A1d (ADR-0050's dated note), no format change and no new code. A held artifact with no `value`, one that is no object or has no canonical form, and a record that is no object, are `MALFORMED_ARTIFACT` with no record id, and the rest of the wallet is judged. Two of them are no longer one record twice, and neither are two artifacts past v1.4.8's bound. A manifest's status, a status list's time and a key claim's names are asked what they are in the same way. attest `0.3.0-alpha.12`, **not published.** |
| **v1.4.8** | 2026-12-24 | KS-A1c (ADR-0050's dated note), no format change. A held artifact nested past 64 levels is `MALFORMED_ARTIFACT` with no record id, a manifest past it is `MALFORMED_MANIFEST`, and the rest of the wallet is judged as before. A private key in the clear is found at any depth. No record made here comes near the bound: the deepest, a whole export, has eleven levels. attest `0.3.0-alpha.12`, **not published.** |
| **v1.4.7** | 2026-12-24 | KS-A1b (ADR-0050's dated note), no format change.<br>• A member DSSE does not define is ignored, and never kept, shown, exported or hashed: a record id is taken over the bare form, and the export writes it. An artifact with no such member keeps its id and its bytes. One that has some gets a new id, so a manifest made before this for it is `RECORD_ID_MISMATCH` until it is made again.<br>• An SD-JWT's `exp` is the ceiling on its retention whatever the form of the number: a fraction is read as the whole second at or before it. It set no ceiling before.<br>attest `0.3.0-alpha.12`, **not published.** |
| **v1.4.6** | 2026-12-23 | TM-29y (ADR-0049), no format change: §1's fifth dated note.<br>• A door's decision is logged before it is held, and an import merges the log before it holds, so a copy is never held with no line saying whose it is.<br>• One run at a store on a phone too: the Expo adapter holds its store for the process, and `wallet.close()` gives it back. On the web every wallet also takes the origin's one lock name.<br>• No key that nothing names: a handoff's copy keys are named in a sealed entry before they are made (never exported), and a door's send refused before it leaves removes its own-word keys. Never a sweep.<br>• A nonce endpoint that answers 408, 429 or 5xx at a door's yes is waited on and asked again, as a busy credential endpoint is.<br>`@kashscript/wallet` `0.1.0-alpha.16`, **not published** (`0.1.0-alpha.15` was never published). |
| **v1.4.5** | 2026-12-23 | TM-29x (ADR-0048), no format change: §1's fourth dated note.<br>• A copy from a batch goes to one party even when two sends run at once. It is read again under one lock per wallet just before the transport, checked against its mark and the holder's log, logged, then marked. A copy another send took is refused, with nothing sent.<br>• A door's decision waiting on the person's choice is kept or discarded only as the wallet made it. A choice that ended, was settled or is not the wallet's own is refused.<br>• One run at a store (step 2, at the founder's answer): a wallet that does not hold its store never opens, so a second tab cannot end a copy being collected. On the web the tab holds its store by a Web Lock.<br>`@kashscript/wallet` `0.1.0-alpha.15`, **not published.** |
| **v1.4.4** | 2026-12-22 | TM-29w (ADR-0047), no export format change: §1's third dated note.<br>• A door's decision copy's key proof names its key by `jwk` (F.1), never `kid` or `x5c` beside it.<br>• The wallet's sealed waiting entry is version 2. It is written before the key is made, has four kinds, and ends 30 days after the yes (the founder's number).<br>• A credential endpoint that answers 408, 429 or 5xx at the yes is waited on and asked again with the same key.<br>• What an issuer that hands back a decision must keep and answer.<br>• An export counts only a credential request or a transaction within its 30 days.<br>`@kashscript/wallet` `0.1.0-alpha.14`, **not published.** |
| **v1.4.3** | 2026-12-22 | TM-29r (ADR-0046), no format change: §1's second dated note. A door's decision offer is redeemed only from the origin of the `response_uri` the door signed, the wallet reading the request object again on the yes; its copy is kept under the door's full client identifier and offered only to a request that door signed; a decision handed back to an unsigned request is kept and offered to no request after. `@kashscript/wallet` `0.1.0-alpha.13`, **not published.** **Narrowed the same day by TM-29r's fresh read:** an unsigned request naming the door's bare DID still answers wherever it says, and its offer is redeemed from there when the decision inside is the door's own; `doors`, not `present`, holds a door's copy to its signed request. |
| **v1.4.2** | 2026-12-22 | TM-29i, no format change: §1's dated note says what is built of *not in v1*. Batch issuance, one proof per copy key (d62(d)3). Deferred issuance for a door's decision copy only: an offer in the door's reply (`decision_offer`), one fresh key and one proof, a `202` kept sealed and collected from the deferred endpoint (OpenID4VCI 1.0 §8.3, §9), never exported. The notification endpoint is still not built. `@kashscript/wallet` `0.1.0-alpha.12`, **not published.** |
| **v1.4.1** | 2026-11-23 | RW-16, no format change: §1's dated note — the wallet reads the authorization-code grant and starts from an issuer the person picks, and sends a pushed authorisation request with a per-request random `client_id` and no attestation; the steps after it are not built. `@kashscript/wallet`, **not published.** |
| **v1.4** | 2026-11-18 | KS-Q4: the trust list's three assertions read (only `listed` lists; a suspension or removal is a refusal with its reason; class, grade, scope and floor reported); status lists with `supersession` and `withdrawal`, verdicts with `expired`, `superseded` and `withdrawn`, a stated cache time and `stale`; the withdrawal window as a verifier option. attest `0.3.0-alpha.0`, **not published.** |
| **v1.3** | 2026-10-01 | Additive (PL-2): held and trust-list keys may be `ES256` (33-byte compressed P-256, hex); `keySuccession[]` holds prior-key and helper-quorum claims, verified together (`KEY_SUCCESSION_CONFLICT`); an optional `recoveryHelpers[]` of `{counterparty, helperSet}` (`HELPER_SET_INVALID`); keys held in a secure chip are never in the backup. A runtime without Ed25519 reports `RUNTIME_CANNOT_CHECK`, never an invalid file. Every earlier file and vector verifies unchanged. |
| **v1.2** | 2026-09-25 | Additive, no verifier change (PL-6): §2 states the encrypted backup's plaintext and the `p2c` range, as the v1 backup vector already writes them, so a stranger's wallet can read one. |
| **v1.1** | 2026-09-25 | Additive (PL-3): the export may hold `sd-jwt` credentials and `session-receipt`s, and carry an optional `presentationLog`. An SD-JWT's signed `exp` is the retention ceiling, as a record's own expiry already is. Every v1 file and vector verifies unchanged. |
| **v1** | 2026-09-24 | The handoff (OID4VCI 1.0 pre-authorized, profile `kash-artifact`), the holding manifest and `kashscript-holder-export/1`, the trust list, and status lists aligned to W3C Bitstring Status List v1.0. Verification in `@kashscript/attest/holder` `0.2.0-alpha.0`, with vectors — **unpublished**. |
