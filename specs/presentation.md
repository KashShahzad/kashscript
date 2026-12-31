# Presentation and the ask — a yes, never the data

**`specs/presentation.md` — v1.9 · 2026-12-27 (v1, 2026-09-25, PL-3; the changelog says what each version changed) · verification in `@kashscript/attest/exchange` and `@kashscript/attest/sd-jwt` (Apache-2.0).**
Decisions: ECOSYSTEM d27.2, d36, d41, d42 §5, d43, d47(d), d49 · builds on [the holder contract](holder-contract.md) · schema: [`schemas/ask.schema.json`](schemas/ask.schema.json).

> **What exists, and what does not.** The formats and every verification step are built in attest, with conformance vectors. **attest has been on npm with them since `0.2.0-alpha.1`, published 2026-09-25** `[v 12-25, npm view]`; the changelog says what each later version of this specification changed, and `npm view @kashscript/attest versions` says which releases are there. When v1 was written (2026-09-25), no wallet (PL-6), ask library (PL-8) or verifier endpoint existed. A wallet, `@kashscript/wallet`, has been on npm since 2026-09-26. Nothing here has run with a person.

## 0. The rule

**An ask is answered with a yes, never with the data** (d27.2). Nothing here is invented where a standard exists: a predicate reaches the holder as an **SD-JWT VC** (IETF SD-JWT with SD-JWT VC's `dc+sd-jwt` issuer JWT), and reaches a verifier through **OpenID for Verifiable Presentations 1.0 (OID4VP)** with a DCQL query — *built on* it, not conformant: the Foundation's suites were run on 2026-10-10 and 2026-11-23 and the wallet does not pass them (`docs/conformance/2026-10-10`, `docs/conformance/2026-11-23`). An ask is the verifier's presentation request.

## 1. The ask

The shape of d42 §5, published as a JSON Schema with a reference validator (`validateAsk`). The two share one set of constants, and a test keeps them in step.

| Field | Meaning |
|---|---|
| `format` | `kashscript-ask/1` |
| `key`, `version` | a stable identity, e.g. `ask:workshop-safety-check` v1 |
| `title` | plain words |
| `who` | `{name, id}` — the verifier; `id` is the OID4VP `client_id` and the KB-JWT audience |
| `needs[]` | `{id, predicate, withinDays, issuers?}` — predicate kinds only |
| `why` | plain words, on the request |
| `answer` | `{form: "yes", restsOn: "issuers"}` — a yes and the issuers it rests on, never the records |
| `goodFor` | what a yes gets the holder |
| `declining` | `costs-only-goodFor` |
| `linking` | `separate` |
| `published` | `{library, atUnix}` — an https public library |
| `expiresAtUnix`, `state` | when it ends; `published` / `withdrawn` / `expired` |

**The eight rules, as validation:**

| Rule | How it is checked |
|---|---|
| 1 · predicates only | `needs` name predicate kinds and nothing else; no record, field, attachment or upload key anywhere in the ask; `answer.restsOn` is `issuers` |
| 2 · it says why | `why` is at least 12 characters and says more than the title |
| 3 · a no is answerable | `goodFor` is required, and `declining` is `costs-only-goodFor` |
| 4 · it expires | `expiresAtUnix` is after publication and at most 366 days after it |
| 5 · it is public | `published` names an https library and a date |
| 6 · no joining by default | `linking` is `separate`, and no predicate kind is asked twice |
| 7 · an excessive ask is recordable | a stable `key` and `version`, so the holder's own note can name it (§4) |
| 8 · never the improvement item | no need mentions *improv* in any form (d43) |

**Forbidden needs (d36).** No need may refer to origin, ethnicity, sect, caste or ancestry. The check is word-bounded, so *original* and *insect* pass.

**The request.** An ask becomes an OID4VP authorization request: `response_type=vp_token`, `response_mode=direct_post`, `client_id` = `who.id`, a fresh `nonce`, and a `dcql_query` with one credential query per need (`format: dc+sd-jwt`, `vct_values: [predicate]`, claims `predicate.kind` = the need's kind and `predicate.answer` = true). The request also carries the ask by value as `kash_ask`, with `kash_ask_sha256`, an extension parameter. Before showing the request, the wallet validates the ask and checks the digest against its cached copy of the public library. It then shows the `why`.

**2026-11-23 (RW-16): requests by reference, signed.** The wallet also reads a request by reference (`request_uri`, GET or POST), signed with ES256 under the `x509_hash` or `x509_san_dns` client identifier prefix (the leaf in `x5c`; **no chain is validated**, because the wallet keeps no X.509 trust list), or unsigned under `redirect_uri`, and answers by `direct_post` or by `direct_post.jwt`, encrypted with ECDH-ES to the verifier's key. Reading ends one of four ways: **the ask**, as above · **untrusted** — not tied to the verifier it names, so nothing is sent, not even an error · **invalid** — tied to its verifier but broken, which the person *may* report (`invalid_request` or `invalid_transaction_data`, about the request only, never about the person or what they hold; the wallet never sends it by itself, OpenID4VP §15.9.2) · **no ask** — refused, nothing sent. A query the wallet cannot answer sends nothing, since "I don't hold that" would be a refusal.

## 2. The predicate credential

An SD-JWT VC issued to the holder through the handoff ([holder contract §1](holder-contract.md)), `typ: dc+sd-jwt`, `alg: EdDSA` — or, since PL-2, `ES256`: **the issuer's key decides**, and a header naming the other algorithm fails. The holder's `cnf.jwk` may be an EC P-256 key (a phone's secure chip), and then the KB-JWT is ES256 (ADR-0020).

| Claim | Visibility | Meaning |
|---|---|---|
| `iss` | visible | the issuing establishment's `did:kash` (or a trust-listed key id) |
| `iat` | visible | **rounded to the day**, so copies carry no unique time |
| `exp`, `vct` | visible | `vct` = `https://kashscript.com/vct/predicate/1` |
| `cnf.jwk` | visible | the holder's **relationship key for this verifier** |
| `credentialStatus` | visible | this copy's own W3C `BitstringStatusListEntry` ([holder contract §4](holder-contract.md)) |
| `predicate` | visible | `{kind, answer, rule {id, version, hash}, window {from, to}}` — **the rule version is required** (d43) |
| `restsOn[]` | **selectively disclosable** | the record hashes the answer rests on, padded with decoy digests so their count does not show |

**One status format.** SD-JWT VC's own `status` claim points at the IETF Token Status List. This ecosystem keeps PL-1's single W3C-aligned format and carries it as `credentialStatus`. A verifier that reads only the Token Status List sees no status, and must say *not checked*.

Oreoasis's existing DSSE predicate (`application/vnd.oreoasis.predicate+json`) is unchanged. The credential carries the same answer to the holder, without the DSSE form's visible `justificationHash`, which would correlate.

**2026-11-23 (RW-15):** `restsOn` is padded to the next multiple of eight entries (`RESTS_ON_SLOTS`, at least one decoy; `restsOnDecoys`), and the credential's `_sd` carries no decoys (`issueSdJwt`'s `sdDecoys`), so two copies of one yes have one length and a yes over three records looks like a yes over seven ([attestation](attestation/README.md) §3 G1: the count was a split in the class). Verification is unchanged, and the frozen vectors are unchanged. `sharedValues(a, b)` joins `linkabilityBetween` as the diagnostic that knows nothing: every string two SD-JWTs share, with its path, for a caller to subtract the class from.

## 3. The presentation

The holder answers with an OID4VP `vp_token` holding one SD-JWT presentation per need: the issuer JWT, the disclosures the holder chose, and a **KB-JWT** (`typ: kb+jwt`) signed by the key in `cnf.jwk` over `aud` (= `client_id`), `nonce`, `iat` and `sd_hash` (the digest of everything before it).

**A verifier checks, offline:** the issuer signature — **the key is `iss`'s**: a self-certifying `iss`, a pinned trust list's key under that id, or a held key, and a `kid`, if present, must name `iss` (a `#fragment` apart) or the credential is refused as `KID_NOT_ISSUER` (AU-3, A7-01: a key resolved from the header and reported as `iss` would let any key sign in any organisation's name; **SD-JWT VC's issuer-metadata and type-metadata lookups are never fetched**) — every disclosure against a signed digest, no disclosure twice, the KB-JWT's signature, audience, nonce and `sd_hash` — and, at a desk, its age: predicate's `checkPacket` refuses a binding further than ten minutes from `asOf` unless the desk widens the window (`freshness.maxKbAgeSec`; AU-3, A7-08; the nonce stays single-use by the desk's own hand) — the vct, and the predicate's rule version. **Status is the one networked check**, and its verdict names its time: *valid unless revoked, as of \<list time\>*.

**2026-11-18 (KS-Q4, d84 P6):** a presentation verifies only against the verifier's own audience and nonce. Missing either is `AUDIENCE_NOT_SUPPLIED` or `NONCE_NOT_SUPPLIED`, by type and at run time, never the old note *audience or nonce not checked*. The binding's age is bounded by default: at most 600 seconds from now (`DEFAULT_PRESENTATION_MAX_AGE_SEC`), or from `--at`, the time a file checked later was received. The header's `alg` must be one that a live row of attest's profile registry names (`ALLOWED_JOSE_ALGS`: `EdDSA`, `ES256`). That is checked before any key is touched, so `none`, `HS256`, `RS256` and a header naming the other algorithm are refused, and any `crit` header is refused (`CRIT_UNSUPPORTED`). A nonce is single-use by the verifier's hand: `createNonceRegistry` issues each once and accepts each once (`acceptPresentationOnce`), in memory and bounded. A door that runs on several machines needs a shared one.

**2026-12-23 (KS-A1): a credential's own times.** The issuer's `nbf` and `exp` are read from the issuer-signed payload alone, never from a disclosure, and judged with no leeway at the time checked (the clock, or the caller's `nowSec`, or the CLI's `--at`):
- **`nbf`:** refused while the time checked is before it, as `CREDENTIAL_NOT_YET_VALID` (RFC 7519 §4.1.5).
- **`exp`:** refused from the very second it names, as `CREDENTIAL_EXPIRED` (§4.1.4: *the current date/time MUST be before* it).
- **A disclosed `exp` or `nbf`:** a top-level disclosure named either is `VALIDITY_CLAIM_DISCLOSED`, since SD-JWT VC §2.2.2.3 says neither is selectively disclosed *(and since KS-A1b and KS-A1c so is one of any claim that section lists, or of a part of one: below)*. One the holder withholds leaves no trace a reader can see, so attest's own `issueSdJwt` refuses to make either a disclosure (KS-A1's fresh read).
- **A time claim that is no NumericDate:** either present and not a finite number is `TIME_CLAIM_INVALID` (RFC 7519 §2).
- **The key binding:** a KB-JWT's own `exp` and `nbf`, where it carries them, are judged wherever its `iat` is (RFC 9901 §7.3 step 5.h), as `KEY_BINDING_EXPIRED`, `KEY_BINDING_NOT_YET_VALID` and `TIME_CLAIM_INVALID`. No binding made here carries either.

A time reason is given only after the issuer's signature and every disclosure have checked.

**Left to the verifier, as the standards leave them:**
- whether any time claim is required: a credential with no `exp` does not expire here (RFC 9901 §7.1 step 6, §9.7);
- leeway: RFC 7519 allows a little and requires none, and none is given;
- the binding's window (`maxKbAgeSec`, RFC 9901 §7.3 step 5.e);
- the issuer's `iat`;
- status (§2).

**A held check may pass `judgeCredentialTimes: false`.** The holder's export does so, since it judges `exp` itself as the retention the issuer signed. Then neither time is judged against the clock, but their form still is, and the report says so. A presentation cannot. This is breaking at alpha: [ADR-0050](../docs/adr/0050-a-declared-decision-is-an-organisations-own-assurance-on-one-receipt-and-the-sd-jwt-reader-judges-a-credentials-nbf-and-exp.md) §4 lists what is refused now that was read before.

**2026-12-24 (KS-A1b): a member named twice is refused.** RFC 7519 §4 and RFC 7515 §4 let a parser reject a JWT whose claims or header parameters repeat a name, or keep the last value. A parser that keeps the first would read another credential from the same signed bytes, so this reader rejects it. It reads the text of each part, at any depth, and compares names as a parser reads them (`"exp"` and `"\u0065xp"` are one name):
- **The issuer's token,** header or payload: `MALFORMED_SD_JWT`, before anything in it is read.
- **A disclosure's value:** `INVALID_DISCLOSURE`.
- **The key binding,** header or payload: `KEY_BINDING_INVALID`.

The holder's export gives a held credential whose issuer's token is like that as `MALFORMED_ARTIFACT`, and says why. One whose disclosure is like that, it gives as `SIGNATURE_INVALID`, its word for any credential that does not check.

**2026-12-24 (KS-A1d): a member that is no text.** RFC 7515 §4.1.1 says of a header's `alg` that it *"is a case-sensitive ASCII string containing a StringOrURI value"*, and §4.1.4 says of its `kid`: *"Its value MUST be a case-sensitive string."* JSON lets either be a list, an object, a number, a boolean or a null, so this reader asks before it uses one:
- **The issuer's header:** an `alg` or a `kid` that is there and is no string is `MALFORMED_SD_JWT`, and nothing of the token is read. One with no `alg` stays `ALG_UNSUPPORTED`, and one with no `kid` is read under its `iss`.
- **The key binding's header:** an `alg` that is there and is no string is `KEY_BINDING_INVALID`.
- **A predicate's rule** whose `version` is there and is no string is `PREDICATE_MALFORMED`. One that is not there, or is empty, stays `RULE_VERSION_MISSING`.
- **An ask** whose `title` is no string has one `SHAPE` violation, at `$.title`.

**A check ends in a report, whatever a token holds.** Where the engine cannot run the key's algorithm, the report is `RUNTIME_CANNOT_CHECK`, since nothing was judged then. (This line said until v1.9 that the check ends in an error there, which no version of attest did.) *(v1.9, KS-B3)* The three readers that rest on it and give a report of their own (`verifyPredicatePresentation`, `verifyThankYou`, `verifyRedemption`) say the same. They said `SD_JWT_INVALID`, as of a token that does not check. **One thing ends any of them in an error:** an engine that has no memory left for a step, and then it is the engine's own.

**2026-12-24 (KS-A1b, finished by KS-A1c): what is never disclosed.** SD-JWT VC (draft 28) §2.2.2.3: *"The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed"*, a list of `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status`. A holder who withholds one leaves no trace a reader can see.
- **The reader** refuses a disclosure of any of the eight, and of any part of one: a member or a list's element, however deep in it. The reason is `VALIDITY_CLAIM_DISCLOSED`, KS-A1's name, for the two times it was made for. The note says which claim, and whether the disclosure is the claim or lies inside it.
- **attest's own `issueSdJwt`** makes none of the eight a disclosure, as a claim or as a list's elements.
- **As before:** a disclosed `iss` with none in the clear is `ISSUER_KEY_UNRESOLVED`, and any claim disclosed beside itself in the clear is `INVALID_DISCLOSURE`.
- **A claim inside another is never the credential's own,** whatever the outer one is named, `__proto__` included: a `cnf` disclosed inside it names no holder.
- **Not refused:** a digest inside one of the eight that no disclosure answers. The sentence speaks of disclosures, and such a digest may be a decoy (RFC 9901 §4.2.5). Nor is a disclosed `sub` or `iat`, which the same section allows.

**Raw records travel only because the holder attached them.** An attached record is bound only if its record id equals a record hash the holder disclosed. One that has no record id, since it is none or nests past the bound (§3.1), is `ATTACHMENT_NOT_BOUND` whatever was disclosed (KS-A1d).

### 3.1 How deep a token may nest

**2026-12-24 (KS-A1c).** A reader that walks a value goes as deep as the value does. Without a bound of its own, whoever sends the token decides what reading it costs, and whether the reading ends. RFC 8259 §9 lets a reader set one: *"An implementation may set limits on the maximum depth of nesting."* Here it is **64 levels**.
- **A level** is one object or list open inside another, and the outermost is the first: `{}` is one level, and `{"a":[]}` is two. 64 are read, and 65 are refused.
- **What is counted:** the issuer's header, the issuer's payload, the key binding's header and its payload, each by itself; and the claims with every disclosure in its place. So a disclosed value counts from where it lands, and disclosures that hold one another count together.
- **The refusal** is `MALFORMED_SD_JWT`. The issuer's token and the key binding are refused before anything in either is read, and the claims before the walk goes past the bound. The report says which of them it was, and repeats nothing of it.
- **No credential made here comes near it:** the deepest found has seven levels.

**A digest named twice ends the reading where it is met,** as `DUPLICATE_DIGEST`. RFC 9901 §7.1 step 4: *"If any digest value is encountered more than once in the Issuer-signed JWT payload (directly or recursively via other Disclosures), the SD-JWT MUST be rejected."* So a disclosure is opened once and never again, and what a check costs follows the token's length, never how it is put together.

**The same 64 levels hold wherever attest walks what a stranger sent and answers with a report:** a held record, a wallet's export, an ask (one `SHAPE` violation, at `$`), and the others in [ADR-0050](../docs/adr/0050-a-declared-decision-is-an-organisations-own-assurance-on-one-receipt-and-the-sd-jwt-reader-judges-a-credentials-nbf-and-exp.md)'s note *KS-A1c*. `linkabilityBetween` and `sharedValues` check nothing, and take the same bound: a token past it is treated as linked, and its parts are compared whole.

**Conformance cases:** [`tck/presentation@1/cases.json`](tck/presentation@1/cases.json), 102 signed tokens, of which a reader must take 22 and refuse 80. They hold this bound in each part of a token, at 64 levels and at 65; a digest named twice; each claim §3 says is never disclosed, whole and in part; a member of a header that is no text (§3, KS-A1d); and each part of a token written in each of the ways §3.2 refuses (KS-A1e). `make-cases.mjs`, beside them, wrote each once with Node's built-ins and none of our packages, and threw its keys away.

### 3.2 One token, one text

**2026-12-24 (KS-A1e).** A token is named by the hash of its text: its record id, the identity it is counted by, and a presentation's `sd_hash` are each taken over it. So a token that reads in two spellings has two names. RFC 7515 §2 gives each part of a token one spelling: *"Base64 encoding using the URL- and filename-safe character set defined in Section 5 of RFC 4648 [RFC4648], with all trailing '=' characters omitted (as permitted by Section 3.2) and without the inclusion of any line breaks, whitespace, or other additional characters."* RFC 9901 takes its own from there.
- **A part is read only if it is the text its own bytes are written as.** It is decoded, written again and compared. So padding is refused, and the other base64 alphabet, white space, and a last character whose unused bits are set. RFC 7515 says nothing of those bits. RFC 4648 §3.5 lets a decoder refuse them, and this profile does.
- **The answer is the one each reader has for what it cannot read:** `MALFORMED_SD_JWT` for the issuer's header, payload or signature, `INVALID_DISCLOSURE` for a disclosure, `KEY_BINDING_INVALID` for the key binding. In the holder's export the first is `MALFORMED_ARTIFACT` and the second `SIGNATURE_INVALID`, as for a member named twice (§3).
- **The same reading elsewhere:** an Indus token (`MALFORMED_TOKEN`), a door's signed request and the binding of a record sent to a door ([rule §6](rule.md)), a seat's signature on a decision, a page's sealed copy, and a status list's `encodedList` ([holder contract §4](holder-contract.md)).
- **Not held to it:** the `x` and `y` of a JWK, since a key is named by its bytes; and the base64 of a DSSE envelope, which may be in either alphabet, since a record is counted by the bytes it signs.
- **Nothing signed here is written another way:** every token in this repository, its vectors and its conformance cases was read again.

## 4. Unlinkable unless the holder links (rule 6)

- **One copy per verifier.** At handoff the wallet asks for a batch — one key proof per relationship key — and gets one copy per key. A copy is never shown to a second verifier.
- **No stable salt across presentations.** Each copy has its own disclosure salts, digests, status index (random), and relationship key.
- **Record hashes correlate.** They stay hidden unless the holder discloses them. Disclosed to two verifiers, they link the two presentations — the holder's choice, which the wallet warns about.
- `linkabilityBetween(a, b)` lists every correlator two presentations share. The test vectors show two presentations sharing none.

## 5. The presentation log

Holder-side, exported with the wallet (holder contract v1.1), **never sent anywhere**, and part of no presentation. Two kinds:

- **`presentation`** — when, to which verifier, under which relationship identifier, answering which ask (key, version, digest), which copies (by the digest of their issuer JWT), which disclosures, which attached record ids, and whether the holder deliberately linked it to an earlier one.
- **`excessive-ask`** — the holder's own note that an ask asked too much, naming it and the rules it breaks (rule 7). It is made only if the holder chooses to.

`validatePresentationLog` flags a copy or a relationship key shown to a second verifier unless the holder marked the link as theirs.

## 6. A decline has no format

**Declining emits nothing, to anyone.** There is no message to the verifier, no log entry, no flag and no count (d49(a); ADR-0018). OID4VP allows a wallet to return an `access_denied` error. This profile forbids it for a decline: the wallet sends nothing and the request expires. A verifier who asked a person face to face would otherwise learn who said no.

## 7. What this does not do

Invent a presentation protocol · carry a raw record the holder did not attach · give Indorania any signature · host the ask library (PL-8) · derive standing (PL-8) · add ES256 (PL-2).

## Changelog

| Version | Date | Change |
|---|---|---|
| **v1.9** | 2026-12-27 | KS-B3, no format change. A predicate, a thank-you or its use whose signature the engine cannot check is `RUNTIME_CANNOT_CHECK`, a new reason, where it was `SD_JWT_INVALID` (§3). attest `0.3.0-alpha.14`, **not published.** |
| **v1.8** | 2026-12-24 | KS-A1e, no format change and no new code (§3.2). Each part of a token is read in the one base64url spelling RFC 7515 gives it, so one token has one name. Another spelling is answered as a part that does not decode.<br>• 37 conformance cases more, 102 in `tck/presentation@1`.<br>Breaking at alpha for a token written another way; none of ours is. attest `0.3.0-alpha.12`, **not published.** |
| **v1.7** | 2026-12-24 | KS-A1d, no format change and no new code (§3). A member that is there and is of the wrong kind has its reader's own word for what it cannot read, and never ends a check in an error: an issuer's `alg` or `kid`, a key binding's `alg`, a rule's `version`, an ask's `title`, an attached record that is none.<br>• 20 conformance cases more, 65 in `tck/presentation@1`.<br>None of our own tokens or asks is one of these. attest `0.3.0-alpha.12`, **not published.** |
| **v1.6** | 2026-12-24 | KS-A1c, no format change (§3, §3.1).<br>• A token nested past 64 levels is `MALFORMED_SD_JWT`, wherever it nests, its disclosures and its key binding included; an ask is one `SHAPE` violation. A digest named twice ends the reading where it is met.<br>• The never-disclosed list is SD-JWT VC's own sentence whole: `vct#integrity` and `aka_vcts` join the six, and a disclosure of any part of one of the eight is refused too (`VALIDITY_CLAIM_DISCLOSED`). attest's issuer makes none of the eight.<br>• 45 conformance cases, `tck/presentation@1`.<br>Breaking at alpha for a token like those; none of ours is one. attest `0.3.0-alpha.12`, **not published.** |
| **v1.5** | 2026-12-24 | KS-A1b, no format change (§3).<br>• An SD-JWT that names a member twice is refused, never read by its last value: `MALFORMED_SD_JWT` in the issuer's token, `INVALID_DISCLOSURE` in a disclosure's value, `KEY_BINDING_INVALID` in the key binding.<br>• A top-level disclosure named `iss`, `vct`, `cnf` or `status` is refused as one named `exp` or `nbf` is (`VALIDITY_CLAIM_DISCLOSED`), and attest's issuer makes none of the six.<br>Breaking at alpha for a token like that; none of ours is one. attest `0.3.0-alpha.12`, **not published.** |
| **v1.4** | 2026-12-23 | KS-A1, no format change: a credential's own times (§3). The issuer's `nbf` is refused while ahead (`CREDENTIAL_NOT_YET_VALID`) and its `exp` from the second it names. Both are read from the issuer-signed payload alone and judged with no leeway. A disclosed `exp` or `nbf` is `VALIDITY_CLAIM_DISCLOSED`, and one that is no NumericDate is `TIME_CLAIM_INVALID`. A binding's own `exp` and `nbf` are judged where its `iat` is. A held check may leave the clock to its caller (`judgeCredentialTimes: false`), and a presentation may not. Breaking at alpha. attest `0.3.0-alpha.12`, **not published.** |
| **v1.3.1** | 2026-11-23 | RW-16, no format change: the wallet reads requests by reference (`request_uri`, GET or POST), signed under `x509_hash` or `x509_san_dns` (ES256, no chain validated: there is no X.509 trust list) or unsigned under `redirect_uri`, and answers by `direct_post` or `direct_post.jwt` (ECDH-ES, A128GCM or A256GCM). A request with no ask is refused and nothing is sent; an untrusted one sends nothing; one tied to its verifier but broken may be reported (`invalid_request`, `invalid_transaction_data`) only when the person chooses to. `@kashscript/wallet`, **not published.** |
| **v1.3** | 2026-11-23 | RW-15: `restsOn` padded to a multiple of eight and `_sd` without decoys, so a copy's counts say nothing; `sharedValues` beside `linkabilityBetween`. Issued bytes change, verified ones do not. attest `0.3.0-alpha.2`, **not published.** |
| **v1.2** | 2026-11-18 | KS-Q4: audience and nonce required on every presentation (`AUDIENCE_NOT_SUPPLIED`, `NONCE_NOT_SUPPLIED`); a 600-second default for the binding's age; the algorithm allow-list checked before any key, and `crit` refused; the nonce registry. Breaking at alpha. attest `0.3.0-alpha.0`, **not published.** |
| **v1.1** | 2026-10-01 | Additive (PL-2): the credential and its KB-JWT may be ES256 — the issuer's key and the holder's `cnf.jwk` decide, never the header; an EC P-256 holder key is a relationship key in a phone's secure chip. Verification in attest `0.2.0-alpha.2`, with vectors (`test/vectors/es256`). |
| **v1** | 2026-09-25 | The ask (schema, the eight rules, the forbidden needs, the OID4VP mapping), the predicate credential and its holder-bound presentation, unlinkability, the presentation log, and no format for a decline. Verification in attest `0.2.0-alpha.1`, with vectors — **unpublished**. |
