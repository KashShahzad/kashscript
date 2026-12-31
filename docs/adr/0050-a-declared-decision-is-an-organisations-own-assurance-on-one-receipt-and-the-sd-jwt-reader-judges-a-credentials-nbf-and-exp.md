# ADR-0050: A declared decision is an organisation's own assurance on one receipt, under the profile `decision.declared/1`, and the SD-JWT reader judges a credential's own `nbf` and `exp` as RFC 7519 asks (KS-A1, the plan)

- **Status:** Accepted (2026-12-23). Written as the plan of KS-A1 (`KASHSCRIPT-SESSIONS-2026-11-07.md`, block KS-A1), adopted as recommended under the block's run rules, and built in the same run. Where the block's words read two ways, the narrower reading is built and the question is in §7.
- **Date:** 2026-12-23
- **Decision drivers:**
  - **RW-22's note of 2026-12-01:** *`decision.declared/1` is a new record: its name comes from the kernel lane before any real one is written.* RW-22 counts a decision made on our proof by someone other than its producer, *organisations only, never persons*, and builds on this ADR before attest is published.
  - **d91(a):** one record type, a signed outcome against a content-addressed reference by a party who answers for it; *refused* only on a contest or a person's *no* (2026-11-20). **d84:** no rule may ask for a refusal; a machine says yes or not yet, and only a person says no (P3). **d49:** a decline leaves no trace. **d41:** no list of people and their flows.
  - **attest's registry is append-only:** a profile, never a new tag, and no row changed. **No network call in a reader.**
  - **The SD-JWT reader checks `exp` and never `nbf`** (TM-29r's note in this repository's run log). The standards are fetched and quoted below, with their section numbers.

## The recommendation

**Step 1.** A declared decision is a `kash.attestation` record of truth, under the tag it already has, whose `profile` is `decision.declared/1`. It is an **assurance**: the one kind a single party signs against another attestation, with its own liability. It names **one receipt by its content address**, says *accepted*, carries pinned words that say no published rule is cited, and is **signed by the organisation alone, as itself**. The reader refuses anything that is not shown to be an organisation's (a `did:web`, or a `did:kash` a pinned trust list lists), anything signed by another key or under a mandate, any second party, and any field a person could be named or described in. It gives back **the declarer and the receipt's issuer as two values**, the second when the receipt is presented beside it. Version 1 carries *accepted* only, and cites no rule; both are the narrower reading, and both are questions in §7.

**Step 2.** The SD-JWT reader judges the issuer's `nbf` (refused while it is ahead) and `exp` (refused from the second it names, not one second after). It reads both from the issuer-signed payload only, refuses either as a disclosure, and refuses either when it is not a NumericDate. A key binding's `exp` and `nbf` are judged wherever its `iat` is. There is no leeway, as there was none for `exp`. What the standards leave to the verifier stays as it is: the issuer's `iat`, the binding's window, whether any time claim is required, and status.

## 1. What the kernel does today (`17d313c`, attest `0.3.0-alpha.11`)

- **No record says *we decided X on receipt Y*.** A decision lives in `kash.decision` (predicate), issued to the person it is about, against a rule's version. The engine's own `decision/1` and `decision/2` are work-record profiles of a desk (`Duedale 2.0/packages/contracts/src/decision.ts`, read and not copied). An organisation without a desk has no record to declare a decision in.
- **`kash.attestation@1.1.0`'s body is closed** (`packages/attest/src/attestation/lexicon.ts`). It holds one `reference`, and its kinds are receipt, finding, assurance and contest. A receipt and a finding need a counterparty, and a contest is the subject's word. An assurance needs none and may be made against an attestation (`faults.ts`: `OUTCOMES_BY_KIND`, `REFERENCES_BY_KIND`, `COUNTERPARTY_BY_KIND`).
- **The format cannot tell a person's key from an organisation's.** A key is an organisation's when a trust list says so (d91(f), KS-Q4), and a `did:web` is read as an organisation signing as itself on its own domain (`COUNTERPARTY_WEB`; d62(d)2–3).
- **The SD-JWT reader** (`packages/attest/src/sd-jwt/sd-jwt.ts`, `verifySdJwtInner`) reads one time claim of the issuer's, `exp`, and one of the binding's, `iat`. §3.2 lists each.

## 2. Step 1: `decision.declared/1`

### 2.1 The record

A DSSE envelope, `payloadType` `application/vnd.kash.attestation+json`. Its payload is the RFC 8785 canonical form of a body that validates under `kash.attestation@1.1.0` (every 1.0.0 body is one), with exactly these fields:

| Field | Value | Encoding and rule |
|---|---|---|
| `issuer` | **the declarer**: a `did:web`, or a `did:kash` that a pinned, current trust list lists for `application/vnd.kash.attestation+json` | `PARTY_DID_PATTERN`. Anything else is `DECLARER_NOT_AN_ORGANISATION` |
| `kind` | `"assurance"` | else `DECLARED_KIND` |
| `outcome` | `"accepted"` | version 1 carries no other (§2.3); else `DECLARED_OUTCOME` |
| `reference` | `{"kind": "attestation", "sha256": <receipt>}`, those two members and no other | `sha256` is 64 lowercase hex: the SHA-256 of the receipt's signed payload bytes, for a record of truth (`payloadSha256`), or of a countersigned record's subject payload bytes (`recordHashOf`). An `id`, a `version` or another kind is `DECLARED_REFERENCE` |
| `statement` | exactly `Decided on the receipt this record names, under no published rule.` | else `DECLARED_STATEMENT` |
| `profile` | `"decision.declared/1"` | else `DECLARED_PROFILE` |
| `claimedAt`, `expiresAt` | ISO 8601, `expiresAt` after `claimedAt` | the declarer's own claim; a witness decides when it existed (§1.7 of the spec) |
| `credentialStatus` | optional: the declarer's own list | its address holds no email address (a URL is read for an email only, as everywhere in the kernel: `findPersonIdentity`), else `DECLARED_PERSON_IDENTITY` |
| `supersedes` | optional: the content id of the declarer's earlier declaration it corrects | the one record type's rule (same issuer, same kind, same counterparty: none) |
| `practice` | optional | |
| **absent** | `counterparty`, `counterpartyMandate`, `grade` | a second party is someone the decision would be about: `DECLARED_SUBJECT` |
| **absent** | `mandate` | the organisation signs as itself; a delegate's key may be a person's: `DECLARED_MANDATE` |
| **absent** | `reasons` | a reason could describe a person, and the format cannot tell: `DECLARED_REASONS` |
| **absent** | `contests`, `batch` | refused already by the one record type's rules on an assurance (`CONTESTS`, `BATCH_KIND`) |

**Its signatures:** every signature's `keyid` names the declarer (a `#fragment` apart), and the declarer's signature checks. Another key's signature, checked or not, is `DECLARED_SIGNERS`.

**Never a new tag, and no row changed.** The tag's registry row keeps its words. `FORMAT_REGISTRY` names no attestation profile, and this one is not added.

### 2.2 Organisations only

The block's three refusals, as the reader makes them:
- **One signed by a person's key.** The declarer must be *shown* to be an organisation, since the format cannot tell: a `did:web` (the format's convention: an organisation signing as itself on its own domain), or a `did:kash` listed by a pinned, current trust list for the tag (`lookupListing`). A `did:kash` with no such listing is refused, even if an organisation holds it. Refusing what nothing shows to be an organisation's also keeps a counter from counting keys anyone can make. A declaration signed under a mandate, or carrying any other key's signature, is refused too: a seat's key is a person's.
- **One whose subject is a person.** A declaration names no party but its declarer: no counterparty, no counterparty mandate, no grade. Its subject is one receipt, named by its hash. When the receipt is presented beside it, it must be a receipt (`RECEIPT_NOT_A_RECEIPT` otherwise): never a contest, which is the subject's own word, and never another declaration.
- **Any field that names or describes a person.** The statement is pinned, there are no reasons, and the reference carries a hash alone. The status list's address is read for a contact or an identifier, as a statement is. A `did:web` under a person's own domain breaks the format's convention in a way the format cannot see; that is conduct, as a seat's key is (§4 of the spec).

### 2.3 The outcome: `accepted`, in version 1

The field is d91's outcome, one of the four. **Version 1's reader admits `accepted` alone:**
- **`refused`** is a contest's, or a person's *no* (d91(a), 2026-11-20; d84 P3; d91(f): *a refusal carries a person-role signature*). This record is signed by an organisation as itself and never by a person, so it cannot carry one. An assurance cannot carry it anyway (`OUTCOME_FOR_KIND`).
- **`finding`** is a deviation in someone's work, which d43 has the doer countersign. A declaration has one signature.
- **`not-yet`** needs reasons (`REASONS`), which the format cannot keep from describing a person. A *not yet* on someone's receipt, kept by a third party, is also a trace of their not being accepted (d49's spirit; d41).

Widening is a later version's, on the founder's word (§7, Q2).

### 2.4 The rule: none cited, in version 1

The block asks for *the rule and its version where one was used, or a plain statement that none was*. The closed body holds one reference, and the receipt must be it, so a rule cannot also be carried without a new body version. That would be a format change to d91(a)'s *against a content-addressed reference*, under a registry row whose words are frozen. **Version 1 carries the plain statement only.** An organisation that decided under a published rule cannot truthfully sign it, so it does not declare in version 1. §7, Q1 asks how one would.

### 2.5 The reader

`@kashscript/attest/attestation`, new file `src/attestation/declared.ts`, exported from the subpath's index:

```ts
export const DECLARED_DECISION_PROFILE = "decision.declared/1";
export const DECLARED_DECISION_STATEMENT = "Decided on the receipt this record names, under no published rule.";

export type DeclaredDecisionFaultCode =
  | "DECLARED_PROFILE" | "DECLARED_KIND" | "DECLARED_OUTCOME" | "DECLARED_REFERENCE" | "DECLARED_STATEMENT"
  | "DECLARED_REASONS" | "DECLARED_SUBJECT" | "DECLARED_MANDATE" | "DECLARED_PERSON_IDENTITY"
  | "DECLARER_NOT_AN_ORGANISATION";

/** The profile's rules, on a body whose shape validates. Pure. `listed`: a pinned, current trust list lists the issuer for the tag. */
export function declaredDecisionFaults(body: AttestationBody, opts?: { readonly listed?: boolean }): readonly Fault<DeclaredDecisionFaultCode>[];

/** The shape (1.1.0), the one record type's rules, then the profile's: the conformance cases' reference. */
export function checkDeclaredDecision(value: unknown, opts?: { readonly listed?: boolean }): Checked<AttestationBody, AttestationFaultCode | DeclaredDecisionFaultCode>;

/** Whether a value is a record of truth whose payload says `decision.declared/1` (the CLI's dispatch). Never throws. */
export function isDeclaredDecision(value: unknown): boolean;

export interface DeclaredDecisionOptions {
  /** As `verifyAttestationRecord`'s: a `did:web` declarer's key comes from here (the caller fetches its DID document; this never does). Default: self-certifying keys only. As built: a self-certifying keyid resolves as itself wherever this has no answer for it, so a receipt's own parties check with no lookup. */
  readonly resolveKey?: (keyid: string) => VerifyKey | null;
  /** Trust lists already checked (`verifyTrustList`). A `did:kash` declarer must be listed by a pinned, current one. */
  readonly trustLists?: readonly TrustListReport[];
  /** The time a listing is read at. Default: the clock. */
  readonly nowSec?: number;
  /** The declaration this one corrects, when the checker holds it. */
  readonly superseded?: DsseEnvelope;
  /** The receipt it names, presented beside it, with any mandate the receipt's own check needs. */
  readonly receipt?: { readonly record: DsseEnvelope; readonly mandate?: DsseEnvelope; readonly counterpartyMandate?: DsseEnvelope };
}

export type DeclaredDecisionProblemCode =
  | RecordProblemCode | DeclaredDecisionFaultCode
  | "DECLARED_SIGNERS" | "RECEIPT_NOT_A_RECEIPT" | "RECEIPT_MISMATCH" | "RECEIPT_DOES_NOT_CHECK";

export interface DeclaredDecisionCheck {
  readonly ok: boolean;
  readonly body: AttestationBody | null;
  readonly contentId: string | null;
  /** The organisation that declares: the record's issuer, as one name. What the record says; shown only when ok. */
  readonly declarer: string | null;
  /** How it was shown to be an organisation: "did:web" or "trust-list", or null. */
  readonly declarerShownBy: "did:web" | "trust-list" | null;
  /** The receipt it was made on: the SHA-256 the reference names. */
  readonly receipt: string | null;
  /** The receipt's issuer, its producer, as one name: when the receipt was presented beside it, matches and checks. Else null. */
  readonly receiptIssuer: string | null;
  readonly outcome: AttestationOutcome | null;
  readonly problems: readonly { readonly code: DeclaredDecisionProblemCode; readonly message: string }[];
  readonly notChecked: readonly string[];
}

export function verifyDeclaredDecision(record: DsseEnvelope, opts?: DeclaredDecisionOptions): Promise<DeclaredDecisionCheck>;
```

**What `verifyDeclaredDecision` does, in order** (every problem it finds is listed; none hides another):
1. **The record of truth's own check**, `verifyAttestationRecord(record, {resolveKey, superseded})`: `MALFORMED`, `WRONG_TYPE`, `ATTESTATION_INVALID` (the shape and the one record type's rules, by code), `NOT_CANONICAL`, `ISSUER_SIGNATURE`, `SUPERSESSION`, and `MANDATE_MISSING` or `MANDATE_INVALID` for a cited mandate.
2. **The profile's rules** on the body, when its shape validates, even where step 1 found faults: §2.1's `DECLARED_*` and `DECLARER_NOT_AN_ORGANISATION`.
3. **The signers:** `DECLARED_SIGNERS` for any signature whose keyid does not name the declarer.
4. **The receipt, when presented:** a DSSE envelope under the attestation tag (else `RECEIPT_NOT_A_RECEIPT`), whose payload's SHA-256 is the reference's (else `RECEIPT_MISMATCH`), which passes `verifyAttestationRecord` with the same keys and its own mandates (else `RECEIPT_DOES_NOT_CHECK`, naming its codes), and whose kind is `receipt` (else `RECEIPT_NOT_A_RECEIPT`). Then `receiptIssuer` is its issuer, as one name.

**Its `notChecked`, always:** the witnessed time (the declarer's `claimedAt` is a claim); status (the declarer's list, read with attest's holder checks); **that the decision was made as declared** (a declaration is the declarer's own word; the machinery is warranted, never a fact, d91); **whether the declarer and the receipt's producer are independent** (two names can be one party; a signature shows a key, d26). And, when they apply: the receipt's issuer, when no receipt was presented; and, for a `did:web`, that the key the caller gave is the one its domain publishes today.

**A countersigned record is not read as the receipt in version 1.** The engines' receipts today are countersign bundles (the spec's §1.9), whose producer's side can be two parties: a doer's record that its organisation asked about. A declaration may still name one by `recordHashOf`. Presenting one is `RECEIPT_NOT_A_RECEIPT`, and the reader says what version 1 reads.

### 2.6 Telling a decision by the producer from one by someone else

The reader never decides it: it gives the two names, each canonical (`canonicalSignerOf`, or the `did:web` without its fragment). **A declaration is by someone other than the receipt's producer when it is `ok` and `declarer !== receiptIssuer`.** For RW-22:
- **A record of truth presented beside it:** compare the two values.
- **A countersigned record of the engine's own:** the engine holds it, so it reads the parties on the producer's side from its own book (attest's `readCountersigned(bundle).eligibleIssuers`: the subject's checked signers who are not its independent countersigners, and the requester whose signature checks), and counts a declaration only when its declarer is none of them.
- **Never counted:** a declaration that is not `ok`, or one whose receipt was not presented and is not the counter's own.
- **The counter cannot see two names that are one party** (a `did:web` and a listed `did:kash` held by one organisation). Counts are noised, then suppressed below 5, as RW-22's note says.

### 2.7 The worked example

`specs/attestation/examples/decision-declared/`, generated once by `packages/attest/scripts/declared-decision-example.ts` and never regenerated. Keys are made fresh and thrown away; every party is SAMPLE and every record `practice: true`.
- `receipt.body.json`, `receipt.dsse.json`: a SAMPLE agency's `client-signoff/1` receipt for a delivered milestone, accepted by the client's key at grade 1. Two signatures: the client's, then the agency's.
- `body.json`, `record.dsse.json`: the declaration of `did:web:fund.example`, a SAMPLE fund that pays on the agency's receipt. It is *accepted*, on the receipt's content address, with the pinned statement, `practice: true`, and a status entry on the fund's own list. It carries one signature, under the keyid `did:web:fund.example`.
- `context.json`: the public identifiers, the fund's public key in hex (its DID document's key, which a checker fetches itself), the receipt's content address and the two values the reader gives back.

**The bytes are in the dated note *as built*,** since the receipt's content address depends on keys made when the example is generated.

### 2.8 `attest verify`

A record of truth whose payload says `decision.declared/1` is read by `verifyDeclaredDecision`, before the one record type's own printing. `--key <hex>` gives a `did:web` declarer's Ed25519 key, held to the declarer's name. `--receipt <file>` presents the receipt. A listed `did:kash` declarer is read with `--trust-list <file>` and `--trust-publisher <did>`. It prints the declarer and how it was shown, the outcome, the receipt, the receipt's issuer and whether it is the declarer, the content id, each problem, what was not checked, and the plain layer. It exits 0 only when the check is `ok`.

### 2.9 What it does not do

It records no decision about a person and keeps no list of declarers. It looks up no one and calls nothing: a `did:web`'s key is the caller's to fetch. It adds nothing to the copies: a declaration is read as its record of truth, and nothing here asks for its SD-JWT form. It counts nothing (RW-22 does) and cites no rule (§2.4).

## 3. Step 2: a credential's own times

### 3.1 The texts, fetched on 2026-12-23 and quoted exactly

- **RFC 7519** (JSON Web Token), from rfc-editor.org:
  - §2, NumericDate: *"A JSON numeric value representing the number of seconds from 1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring leap seconds. This is equivalent to the IEEE Std 1003.1, 2013 Edition [POSIX.1] definition "Seconds Since the Epoch", in which each day is accounted for by exactly 86400 seconds, other than that non-integer values can be represented."*
  - §4.1.4: *"The "exp" (expiration time) claim identifies the expiration time on or after which the JWT MUST NOT be accepted for processing. The processing of the "exp" claim requires that the current date/time MUST be before the expiration date/time listed in the "exp" claim. Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew. Its value MUST be a number containing a NumericDate value. Use of this claim is OPTIONAL."*
  - §4.1.5: *"The "nbf" (not before) claim identifies the time before which the JWT MUST NOT be accepted for processing. The processing of the "nbf" claim requires that the current date/time MUST be after or equal to the not-before date/time listed in the "nbf" claim. Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew. Its value MUST be a number containing a NumericDate value. Use of this claim is OPTIONAL."*
  - §4.1.6: *"The "iat" (issued at) claim identifies the time at which the JWT was issued. This claim can be used to determine the age of the JWT. Its value MUST be a number containing a NumericDate value. Use of this claim is OPTIONAL."*
- **RFC 9901** (Selective Disclosure for JSON Web Tokens, November 2025), from rfc-editor.org; ADR-0044 cites it:
  - §4.3, in the Key Binding JWT's payload: *"iat: REQUIRED. The value of this claim MUST be the time at which the Key Binding JWT was issued using the syntax defined in [RFC7519]."*
  - §7.1, step 6: *"Check that the SD-JWT is valid using claims such as nbf, exp, and aud in the processed payload, if present. If a required validity-controlling claim is missing (see Section 9.7), the SD-JWT MUST be rejected."*
  - §7.3, step 5.e: *"Check that the creation time of the Key Binding JWT, as determined by the iat claim, is within an acceptable window."* Step 5.h: *"Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]."*
  - §9.7: *"An Issuer MUST NOT allow any content to be selectively disclosable that is critical for evaluating the SD-JWT's authenticity or validity."* It lists *"exp (Expiration Time)"* and *"nbf (Not Before)"* among the claims that *"SHOULD be considered as security critical"*, and goes on: *"Verifiers therefore MUST ensure that all claims they deem necessary for checking the validity of an SD-JWT in the given context are present (or disclosed, respectively) during validation of the SD-JWT."*
- **SD-JWT VC**, `draft-ietf-oauth-sd-jwt-vc-28` (30 November 2026, the datatracker's latest revision on 2026-12-23), from ietf.org; `specs/presentation.md` names it:
  - §2.2.2.3: *"The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed:"*, a list that holds `iss`, *"nbf: OPTIONAL. The time before which the Verifiable Digital Credential MUST NOT be accepted. See [RFC7519] for more information."*, *"exp: OPTIONAL. The expiry time of the Verifiable Digital Credential after which the Verifiable Digital Credential is no longer valid. See [RFC7519] for more information."*, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status`. And: *"iat: OPTIONAL. The time of issuance of the Verifiable Digital Credential. See [RFC7519] for more information."*, among the claims that *"MAY be included in Disclosures"*.
  - §2.4: *"If status is present in the verified payload of the SD-JWT, the status SHOULD be checked. A Verifier that does not check the status cannot detect that the Verifiable Digital Credential has been revoked or suspended and accepts that risk according to its policy."*
- **Token Status List**, `draft-ietf-oauth-status-list-22` (15 December 2026, the latest revision), from ietf.org; `specs/presentation.md` names it:
  - §5.1: *"iat: REQUIRED. As generally defined in [RFC7519]. The iat (issued at) claim MUST specify the time at which the Status List Token was issued."* *"exp: RECOMMENDED. As generally defined in [RFC7519]. The exp (expiration time) claim, if present, MUST specify the time at which the Status List Token is considered expired by the Status Issuer."* *"ttl: RECOMMENDED. The ttl (time to live) claim, if present, MUST specify the maximum amount of time, in seconds, that the Status List Token can be cached by a consumer before a fresh copy SHOULD be retrieved."*
  - §8.3, step 4.b: *"If the Relying Party has local policies regarding the freshness of the Status List Token, it SHOULD check the issued at claim (iat or 6)"*. Step 4.c: *"If the expiration time is defined (exp or 4), it MUST be checked if the Status List Token is expired"*.
- **RFC 8725** was not fetched. Nothing here rests on it.

### 3.2 Every time claim the reader meets

| Claim | Today | The standard | After KS-A1 |
|---|---|---|---|
| **issuer's `exp`** | Refused as `CREDENTIAL_EXPIRED` when `exp < now`, so it is still accepted in the second it names. Read from the processed payload, so a disclosed `exp` counts and a withheld one means no expiry. A value that is not a number is ignored. No leeway. Both modes | §4.1.4: *now* must be before it; a NumericDate. SD-JWT VC §2.2.2.3: never disclosed | **Refused when `now ≥ exp`.** Read from the issuer-signed payload only. A top-level disclosure named `exp` is `VALIDITY_CLAIM_DISCLOSED`, and a value that is not a finite number is `TIME_CLAIM_INVALID`. No leeway |
| **issuer's `nbf`** | Never read | §4.1.5: *now* must be after or equal to it; a NumericDate. SD-JWT VC: never disclosed | **Refused while `now < nbf`, as `CREDENTIAL_NOT_YET_VALID`.** No leeway, since the reader allows none for `exp`. Disclosed: `VALIDITY_CLAIM_DISCLOSED`. Not a finite number: `TIME_CLAIM_INVALID` |
| **issuer's `iat`** | Not read by the check (`linkabilityBetween` compares it) | §4.1.6 gives it no processing rule; SD-JWT VC lets it be disclosed | Unchanged: the standard leaves its use to the verifier |
| **the binding's `iat`** | A presentation's binding must be within `maxKbAgeSec` of `now`, either way (600 s by default); missing or not a number is `KEY_BINDING_STALE`. A held check judges it only when `maxKbAgeSec` is given | RFC 9901 §4.3: required. §7.3 step 5.e: *an acceptable window*, the verifier's | Unchanged: the window is the verifier's, and a missing one is already refused |
| **the binding's `exp`, `nbf`** | Never read | RFC 9901 §7.3 step 5.h: a valid JWT per RFC 7519, so §4.1.4 and §4.1.5 apply | **Judged wherever the binding's `iat` is:** `now ≥ exp` is `KEY_BINDING_EXPIRED`, `now < nbf` is `KEY_BINDING_NOT_YET_VALID`, a value that is not a finite number is `TIME_CLAIM_INVALID`. No leeway. No binding we make carries either |
| **a status token's times** (SD-JWT VC's `status`, the Token Status List) | The reader reads no Status List Token, and never fetches one | SD-JWT VC §2.4: *SHOULD*, by the verifier's policy. TSL §8.3: the token's `iat`, `exp` and `ttl` | Unchanged: status is the verifier's (§2 of `presentation.md` already says a verifier of the Token Status List alone sees no status here) |
| **the ecosystem's status list** (`credentialStatus`, a DSSE list aligned to W3C Bitstring Status List) | Not the SD-JWT reader's: `verifyStatusList` and `checkStatus` read `issuedAtUnix`, `validUntilUnix` and `ttl` | Neither a JWT nor a Status List Token, so neither text above applies | Unchanged. One finding is recorded in §3.5 |

**The order inside the reader:** the disclosures are checked as before. Then the issuer's `exp` and `nbf` are checked: neither disclosed, then each a NumericDate, then `exp`, then `nbf`. **A time reason is given only after the issuer's signature and every disclosure have checked,** which predicate's `readReceipt` already relies on for `CREDENTIAL_EXPIRED`. The binding's `exp` and `nbf` come after its signature, `sd_hash`, audience, nonce and `iat`. *Present* means the claim's name is in the payload, whatever its value, so `"exp": null` is refused.

### 3.3 Left to the verifier, and said so

- **Whether a time claim is required.** RFC 9901 §7.1's *"a required validity-controlling claim"* is the application's to name. The reader requires none, as before: a credential with no `exp` does not expire here.
- **Leeway.** RFC 7519 allows a little and requires none. The reader keeps none, for `exp` and now for `nbf`.
- **The binding's window**, and **the issuer's `iat`**: above.
- **Status**: above, and `checkStatus`.

### 3.4 The holder's export judges no credential's times

`analyseSdJwt` (`packages/attest/src/holder/export.ts`) checked a held credential at `nowSec: 0`, so that its `exp` was never judged there: the export judges `exp` itself, as the retention the issuer signed. **At time 0, `nbf` would be ahead for every credential that carries one.** So the reader's held mode takes a new option, `judgeCredentialTimes: false`. The issuer's `nbf` and `exp` are then not judged against the clock, and the report says so in a note. Their form is still checked: a NumericDate each, and neither disclosed. **The option is on the held mode's type alone, and a presentation ignores it at run time.** The export passes it, and so reads every held credential as it did, apart from §4's third and fourth inputs. *(Corrected on 2026-12-23, as built: the plan said "fourth and fifth".)*

### 3.5 Found on the way, and not built

- **The issuer's `aud`** (RFC 7519 §4.1.3; RFC 9901 §7.1 step 6 names it with `nbf` and `exp`) is not read. It is not a time claim, and no issuer here writes one. A block of its own can refuse an issuer JWT whose `aud` does not name the verifier.
- **A disclosed `cnf`, `status` or `credentialStatus`.** SD-JWT VC forbids disclosing `cnf` and `status`. The reader reads `iss` and `vct` from the signed payload only, but `cnf` and the status entry from the processed payload. An issuer that made the status entry disclosable would let a holder withhold it, and its status would then go unchecked. No issuer here does so. A block of its own can refuse each as `exp` is refused here.
- **A status list dated ahead.** `checkStatus` accepts a list whose `issuedAtUnix` is after the time checked, and `maxAgeSec` never finds such a list old. Only the list's issuer can sign one, but a key that leaked once could sign a list that stays *fresh* for good. A block of its own can refuse a list from the future.

## 4. Breaking for a caller: what is refused now that was read before

A reader that now refuses what it read before is a breaking change at alpha. **attest `0.3.0-alpha.12`** refuses:
1. **An SD-JWT checked in the very second its `exp` names.** It was accepted, and is now `CREDENTIAL_EXPIRED`.
2. **An SD-JWT whose issuer-signed `nbf` is after the time checked.** It was accepted, and is now `CREDENTIAL_NOT_YET_VALID`, except in a held check that passes `judgeCredentialTimes: false`.
3. **An SD-JWT whose issuer-signed `exp` or `nbf` is present and not a finite number:** a string, `null`, a boolean, an object, an array, or a number too large for a double, such as `1e400`, which JSON reads as Infinity. Its `exp` was ignored, or never expired, and its `nbf` was never read. It is now `TIME_CLAIM_INVALID`. *(The list of forms is completed on 2026-12-23, as built; the rule, present and not a finite number, is the plan's.)*
4. **An SD-JWT presented with a top-level disclosure named `exp` or `nbf`.** A disclosed `exp` was honoured. It is now `VALIDITY_CLAIM_DISCLOSED`, in every mode.
5. **A key binding, where its age is judged, whose `exp` is at or before the time checked, whose `nbf` is after it, or with either not a finite number.** It was accepted, and is now `KEY_BINDING_EXPIRED`, `KEY_BINDING_NOT_YET_VALID` or `TIME_CLAIM_INVALID`.
6. **In the holder's export,** a held SD-JWT of inputs 3 and 4 now fails as `SIGNATURE_INVALID`, the export's word for any credential that does not check, as `INVALID_DISCLOSURE` already did. Inputs 1, 2 and 5 do not fail there: the export judges no credential's times against the clock, and no binding's age. *(Corrected on 2026-12-23, as built: the plan said "One of inputs 1 and 2 does not fail".)*

**The failure reasons gain five members:** `CREDENTIAL_NOT_YET_VALID`, `TIME_CLAIM_INVALID`, `VALIDITY_CLAIM_DISCLOSED`, `KEY_BINDING_EXPIRED` and `KEY_BINDING_NOT_YET_VALID`. The held mode gains one option, `judgeCredentialTimes`. A caller that switches over `SdJwtFailureReason` exhaustively must name the new five. **Nothing an issuer here makes is refused:** no issuer in this repository writes `nbf`, discloses `exp`, or puts a time claim in a binding. **The engine and Indusland, when they re-pin,** must check their own issuers and tests for each input above. They should also look for any check made at a credential's exact `exp`.

`decision.declared/1` is new, and breaks nothing that exists.

## 5. Tests first, each committed failing before its code

- **Step 1** (`packages/attest/test/declared.test.ts`, the conformance cases in `specs/attestation/tck/decision.declared@1/cases.json`, and `test/declared-cli.test.ts`): the worked example checks and gives the two values. The same record without its receipt checks, with `receiptIssuer` null and a line saying so. Each `DECLARED_*` code, `DECLARER_NOT_AN_ORGANISATION`, `DECLARED_SIGNERS` and each `RECEIPT_*` code fails its own case. A `did:kash` declarer is refused without a pinned listing and checks with one. A declaration by the receipt's producer checks, and gives two equal values. The cases exercise every profile code, and `attest verify` reads the example.
- **Step 2** (`packages/attest/test/sd-jwt-times.test.ts`): `nbf` ahead, at `now` and behind; `exp` at, one before and one after `now`; each malformed form; a disclosed `exp` and a disclosed `nbf`; the binding's `exp` and `nbf`; the held option, and a presentation that cannot use it; the export's reading of a credential with `nbf` ahead.
- **At the end, each new guard is switched off by hand once,** its test is seen to fail, and it is restored. The dated note *as built* lists which.

## 6. The records

`specs/attestation/README.md` (a section, the example, the cases, and the changelog's v1.6) · `specs/presentation.md` (§3's note, and v1.4) · `docs/security/baseline.md` (there is no threat model document in this repository, so the nearest are the presentation row of the baseline's table, and a row added for a declared decision) · `packages/attest/README.md` · attest `0.3.0-alpha.12` · `ROADMAP.md` · `RUN-LOG.md` · this ADR in the public tree's include list, since the open spec links to it.

## 7. The founder's questions

- **Q1. A declaration under a published rule.** Version 1 cites none, since the one reference is the receipt (§2.4). **Recommendation:** wait for the first organisation without a desk that decides under a published rule. Then add `kash.attestation@1.2.0` with one optional public field, `rule: {id, version, sha256}`, allowed only under this profile, as 1.1.0 added `batch`. The registry row's words stay frozen, and the spec says which versions the tag carries. It is your decision, because it changes d91(a)'s *against a content-addressed reference*.
- **Q2. Outcomes beyond *accepted*.** **Recommendation:** none, until a real declarer asks. If one asks for *not yet*, it should come with a closed list of reasons about the receipt and never about a person, and be kept by the declarer alone. *Refused* stays a person's, and a contest's (d91(a), d84 P3).
- **Ruled here, and recorded:** a `did:web` alone shows an organisation, without a trust list. The trust list holds ecosystem issuers only, and the organisations RW-22 counts are mostly outside it. A `did:kash` needs a pinned listing.

## Consequences

### Positive
- RW-22 has a record to count that cannot carry a person, a refusal or a free word, and a reader that tells a producer's decision from another's by two values.
- A credential is no longer accepted before its `nbf`, or in the second its `exp` names, and a disclosed `exp` or `nbf` is refused, never honoured. *(Corrected on 2026-12-23, as built: the plan said "a holder can no longer drop an `exp` the issuer made disclosable", which is not so. A holder who withholds such a disclosure leaves no `exp` at all, and the credential then does not expire here: requiring one is the verifier's, §3.3.)*

### Negative / accepted trade-offs
- Version 1 cannot carry a rule, a *not yet* or the engines' countersigned records as the presented receipt.
- Six inputs are refused that were read before (§4).
- A held check gains a way not to judge a credential's times. Only the export uses it, and only the held type has it.

## Alternatives considered

- **A new tag, `application/vnd.kash.declared-decision+json`.** Lost: the block forbids it, and the registry is append-only.
- **Kind `receipt`, with the producer as counterparty.** Lost: a receipt is the other side's acceptance with two signatures (d41), and a declaration has one.
- **`kash.attestation@1.2.0` now, with a `rule` field.** Lost for version 1: it changes d91(a)'s one reference, under a frozen registry row (Q1).
- **Free `reasons`, scanned for identifiers.** Lost: a slug can describe a person without naming one (Q2).
- **The receipt as `supersedes`, so the rule could be the reference.** Lost: `supersedes` means a correction, and its check would read the receipt as one.
- **Leeway for `nbf`.** Lost: the reader allows none for `exp`, and the block asks for the same.
- **The export passing its own time and treating the two time reasons as passes.** Lost: a time reason comes before the key binding's check, so a held credential with a broken binding would pass in the export.

## Dated note 2026-12-23 — as built

Built in the same run by Claude Opus 5.5, test-first. Each failing test was committed alone, then the code that passes it. Nothing is pushed, published or tagged, and no registry row is added or changed.

### The commits, in order

| Commit | What |
|---|---|
| `b6f4335` | this ADR, the plan, committed alone |
| `9d90045` | step 2's failing tests, `packages/attest/test/sd-jwt-times.test.ts` (17 tests; run alone, 13 failed and 4 passed) |
| `06b9501` | step 2's code: `src/sd-jwt/sd-jwt.ts`, and `src/holder/export.ts` passing `judgeCredentialTimes: false` in place of `nowSec: 0` |
| `6e4e44c` | step 1's failing tests: `test/declared.test.ts`, the conformance cases `specs/attestation/tck/decision.declared@1/cases.json` (31) and the examples' listing in `test/attestation.test.ts` (the new file failed to load, since nothing it imports existed; the listing's test failed) |
| `5e16f82` | step 1's code: `src/attestation/declared.ts`, exported from `@kashscript/attest/attestation` |
| `3f9b52b` | the worked example, generated once by `scripts/declared-decision-example.ts` (which joins `tsconfig.test.json`) |
| `afd5fe2` | the CLI's failing tests, `test/declared-cli.test.ts` (6 tests under plain Node with the network off; 5 failed, 1 passed) |
| `4de5994` | the CLI's code: `src/bin/attest.ts` and `src/bin/plain.ts` |

The records follow: this note, the spec's §2.6a and v1.6, `specs/presentation.md` v1.4, the security baseline (with its public overlay), attest's README, the version, the public tree's include list and the roadmap.

### Where the build differs from the plan

- **The resolver (§2.5).** A caller's `resolveKey` is asked first, and where it has no answer, `resolveVerificationKey` (self-certifying keys only) is asked. Without this, a caller that hands in a `did:web` declarer's key would replace the default, and the receipt's own `did:kash` parties would not resolve. §2.5's comment is corrected in place.
- **What the check returns.** `DeclaredDecisionProblem` is a named interface, `{code, message}`. `body` and `declarerShownBy` are given whenever the payload reads and its 1.1.0 shape validates, whether or not the check is ok. `declarer` is given only when the check is ok, as planned. `contentId` is the payload's SHA-256 whenever the payload reads, even where the record of truth's own check gives none.
- **Two small refusals the plan did not name.** A receipt whose payload does not read is `RECEIPT_NOT_A_RECEIPT`. A signature whose `keyid` is not a string counts as another signer (`DECLARED_SIGNERS`).
- **`notChecked`.** The one record type's line on the counterparty's independence is left out of a declaration's list, since a declaration has no counterparty. The line on the declarer's and the producer's independence takes its place.
- **The CLI (§2.8).** `--key` is read as `attest verify` reads it elsewhere (hex, a host-key file or a JWKS). Its bytes are given only for a keyid whose name is the `did:web` declarer's, and are read as an Ed25519 key. A `did:web` declarer with a P-256 key is read by the library, which takes any `VerifyKey`, and not by the CLI. `--at` sets the time a trust list and a listing are read at. **A receipt's own mandates cannot be handed to the CLI;** the library takes them. So a receipt that cites a mandate prints `RECEIPT_DOES_NOT_CHECK`, naming `MANDATE_MISSING`.
- **A held check with `judgeCredentialTimes: false`.** When either time claim is present, the report carries the note *its nbf and exp were not judged against the clock (judgeCredentialTimes: false) — only their form was checked*.
- **Corrected in place, each marked there:**
  - §3.4: the export's exceptions are §4's third and fourth inputs, not its fourth and fifth.
  - §4 item 3: its list of forms is completed. The rule, *present and not a finite number*, is the plan's.
  - §4 item 6: inputs 1, 2 and 5 do not fail in the export.
  - *Positive*: a holder who withholds an `exp` the issuer wrongly made disclosable still leaves no `exp` at all. The plan said otherwise.

### Found on the way, and not built

- **A withheld `exp`.** The reader cannot tell an `_sd` digest that hides an `exp` from any other. So a credential whose issuer wrongly made `exp` disclosable, presented without that disclosure, carries no `exp` here and does not expire. A verifier that needs an expiry must require one (RFC 9901 §7.1 step 6's *required validity-controlling claim*, and §9.7). The reader has no option for that today. A block of its own can add one.
- **A report refused for time carries no holder and no key binding,** as `CREDENTIAL_EXPIRED`'s did before. So `attest verify` prints the binding as absent on such a report. This is unchanged.

### The worked example's bytes

Every party is SAMPLE and every record is `practice: true`. The keys were made fresh and thrown away, and the files hold public identifiers and signed bytes only.

- **The receipt** (`receipt.dsse.json`): a `client-signoff/1` *receipt · accepted* at grade 1, for an artefact `c4e1a7f3b9d5c2e8a6f0b4d7e3a9c5f1b8d2e6a4c0f7b3d9e5a1c8f2b6d4e0a7`.
  - issuer: `did:kash:G4o7cGMiATXuEU2K1yudXpD6Twzmr3mDbL22hBbSfep7`
  - counterparty: `did:kash:DdKcnuQ2nceoXgCBccTcygMuivqyuk7gLxVVUXayfpVh`
  - signatures: two, the counterparty's and then the issuer's
  - its content address, the SHA-256 of its 478 payload bytes: **`ebb56140b6f1028c4580f196bb206b13897cf1ba6787dcc96f485768e4df92d2`**
- **The declaration** (`record.dsse.json`): `payloadType` `application/vnd.kash.attestation+json`. Its payload is these 560 bytes, the RFC 8785 form of `body.json`:

  ```
  {"claimedAt":"2026-12-21T10:05:00Z","credentialStatus":{"statusListCredential":"https://fund.example/status/declarations/1","statusListIndex":"4096","statusPurpose":"revocation","type":"BitstringStatusListEntry"},"expiresAt":"2028-12-21T10:05:00Z","issuer":"did:web:fund.example","kind":"assurance","outcome":"accepted","practice":true,"profile":"decision.declared/1","reference":{"kind":"attestation","sha256":"ebb56140b6f1028c4580f196bb206b13897cf1ba6787dcc96f485768e4df92d2"},"statement":"Decided on the receipt this record names, under no published rule."}
  ```

  - its content id: **`6dcf3748f062c551fcffbbe6a528bd13115e101d32ed8834f9a225dbb37e6572`**
  - one signature: `keyid` `did:web:fund.example`, `sig` `foJcjzfOS8ifrOuDUP67hc1lGG9gEH80LsjIuXj9gawrSkJ6gi3zM8/SlrPuGTYArS9Q14I787KifvD6VZQ9CQ==`, Ed25519 over `PAE(payloadType, payload)`
  - the fund's public key, which its DID document would publish: `0aa0c986c94f4ba549d7b1512975b5d0e3ea8128a9bd520bb6aa85d2fc4fdafe`
- **The two values** `verifyDeclaredDecision` gives back, with the fund's key and the receipt beside it:
  - declarer: `did:web:fund.example`
  - receiptIssuer: `did:kash:G4o7cGMiATXuEU2K1yudXpD6Twzmr3mDbL22hBbSfep7`

  They differ, so this is a decision by someone other than the receipt's producer.

`attest verify specs/attestation/examples/decision-declared/record.dsse.json --key 0aa0…fafe --receipt …/receipt.dsse.json`, under plain Node with the network off, exit 0:

```
Declared decision (decision.declared/1, application/vnd.kash.attestation+json)
  declarer           : did:web:fund.example (a did:web: an organisation signing as itself on its own domain)
  attests            : assurance — accepted (practice)
  statement          : Decided on the receipt this record names, under no published rule.
  receipt            : ebb56140b6f1028c4580f196bb206b13897cf1ba6787dcc96f485768e4df92d2
  receipt's issuer   : did:kash:G4o7cGMiATXuEU2K1yudXpD6Twzmr3mDbL22hBbSfep7 — another name than the declarer's
  content id         : 6dcf3748f062c551fcffbbe6a528bd13115e101d32ed8834f9a225dbb37e6572
  not checked        : the witnessed time — claimedAt is the signer's claim; the trust log decides when it existed (§1.7)
  not checked        : status — the issuer's status list, read with attest's holder checks
  not checked        : that the decision was made as declared — a declaration is its declarer's own word; the machinery is warranted, never a fact (d91)
  not checked        : whether the declarer and the receipt's producer are independent — two names can be one party, and a signature shows a key, not who holds it (d26)
  not checked        : that the key given for did:web:fund.example is the one its domain publishes — this reader fetches nothing
  who signed         : did:web:fund.example
  what was checked   : the declarer's signature over a canonical body, and its rules: one organisation's own word on one receipt, with no other party, no codes and the pinned words; the receipt handed in: the one it names, a record of truth that checks
  does not prove     : who holds a key, or whether what it signed is true; that the decision was made as declared; whether the declarer and the receipt's producer are one party; when it was made — the times in it are the declarer's own; that the key given is the one its domain publishes
RESULT: PASS
```

### Each new guard, switched off by hand once

Each guard was switched off by a script in the session's scratch folder, outside the repository. The script changed one exact text, ran the guard's test file alone, and restored the file. After all 27 runs, `git status` showed the tree unchanged, and the CLI's bundle was rebuilt from the restored source, where `test/declared-cli.test.ts` passed again (6 pass, 0 fail). **Every one failed its test when switched off.**

| Guard switched off | Test file | Counts | What failed |
|---|---|---|---|
| the issuer's `nbf`: `CREDENTIAL_NOT_YET_VALID` | `sd-jwt-times` | 13 pass, 4 fail | `nbf` ahead, held and presented · a time reason only after the signature and every disclosure · a fractional NumericDate · a presentation ignores `judgeCredentialTimes` |
| the issuer's `exp` at its own second (`now >= exp`, back to `now > exp`) | `sd-jwt-times` | 16 pass, 1 fail | refused from the second it names |
| the issuer's `TIME_CLAIM_INVALID` | `sd-jwt-times` | 13 pass, 4 fail | each malformed form · `1e400` · their form is still checked under `judgeCredentialTimes: false` · the export refuses a malformed or disclosed `exp` |
| `VALIDITY_CLAIM_DISCLOSED` | `sd-jwt-times` | 14 pass, 3 fail | a disclosed `exp` or `nbf`, held and presented · its form under `judgeCredentialTimes: false` · the export |
| the binding's `KEY_BINDING_EXPIRED` | `sd-jwt-times` | 15 pass, 2 fail | a presentation's binding times · a held check judges them only with `maxKbAgeSec` |
| the binding's `KEY_BINDING_NOT_YET_VALID` | `sd-jwt-times` | 16 pass, 1 fail | a presentation's binding times |
| the binding's `TIME_CLAIM_INVALID` | `sd-jwt-times` | 16 pass, 1 fail | a presentation's binding times |
| the binding's times only where its age is judged (judged always) | `sd-jwt-times` | 16 pass, 1 fail | a held check judges them only with `maxKbAgeSec` |
| a presentation ignores `judgeCredentialTimes` (honoured in a presentation) | `sd-jwt-times` | 16 pass, 1 fail | a presentation cannot use it |
| the export's `judgeCredentialTimes: false` (back to `nowSec: 0`) | `sd-jwt-times` | 16 pass, 1 fail | a held credential whose `nbf` is ahead still checks in the export |
| `DECLARED_PROFILE` | `declared` | 46 pass, 3 fail | three conformance cases: no profile, another job's, another version |
| `DECLARED_KIND` | `declared` | 47 pass, 2 fail | two cases: a receipt, a finding |
| `DECLARED_OUTCOME` | `declared` | 43 pass, 6 fail | five cases (a finding, an assurance's finding, *not yet* with and without reasons, *refused*) and the reader's test that the profile's rules are read where the one record type's fail |
| `DECLARED_REFERENCE` | `declared` | 45 pass, 4 fail | four cases: an artefact, a rule, the receipt with a version, the receipt by a book's id |
| `DECLARED_STATEMENT` | `declared` | 46 pass, 3 fail | three cases: other words, a name, a contact |
| `DECLARED_REASONS` | `declared` | 47 pass, 2 fail | two cases: reasons on a *not yet*, reasons on an acceptance |
| `DECLARED_SUBJECT` | `declared` | 46 pass, 3 fail | three cases: a counterparty, a grade, a counterparty's mandate |
| `DECLARED_MANDATE` | `declared` | 47 pass, 2 fail | the case and the reader's test |
| `DECLARED_PERSON_IDENTITY` | `declared` | 48 pass, 1 fail | a status list whose address holds an email address |
| `DECLARER_NOT_AN_ORGANISATION` | `declared` | 46 pass, 3 fail | two cases (a `did:kash` with no pinned list, with no listing at all) and the reader's `did:kash` test |
| a listing counts only from a pinned list (`listing?.pinned === true`, loosened to any listing) | `declared` | 48 pass, 1 fail | the reader's `did:kash` test |
| `DECLARED_SIGNERS` | `declared` | 48 pass, 1 fail | another key's signature, checked or not |
| `RECEIPT_NOT_A_RECEIPT`, not under the attestation tag (the tag's test dropped) | `declared` | 48 pass, 1 fail | the reader's test that a declaration, a trust list or a countersigned record presented as the receipt is refused |
| `RECEIPT_MISMATCH` | `declared` | 48 pass, 1 fail | the reader's test of a receipt that is not the one named |
| `RECEIPT_DOES_NOT_CHECK` (loosened to a body that reads) | `declared` | 48 pass, 1 fail | the reader's test of a receipt that does not check, with and without its mandate |
| `RECEIPT_NOT_A_RECEIPT`, not a receipt's kind | `declared` | 48 pass, 1 fail | the same test as the tag's row |
| the CLI's `--key` held to the declarer's name (given for any keyid, so the fund's key is handed in for the receipt's own `did:kash` keyids too) | `declared-cli` | 5 pass, 1 fail | the worked example with the fund's key and its receipt (exit 0) |

The failing names are bun's own, shortened here. Each guard was switched off by turning its condition false, or by loosening it as the table says.

### What the engine and Indusland meet when they re-pin

Their working trees were read on 2026-12-23, read-only.
- No issuer in `Duedale 2.0` or `Indusland 2.0` writes `nbf`.
- Each SD-JWT issuer there writes `exp` as a number in the clear:
  - the engine's practice kit and the policy door's packets
  - the booking and page copies, through attest's `copyClaimsOfCountersigned`
  - Indusland's desk testkit
- No code there switches over `SdJwtFailureReason`.
- Both pin attest `0.3.0-alpha.11`.

What remains for them is §4's list. In particular, a reading made at a credential's exact `exp` second is now refused. The engine's desk recomputes *as of* a packet's arrival and reads receipts *as of their decision's day* (`packages/desk/src/recompute.ts`, `answers.ts`). Its tests should be run once on the re-pin, as every re-pin's are.

### The end checks, once each, at `7bb9eaf`

| Check | Result, as seen |
|---|---|
| `bun scripts/test-packages.ts --only attest` | passed: 961 pass, 0 fail, across 50 files (102.9 s, with the tests' type check) |
| `--only predicate` | passed: 409 pass, 0 fail, across 30 files, against the workspace's attest. `@kashscript/attest` resolved to `packages/attest`, at `0.3.0-alpha.12` |
| `--only wallet` | passed: 320 pass, 3 skip, 0 fail, across 25 files, against the same attest. The three skipped tests are ones earlier blocks left skipped: two `FOUNDER'S:` (TM-29r) and one `NEXT:` (TM-29y's fresh read) |
| attest's `tsc --noEmit -p tsconfig.json` | exit 0, no output |
| `bun scripts/check-boundary.ts` | *licensing/publishing boundary OK* |
| `bun run check:kash-floor` | *the floor holds, with 5 waiver(s)*, the five already there |
| `bun scripts/export-public-tree.ts <a scratch folder>` | 1,156 files from `7bb9eaf`, then 10 overlay files: *1166 files; nothing closed; links resolve; trusted publishing lists every open package*. ADR-0050, the example's five files and `tck/decision.declared@1` were in the tree. The folder was deleted |

No dependant's test was changed: predicate's and the wallet's suites passed as they were. The wallet's version and source are unchanged.

## Dated note 2026-12-23 — the fresh read

An adversarial read of `17d313c..8fb306c` by a session that built none of it (Claude Opus 5.5, alone), which wrote its own findings before reading the note *as built* above. Each hole it closed has a failing test committed alone, then the fix; each guard was switched off by hand once and its test failed. The tests are `packages/attest/test/ks-a1-read.test.ts` and `packages/predicate/test/ks-a1-read.test.ts`. No registry row, format id or refusal code was added or renamed, and attest stays `0.3.0-alpha.12`.

**Closed:**
- **A signature under the declarer's own name that does not check rode along** (`2901360`, fix `9a953a8`). DSSE accepts an envelope when one signature verifies, so a junk entry whose keyid is the declarer's with a fragment, and whose `sig` is any bytes, passed, and both could carry a person's name. Now every signature under the declarer's name must check, or it is `DECLARED_SIGNERS`. Where none checks, `ISSUER_SIGNATURE` says so alone.
- **A pinned entry scoped to references listed a `did:kash` declarer** (`7044716`, fix `3f0d73a`). The lookup was made with no reference, so the entry's scope was never read. A declaration's reference is a receipt, which no scope by reference id names. Now only an entry whose scope names no references shows a declarer, and a sanction in any pinned list still stands over every listing.
- **A declaration past its `expiresAt` passed, and no line said its end was not read** (`368cc6c`, fix `fbacab0`). Its `notChecked` now names it. The one record type's own check judges no record's end either; that is unchanged.
- **attest's own `issueSdJwt` made `exp` and `nbf` disclosures** (`1fedc1e`, fix `5d1f259`). Withheld, the reader sees no time claim at all (§3.5's *withheld exp*), so it now refuses either as selectively disclosable. No issuer in this repository passed one. The time tests that hand the reader such a credential now build it by hand, with their assertions unchanged.
- **predicate's `readReceipt` counted an expired credential, held and presented with no key binding** (`f2d80e3`, fix `12463bf`). attest returns `CREDENTIAL_EXPIRED` before it reads any binding. `readReceipt` took that reason as *judged below by its expiry*, but its own expiry reads an integer `exp` only. A fractional `exp`, a NumericDate to this reader, then set no expiry there, and the receipt counted. Now the reason is let through only where predicate's own reading finds it expired. This is older than KS-A1, but KS-A1 names a fraction a valid NumericDate. predicate's version is unchanged.

**Written down, not built** (each a skipped `NEXT:` test in `f03d8fc`, run unskipped once, where it failed on its assertion):
- A declaration not marked practice, on a practice receipt presented beside it, passes. A new code would be needed; that is the founder's.
- An issuer payload that names `exp` twice is read by its last member. RFC 7519 §4 allows that, but a reader that keeps the first sees an expired credential. The recommended fix is to refuse a duplicate name as `MALFORMED_SD_JWT`.
- A `did:kash` declarer's signature checks under any fragment, so a keyid can carry free words. The recommended fix is the bare `did:kash`, or a `did:web` fragment the caller's resolver answered.
- An envelope or a signature object with members DSSE does not define passes, and they are signed by no one. The recommended fix is for the declared reader to refuse them.
- Any `did:web` shows its declarer to be an organisation, including one whose path segments name someone on a shared host. This is §2.2's convention, and is the founder's to narrow.
- In the holder's export, a fractional `exp` sets no retention ceiling (`isInt`), so retention past it is never refused. The recommended fix is to read any NumericDate as its ceiling second.
- Also seen, with no test: a pinned list that names a `did:kash` as a key of another issuer, with other key bytes, still lists it (`lookupListing` matches the keyid alone, kernel-wide). `attest verify` cannot take a key for a `did:web` receipt issuer, so such a receipt prints `RECEIPT_DOES_NOT_CHECK`.

**Not confirmed in the note *as built*:** that `--key` is read "as `attest verify` reads it elsewhere (hex, a host-key file or a JWKS)". For a declared decision, a JWKS file stops the CLI with *Hex string must have even length* and exit 2. It fails closed: only the Indus token's path reads a JWKS. Neither the engine's nor Indusland's trees were read by this session.

**The end checks, once each, after the fixes:** attest 965 pass, 6 skip (the six `NEXT:`), 0 fail across 51 files · predicate 410 pass, 0 fail across 31 files · the wallet 320 pass, 3 skip, 0 fail across 25 files · attest's `tsc --noEmit -p tsconfig.json` exit 0 · `check-boundary` OK · `check:kash-floor` holds, with its five waivers.

## Dated note 2026-12-24 — KS-A1b, the plan

KS-A1b (`KASHSCRIPT-SESSIONS-2026-11-07.md`) builds what the fresh read wrote down and the governance session ruled on the founder's delegation, so that attest is published once. This note is committed alone, before any code, and is adopted as recommended in the same run. attest stays `0.3.0-alpha.12`, which is not published. No row of the DST registry, no frozen identifier and nothing of the wallet's changes. **Step 4 was ruled again on 2026-12-24,** after DSSE's own text was read: the block's `DECLARED_ENVELOPE` refusal is not built.

### The texts, fetched on 2026-12-23 and quoted exactly

- **DSSE**, `envelope.md` version 1.0.2 (10 May 2024), from `https://raw.githubusercontent.com/secure-systems-lab/dsse/master/envelope.md`, *Parsing rules*: *"Producers, or future versions of the spec, MAY add additional fields. Consumers MUST ignore unrecognized fields."* And: *"The following fields are REQUIRED and MUST be set, even if empty: `payload`, `payloadType`, `signature`, `signature.sig`."* *"The following fields are OPTIONAL and MAY be unset: `signature.keyid`. An unset field MUST be treated the same as set-but-empty."*
- **RFC 7519** §4, from rfc-editor.org: *"The Claim Names within a JWT Claims Set MUST be unique; JWT parsers MUST either reject JWTs with duplicate Claim Names or use a JSON parser that returns only the lexically last duplicate member name, as specified in Section 15.12 ("The JSON Object") of ECMAScript 5.1 [ECMAScript]."* **RFC 7515** §4 says the same of the JOSE header: *"The Header Parameter names within the JOSE Header MUST be unique; JWS parsers MUST either reject JWSs with duplicate Header Parameter names or use a JSON parser that returns only the lexically last duplicate member name, as specified in Section 15.12 ("The JSON Object") of ECMAScript 5.1 [ECMAScript]."*
- **SD-JWT VC**, `draft-ietf-oauth-sd-jwt-vc-28` (30 November 2026) §2.2.2.3, from ietf.org: *"The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed:"*, a list of `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status`. `sub` and `iat` *"MAY be included in Disclosures"*.

### Searched before any code

- **Step 2, tokens that name a member twice, in this repository.** A scanner read every string shaped like a JWS or an SD-JWT: 2,597 of them in 3,370 files, 5,244 JSON segments. **None names a member twice.** The scanner was tried on a planted token first, and found each planted name. Only two tests write a token's JSON by hand: the `NEXT:` test itself, and `sd-jwt-times.test.ts`, which names each member once. Every issuer here writes its JSON with `JSON.stringify`, which cannot repeat a name.
- **Step 4, envelopes with a member DSSE does not define, in this repository:** 743 envelopes in 1,566 JSON files. **None has one.** The engine's and Indusland's envelopes were not scanned: this block's brief lets it read those trees for step 6 alone.
- **Step 6, issuers that disclose `iss`, `vct`, `cnf` or `status`,** in this repository and, read only, in the engine's and Indusland's. **None does.** The names disclosed here are `reference`, `statement`, `claimedAt`, `record`, `mandate`, `supersedes`, `contests`, `reasons`, `rows`, `reliedOn`, `decidedBy`, `decidedAt`, `contestUntil`, `refusal`, the array `restsOn`, and tests' own words. The engine's are the same, with its practice desk's `level` and `assessedOn`; none of its rules' claim paths names one of the four. Indusland's desk discloses a decision's.

### The steps

| Step | What changes | The refusal | What an existing caller could meet |
|---|---|---|---|
| **1. Practice** | When the receipt is presented, is the one named, checks and is a receipt: a declaration not marked `practice` on a receipt marked `practice` is refused. `receiptIssuer` is still given. When no receipt is presented, a declaration not marked practice says in `notChecked` that this was not read. A practice declaration reads as practice on any receipt, as today | **`DECLARED_ON_PRACTICE`**, new: `RECEIPT_DOES_NOT_CHECK` and `RECEIPT_MISMATCH` say the receipt is wrong, and here the receipt is right | A real declaration on a practice receipt, which passed |
| **2. A name twice** | `verifySdJwt` alone reads the JSON text of the issuer's header and payload, of each disclosure, and of the key binding's header and payload, and refuses any object at any depth that names a member twice. Names are compared as a parser reads them, so `"exp"` and `"\u0065xp"` are one name. `decodeJws` and `parseSdJwt`, which other readers use, do not change | `MALFORMED_SD_JWT` for the issuer's token, before anything else is judged. `INVALID_DISCLOSURE` and `KEY_BINDING_INVALID` for the other two: they are the reader's codes for a malformed disclosure and a malformed binding | An SD-JWT with a repeated name, which was read by its last value. None of ours |
| **3. The bare name** | A signature is the declarer's only when its `keyid` is the declarer's DID exactly, or, for a `did:web`, that DID with a fragment for which the caller's own `resolveKey` answered that exact keyid. A self-certifying key answers for no fragment | `DECLARED_SIGNERS`, as for any other key | A `did:kash` declarer signing under a fragment, or under the `did:key` of the same key. A `did:web` fragment the caller's resolver does not answer for |
| **4. The envelope** | Below | `MALFORMED`, existing, for a member DSSE defines that is named twice. A wrong type stays as today: `MALFORMED`, `WRONG_TYPE`, or `DECLARED_SIGNERS` for a signature entry | Below |
| **5. A held `exp`** | The holder's export reads any finite `exp` as the whole second at or before it, as the retention's ceiling | `RETENTION_EXTENDED`, existing | A held credential whose `exp` is a fraction, held past it or with no end. The wallet's source does not move and reads whole seconds only, so it now refuses such a credential at the handoff. It kept one with no end before |
| **6. Never disclosed** | `iss`, `vct`, `cnf` and `status` join `exp` and `nbf` in one list. The reader refuses a top-level disclosure named one. `issueSdJwt` refuses to make one, in `sdProperties` and in `sdArrays` | `VALIDITY_CLAIM_DISCLOSED`, whose words widen from the two times to the specification's list. Its name stays: KS-A1 added it to this same unpublished version, and nothing outside attest names it. The issuer throws | An SD-JWT with `vct`, `cnf` or `status` as a disclosure and not in the clear, which was read. One disclosed beside the same claim in the clear was `INVALID_DISCLOSURE` already, and a disclosed `iss` alone was `ISSUER_KEY_UNRESOLVED`; both stay |
| **7. The CLI** | `attest verify <declaration> --receipt <file> --receipt-key <hex or file>`: a `did:web` receipt issuer's Ed25519 key. The reader takes `receipt.resolveKey`, asked for the receipt alone, so that the second key never answers for the declaration. `--key` is a key for the declarer's bare name, and for a fragment only in a file that names it, `<keyid> <hex>` (step 3). A JWKS, or anything that is no Ed25519 key, stops the CLI with a plain message and exit 2 | none: usage errors, exit 2 | A declaration under a `did:web` fragment, checked with a bare `--key` |
| **8. predicate** | `0.3.0-alpha.14`: the read's fix to `readReceipt`, and step 4 in `buildPacket` | — | The two steps' own rows |

**Step 4, as ruled on 2026-12-24.** DSSE's sentence wins: a stranger's reader of the standard ignores a member it does not know, so this one does too (d71; d91). There is no refusal for an envelope with extra members, and no `DECLARED_ENVELOPE`. **An unrecognised member of an envelope, or of a signature entry, is ignored: never read, shown, reported, kept, exported or hashed.** Wherever attest compares, keeps, writes again or hashes an envelope, it is **the bare form**: `payloadType`, `payload`, and `signatures`, each `{keyid, sig}`. So bytes nobody signed cannot ride along with a record, and cannot change what it is.
- **`bareEnvelope`** (`dsse.ts`) makes the form. An unset `keyid` is written empty, as DSSE treats them the same. An entry that is not an object, or has no `sig`, is no signature and is left out.
- **Where it applies:** the record id (`recordIdOf`: an envelope, a countersign bundle's subject, a session's events) · the holder's export (`serializeHolderExport`: those three, the trust lists and the status lists) · a page's sealed artefact, and the artefact a page shows · a session line the other party signs (`cosignSessionEvent`) · the trust log's stored checkpoints · a status list a caller fetches · predicate's packet to a door (`buildPacket`: the artifact and its mandate).
- **Refused still: a member DSSE defines, named twice.** Two readers would take two records from it. A parsed object can no longer say so, so **`parseEnvelope`** (`dsse.ts`) reads the text and throws attest's existing `MALFORMED_ENVELOPE`. `verifyDeclaredDecision` takes the text as well as an object and gives `MALFORMED`. The CLI passes the text.
- **attest's envelope reader was already lenient** for every record type (`verifyEnvelope` reads the members it knows), so no earlier strictness is touched.
- **What an existing caller could meet:** an artifact whose envelope carries extra members has a new record id. A manifest, a `kash-artifact` binding or a disclosed `restsOn` hash made over the extras by an earlier version no longer matches: `RECORD_ID_MISMATCH`, a binding that does not name the record, `ATTACHMENT_NOT_BOUND`. An envelope with no extra member keeps its id and its bytes. None with one was found here.
- **Not reached:** the wallet's own store keeps an artifact as it was handed over, extras included, since its source does not move here. What leaves the wallet, an export or a packet, is bare. The `kash` and `identity-server` packages, which also carry an envelope on, are listed for a block of their own.

### Tests, and the conformance cases

Each step's failing test is committed before its fix. Five of the six `NEXT:` tests run, each renamed to what then holds; the fifth, a `did:web` whose path names someone, stays skipped, since it is the founder's. Each new guard is switched off by hand once, and its test is seen to fail. The body cases in `specs/attestation/tck/decision.declared@1/cases.json` do not change. A second file beside them, **`records.json`**, holds signed declarations with the public keys a checker is given, and covers each new refusal of the declared reader: `DECLARED_ON_PRACTICE`, the bare name, a member named twice, and an envelope with extra members that checks as if they were not there, under the same record id. Its keys are made once and thrown away.

### Not built here, and written down

- SD-JWT VC's *"including any of their subclaims"*, and its `vct#integrity` and `aka_vcts`: the block names four claims, and the reader still reads a disclosure nested inside `cnf` or `status`. The ecosystem's own `credentialStatus` is no registered claim.
- A repeated name anywhere else a JWS is read: a door's request, a decision, a packet's `kash-artifact` binding, an Indus token.
- The founder's three, and the four things the block leaves for one of their own.

## Dated note 2026-12-24 — KS-A1b, as built

Built by one session with no helpers. Claude Opus 5.5 read the texts and ran the searches on 2026-12-23. Claude Opus 5.6 wrote the plan above and built all eight steps on 2026-12-24. Every fix has its failing test committed before it. Nothing is pushed, published or tagged. No row of the DST registry, no frozen identifier and nothing of the wallet's changed. attest stays `0.3.0-alpha.12`, and predicate is `0.3.0-alpha.14`.

### The commits, in order

| Commits | What |
|---|---|
| `25bc2db` | the run log's entry, opened when the first sitting was cut; nothing built |
| `ab46a4b` | the plan above, committed alone |
| `11d943b`, then `f4e0468` | step 1, practice: the failing test, then the code |
| `fafa8e3`, then `1bb91d5` | step 2, a name twice |
| `74c0f14`, then `41da469` | step 3, the bare name |
| `78644c7` and `c151a73`, then `0001839` | step 4, what DSSE does not define |
| `ee5c7cd`, then `155d002` | step 5, a held `exp` |
| `58a2a8a`, then `855d4d1` | step 6, what is never disclosed |
| `3df7399`, then `dd9bd44` | step 7, the command line |
| `939e1ae`, then `55f52c8` | the signed conformance cases |
| `1c6cd0e` | step 8, predicate `0.3.0-alpha.14` |
| `f8ef2b1`, then `a09e4d9` | two faults of this block's own, below. `f8ef2b1` holds the failing tests, though its message repeats step 8's by mistake: no commit here is amended |

The records follow: this note, the specs, the security baseline, attest's README, the ADR index, the roadmap and the run log.

### Step 4, on DSSE's own sentence

The block first asked for a refusal, `DECLARED_ENVELOPE`. DSSE's `envelope.md` 1.0.2, at `https://raw.githubusercontent.com/secure-systems-lab/dsse/master/envelope.md`, says: *"Producers, or future versions of the spec, MAY add additional fields. Consumers MUST ignore unrecognized fields."* The governance session ruled on 2026-12-24 that this wins. So an envelope with extra members checks as it would without them, and nothing of them is read, shown, reported, kept, exported or hashed. No reader became stricter: `verifyEnvelope` ignored such members already, for every record type.

### Two faults of this block's own, found at the end and closed

At the end, this block's own promises were tried by hand against the built code. Two trials went wrong.
- **A disclosure inside a signed member named `__proto__` was read as the credential's own.** The SD-JWT reader rebuilt the claims by assignment, and an assignment to that name sets an object's prototype. So a `cnf` disclosed inside it named the holder, and a `status` disclosed there was a claim, which got round step 6. The rebuilding is older than this block, and step 6's promise is not. Each member is now defined and never assigned, so one with that name is a member like any other.
- **`parseEnvelope`, which step 4 added, was slow on a text made to be.** It copied the whole path of every repeated name, so 160 KB of repeats, each 20,000 levels deep, took 14.6 seconds on a busy machine. It now asks the scan for no path longer than DSSE's own members, and the same text takes 32 ms.

### Corrected: `--key` never read a JWKS for a declaration

The note *as built* of 2026-12-23 says that `--key` *"is read as `attest verify` reads it elsewhere (hex, a host-key file or a JWKS)"*. For a declaration, that was not so. A JWKS stopped the command with a hex library's words, exit 2: *Hex string must have even length* in the fresh read, and *Hex string contains non-hex characters.* in this block's failing test. Since `dd9bd44`, `--key` and `--receipt-key` each take an Ed25519 public key: 64 hex characters, or a file that holds them, alone or after the one keyid they answer for (`<keyid> <hex>`). Anything else, a JWKS included, stops with two plain lines that say this and repeat nothing of the file, exit 2.

### Where the build differs from the plan

- **Step 2.** The holder's export gives the reader's own words for a token it cannot read, so a holder learns that a member was named twice.
- **Step 3.** The caller's resolver is asked once for each keyid, so the answer that lets a fragment stand is the key its signature is checked with. A resolver that throws has given no answer.
- **Step 4.**
  - More places hold the bare form than the plan names: the rule and the adoption that predicate reads, both again in the request it opens, and the signed head in a packet's witness.
  - `bareArtifact` is exported from `@kashscript/attest/holder`, so a wallet can keep an artifact in the form it will export.
  - An entry whose `keyid` is neither a string nor null is no signature, and is left out. A `keyid` of null is written empty, as an unset one is.
  - A held record whose one `keyid` is not a string is reported with no issuer. The value was handed back before.
  - The export still looks for a private key inside a member it ignores, since the file it reads would carry one. Its note names the envelope and never the member.
- **Step 7.**
  - The receipt, too, may be given as its text.
  - When a party of the receipt is a `did:web`, `notChecked` says that its key is the caller's to vouch for. It names no one, since the counterparty is never given back.
  - `--receipt-key` with no `--receipt` is a usage error.

### The signed conformance cases

`specs/attestation/tck/decision.declared@1/records.json` holds 18 signed cases beside the 31 bodies of `cases.json`, which do not change. They hold every refusal this block added to the declared reader. `packages/attest/scripts/declared-decision-records.ts` wrote them once, and its keys were thrown away. A second reader, which uses nothing of attest's (Node's own crypto, with DSSE's PAE, base58 and the bare form written by hand), checked every signature in the file as the cases say it stands and recomputed the three record ids they give.

### Each new guard, switched off by hand once

A script outside the repository changed one exact text, ran the guard's tests alone, put the file back byte for byte, and listed what failed. **Of 83 guards, 82 failed a test.** The other is an equivalent change: comparing a manifest's end with the fraction itself, and not with the whole second before it, gives the same answers, since a manifest's end is a whole second. Two failed nothing at first (a page's sealed artefact in step 4, and a disclosure's depth in step 6), so their tests were made stronger and then failed.

| Step | Guards | What was switched off | Tests |
|---|---|---|---|
| 1 | 3 | the refusal · practice may stand on practice · the line when no receipt is presented | `ks-a1-read`, `declared` |
| 2 | 7 | the issuer's token, its header, a disclosure's value, the key binding · a name spelt with an escape · a quote inside a string · the export's words | `ks-a1-read`, `json-names` |
| 3 | 6 | the bare name · a `did:web`'s fragment, let in always or never · a `did:kash`'s, never · the resolver asked once, and one that throws | `ks-a1-read`, `declared` |
| 4 | 36 | the bare form and each place that uses it · each rule of the reader from text · a private key found inside an ignored member · the scan's longest path (3) | `bare-envelope`, `envelope-extras`, `json-names`, `ks-a1-read`, predicate's `ks-a1b` |
| 5 | 3 | a fraction sets the ceiling · rounded down, not up · and the equivalent one | `ks-a1-read` |
| 6 | 7 | the reader's six names, at the top level alone · its note repeats no value · the issuer's claims and lists · a member named `__proto__` | `sd-jwt-never-disclosed`, `sd-jwt-times` |
| 7 | 21 | each key held to its own record, name and keyid · every form that is no key · a mistyped key not repeated · both files read as text · the words each prints | `ks-a1-read`, `declared-cli` |

### What a caller meets on the next version, beside §4

**attest `0.3.0-alpha.12`:**

| Read before | Now |
|---|---|
| An SD-JWT that names a member twice | `MALFORMED_SD_JWT` in the issuer's token, `INVALID_DISCLOSURE` in a disclosure's value, `KEY_BINDING_INVALID` in the key binding |
| An SD-JWT with a top-level disclosure named `vct`, `cnf` or `status`, and none in the clear | `VALIDITY_CLAIM_DISCLOSED` |
| A presentation whose `cnf` is only inside a signed member named `__proto__` | `HOLDER_KEY_MISSING`. Nothing in such a member reads as a claim of the credential |
| `issueSdJwt` asked to disclose `iss`, `nbf`, `exp`, `cnf`, `vct` or `status`, as a claim or as a list's elements | it throws, and signs nothing |
| In the holder's export, a held SD-JWT of the first two rows | `MALFORMED_ARTIFACT` for a name twice in the issuer's token, `SIGNATURE_INVALID` for one in a disclosure's value and for a disclosed claim |
| In the holder's export, a held SD-JWT whose `exp` is a fraction, kept past it or with no end | `RETENTION_EXTENDED` |
| An artifact whose envelope has a member DSSE does not define, an unset `keyid`, or an entry that is no signature, under an id made before | it has a new record id: `RECORD_ID_MISMATCH` in a manifest, `ATTACHMENT_NOT_BOUND` in a presentation. Two held copies that differ in nothing else are one record, `DUPLICATE_RECORD`. An export file that carries such members reads `canonical: false` |
| A real declaration on a practice receipt presented beside it | `DECLARED_ON_PRACTICE` |
| A declaration signed under a `did:kash`'s fragment or its key's `did:key`, or under a `did:web`'s fragment that the caller's resolver does not answer for | `DECLARED_SIGNERS`. On the command line, a bare `--key` no longer answers for a fragment: name the keyid in a file |
| A declaration with a second signature under its declarer's name that does not check (the fresh read) | `DECLARED_SIGNERS` |
| A `did:kash` declarer listed only by an entry scoped to references (the fresh read) | `DECLARER_NOT_AN_ORGANISATION` |
| On the command line, a declaration's file that names a DSSE member twice | `MALFORMED`, or `RECEIPT_NOT_A_RECEIPT` for the receipt's file |

**predicate `0.3.0-alpha.14`:** a receipt whose credential's `exp` is a fraction that has passed no longer counts (the fresh read). A record that carries extra members, in a packet an earlier predicate bound, does not count: *its binding is for another record*.

An envelope with no extra member, a set `keyid` and no junk entry keeps its id and its bytes. `DECLARED_ON_PRACTICE` is the one new code.

### Found on the way, and not built

**One is the SD-JWT reader's own, and older than this block:** what a token made to be hostile can cost it. It is not closed, so its details are in the run log and not here. It should be closed in a small block of its own before the one publish.

**Another package's:**
- **The wallet's store** keeps an artifact as it was handed over, extras included. Its next block can keep it through `bareArtifact`. A wallet that took a record with extras before the re-pin can make no export at all (`EXPORT_INVALID`, for the one record's `RECORD_ID_MISMATCH`) until that record is removed. No record like that was found here.
- **The wallet and predicate read an `exp` of whole seconds only** (`signedExpiryOf` in the wallet's `records.ts`, `expiryOf` in predicate's `receipts.ts`). So the wallet refuses a credential whose `exp` is a fraction at the handoff, unless its issuer declares an earlier end beside it.
- **`kash`** carries an envelope on as it came, in `pack.ts` and its countersign command. **`identity-server`**'s countersigning writes the envelope afresh, and each earlier signature entry as it came.
- **`kash verify`** gives attest's verifier no key, receipt or trust list, so a `did:web`'s declaration cannot be checked through it.

**attest's own, each small:**
- `attest verify` takes neither a receipt's mandates nor the key of a counterparty that is a `did:web`. The library takes both.
- Members a format does not define still count in a record's id outside an envelope: a countersigned bundle's own, a session receipt's and a Kash-Event's.
- The other readers of a JWS (a door's request, a decision, a packet's binding, an Indus token), and the command line's reading of other records, still take the last of a repeated name.
- `vct#integrity` and `aka_vcts`, and a claim inside one of the eight, may still be disclosed.
- A time that is a fraction is read as no time in a DSSE record's `expiresAtUnix` and in a countersigned payload's `exp`.
- `verifyEnvelope` skips a signature whose `keyid` is unset, and DSSE treats that as an empty one.
- Two base64 spellings of the same bytes give one record two record ids, though never two content ids.

### The end checks, at `fe2137c`

| Check | Result, as seen |
|---|---|
| `bun scripts/test-packages.ts --only attest` | passed: 1,030 pass, 1 skip, 0 fail, across 55 files (321 s, with the tests' type check). The one skipped is the founder's `NEXT:` test, a `did:web` whose path names someone |
| `--only predicate` | passed: 412 pass, 0 fail, across 32 files, against this repository's attest |
| `--only wallet` | passed: 320 pass, 3 skip, 0 fail, across 25 files, against the same attest. The three skipped are earlier blocks': two `FOUNDER'S:` (TM-29r) and one `NEXT:` (TM-29y's fresh read) |
| attest's `tsc --noEmit -p tsconfig.json`, and predicate's `tsc --noEmit` | exit 0, no output, each |
| `bun scripts/check-boundary.ts` | *licensing/publishing boundary OK* |
| `bun run check:kash-floor` | *the floor holds, with 5 waiver(s)*, the five already there |
| `bun scripts/export-public-tree.ts <a scratch folder>` | 1,167 files from `fe2137c`, then 10 overlay files: *1177 files; nothing closed; links resolve; trusted publishing lists every open package*. This block's new files were in the tree. The folder was deleted |

`fe2137c` holds records only; its code is `a09e4d9`'s. **Three runs before these are said here,** since other programs kept the machine's processors near 100%:
- attest at `1c6cd0e` was stopped at 769 passed and 18 failed. Each of the 18 was a time limit: bun's five seconds for a test, a test's own minute, or a test's own bound on how long it may take.
- All three suites at `fe2137c`, with 120 seconds allowed for a test where bun allows five: the counts in the table, and none failed.
- The wallet, by the table's own command: 317 passed and three failed, each at bun's five seconds. The table's run, on a calmer machine, is the same command again.

No dependant's test was changed.

## Dated note 2026-12-24 — KS-A1c

Built by one session with no helpers, on Claude Opus 5.6, the same day as KS-A1b. It closes what KS-A1b found last and left undescribed here: what a token made to be hostile could cost the SD-JWT reader. It also finishes the list of claims that are never disclosed. Every fix has its failing test committed before it. Nothing is pushed, published or tagged. No format, no row of the DST registry and no frozen identifier changed, and nothing of the wallet's. attest stays `0.3.0-alpha.12` and predicate `0.3.0-alpha.14`.

**This note says what is bounded, and why.** What was measured is in the private run log.

### The texts, fetched on 2026-12-24 and quoted exactly

- **RFC 8259** (JSON) §9, from `https://www.rfc-editor.org/rfc/rfc8259.txt`: *"An implementation may set limits on the maximum depth of nesting."*
- **RFC 9901** (SD-JWT) §7.1 step 4, from `https://www.rfc-editor.org/rfc/rfc9901.txt`: *"If any digest value is encountered more than once in the Issuer-signed JWT payload (directly or recursively via other Disclosures), the SD-JWT MUST be rejected."* And at that section's end: *"If any step fails, the SD-JWT is not valid, and processing MUST be aborted."*
- **SD-JWT VC** §2.2.2.3, from `https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.txt`, the current draft that day by the IETF's own tracker. It is the sentence *KS-A1b, the plan* quotes, read again: eight claims, *"including any of their subclaims"*.

### The bound

A reader that walks a value goes as deep as the value does. Anyone can sign a token with a key of their own. So without a bound, whoever sent a token decided what reading it cost, and whether the reader's stack held. **What nests past 64 levels is now refused before it is walked.** The number is one constant, `DEEPEST_JSON` in `packages/attest/src/json-depth.ts`, which the package does not export. The governance session ruled it on the founder's delegation.

- **A level** is one object or list open inside another, and the outermost is the first: `{}` is one level, and `{"a":[]}` is two. 64 are read, and 65 are refused.
- **Why 64 refuses nobody honest here:** in the ecosystem's five repositories, the deepest token found has 7 levels, and the deepest record, a whole holder's export, has 11.
- **One path** is kept for where the walk stands, and it is copied only where a disclosure is recorded. So what a check costs follows a token's length, and never how it is put together.

| What is read | What is counted | Past the bound |
|---|---|---|
| An SD-JWT, held or presented (`verifySdJwt`, and every reader that calls it) | the issuer's header and its payload · the key binding's header and its payload · the claims, with every disclosure in its place | `MALFORMED_SD_JWT`. The issuer's token and the key binding are refused before anything in either is read |
| Two presentations compared (`linkabilityBetween`, `sharedValues`) | the same | treated as linked, and its parts are compared whole |
| A held record (`verifyHeldRecord`, `verifyHolderExport`) | its artifact, in the bare form · its manifest | `MALFORMED_ARTIFACT`, with no record id, since naming it would walk it · `MALFORMED_MANIFEST`. The wallet's other records are judged as before |
| A countersigned bundle (`verifyCountersignBundle`) | the bundle, its envelope in the bare form | `MALFORMED_BUNDLE` |
| A session receipt (`verifySessionReceipt`) | the receipt, its envelopes in the bare form | `MALFORMED_RECEIPT` |
| A key claim (`verifyKeyClaim`, `verifySuccessionSet`) | the claim | `MALFORMED_CLAIM` |
| An ask (`validateAsk`) | the ask | one `SHAPE` violation, at `$` |
| A cohort claim (`validateCohortClaim`, `verifyCohortRecord`) | the claim | `NOT_A_COHORT_RECORD` |
| predicate's reading of a receipt (`readReceipt`, `checkPacket`) | attest's own answer | an artifact attest names no id for is no receipt. An SD-JWT past the bound is a view that does not count, and says why |

**One search has no bound, and needs none:** the holder's export is searched for a private key in the clear, and a key that left a wallet has left it however deep it lies. The search now keeps a list of its own and never calls itself. It finds a key at any depth, and says where in the same words as before.

### A digest named twice

The reader answered `DUPLICATE_DIGEST` already, but only once it had opened everything, and a bound on depth does not bound that: a disclosure named twice was opened twice, with all it held. Now the first digest met a second time ends the reading, as §7.1 says. A disclosure is opened once and never again.

### The never-disclosed list, finished

The reader refuses a disclosure of any of the sentence's eight claims (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts`, `status`), and of any part of one, however deep in it: `VALIDITY_CLAIM_DISCLOSED`. The note says which claim, and whether the disclosure is the claim or lies inside it. `issueSdJwt` makes none of the eight a disclosure.
- **This supersedes** two lines above: in *KS-A1b, the plan*, that the reader still reads a disclosure nested inside `cnf` or `status`; and in *KS-A1b, as built*, that `vct#integrity`, `aka_vcts` and a claim inside one of the eight may still be disclosed.
- **Not refused:** a digest inside one of the eight that no disclosure answers. The sentence speaks of disclosures, and such a digest may be a decoy (RFC 9901 §4.2.5).
- **The same name inside another claim** is not the credential's own, and still reads. So do a disclosed `sub` and `iat`, which the draft allows.

### The commits, in order

| Commits | What |
|---|---|
| `fdad4fe` and `4287cb5`, then `84dae99` | steps 1 and 2: the SD-JWT reader |
| `e31ee25`, then `3d997d7` | step 2: the held record, the holder's export, predicate's reading of a receipt |
| `3529f61`, then `10b6019` | step 3: the five other readers the search found |
| `001ad08`, then `67d0918` | step 4: the never-disclosed list |
| `2b6a099` | step 5: the conformance cases |

The records follow: this note, the specs (presentation v1.6, holder contract v1.4.8, attest's row, the rule spec's v5.5 row), the security baseline, attest's README, the ADR index, the roadmap and the run log.

### The search for the same fault (step 3)

Every reader attest and predicate have for a value or a text a stranger may send was given valid samples, with one deeply nested value put at each place in turn, as objects and as lists. Five more readers had the fault: the last five of attest's rows in the table above.
- **Answered already, and not touched:** `verifyEnvelope` and `parseEnvelope`, the names check, trust lists, status lists, helper sets, the trust log's readers, `checkAttestation`, `verifyAttestationRecord`, `verifyDeclaredDecision`, `readCountersigned`, `recordHashOf`, Indus tokens, a batch's item file, the presentation log, and predicate's `validateRule` and `readDecision`.
- **Not bounded, what throws for a value it cannot read:** `verifyAuditBundle`, `verifyDuedaleReport`, and predicate's `readRule`, `readAdoption` and `openRuleRequest`. None of them promises a report for every input. For a value nested past what the engine's stack holds, the error is the engine's own and not theirs.
- **Not bounded, what only names or hashes a value:** `recordIdOf`, `contentIdOf`, `findMarkRevocation`, `askSha256`, `helperSetSha256`, `keyClaimSha256` and `countersignRequestDigest`. They promise no report, and throw in the same way.
- **On the command line,** `attest verify` answered plainly for six files nested far past the bound: a token, an envelope, a bundle, an export, and two that are no record at all.

### The conformance cases

`specs/tck/presentation@1/cases.json` holds 45 signed tokens, of which a reader must take 18 and refuse 27: nested at 64 levels and at 65 in each part of a token, a digest named twice, and each of the eight claims disclosed, whole and in part. `make-cases.mjs`, beside it, wrote them once with Node's built-ins and none of our packages, and its keys were thrown away. attest agreed with all 45 on its first run. The secret scan's settings allow that one folder's sample tokens, here and in the public tree's.

### Each new guard, switched off by hand once

As in KS-A1b, a script outside the repository changed one exact text, ran the guard's tests alone, put the file back byte for byte and listed what failed. **All 56 guards failed a test.** Five failed nothing at first. They are refusals the old walk already made and no test held (what a digest may name, RFC 9901 §7.1 step 3.c), so a test was added for them. Six guards were switched off again against the conformance cases alone, and each failed a case: the bound at 63 and at 65, the look at the issuer's token, the look at the key binding, the walk's own bound, and a digest met twice.

| Step | Guards | What was switched off | Tests |
|---|---|---|---|
| 1, 2 | 23 | the look at the issuer's token and the key binding, header and payload · the walk's bound, one level less and one more · a digest met twice · one path, each step taken back, each disclosure's path its own · what two presentations share · what a digest may name, and a disclosure nothing names · a member defined and never assigned · the note | `nesting`, `sd-jwt`, `au3`, `ks-a1-read`, `sd-jwt-never-disclosed` |
| 2 | 17 | the look at an artifact and a manifest · the bare form · an artifact past the bound read, or named · a kind that is no string · the search for a private key: its order, its places and its words (10) · predicate's receipt with no id | `nesting`, predicate's `nesting` |
| 3 | 8 | each of the five readers' look · the bare form, for each that holds an envelope | `nesting` |
| 4 | 8 | each new name · a part of a claim · the claim itself · the same name inside another claim · the note's words · the issuer's claims and lists | `sd-jwt-never-disclosed`, `sd-jwt-times`, `presentation-cases` |

### What a caller meets on the next version, beside KS-A1b's table

| Read before | Now |
|---|---|
| An SD-JWT nested past 64 levels, wherever it nests | `MALFORMED_SD_JWT`. In the holder's export, `MALFORMED_ARTIFACT` |
| A held artifact, a manifest, a bundle, a session receipt, a key claim, an ask or a cohort claim nested past them | the answer in *The bound*'s table. A held artifact has no record id then, so two of them in one file also read as `DUPLICATE_RECORD` |
| In predicate, a receipt whose artifact nests past them | no receipt (`null`). In a packet, *not a receipt this version reads* |
| An SD-JWT that discloses `vct#integrity` or `aka_vcts`, or any part of one of the eight | `VALIDITY_CLAIM_DISCLOSED`. In the holder's export, `SIGNATURE_INVALID` |
| `issueSdJwt` asked to disclose `vct#integrity` or `aka_vcts` | it throws, and signs nothing |

A value nested past what the engine's stack held was a thrown `RangeError` before, and not an answer. No dependant's test was changed, and no credential, record or issuer found here is refused by any of these rows.

### Found on the way, and not built

- **Two inputs that end a check in a thrown error,** neither by nesting and neither slow. They are older than this block, and not closed, so their details are in the run log and not here.
- **`issueSdJwt` signs claims nested past the bound** if it is asked to, and the reader then refuses what it made.
- **The wallet's own walks** over what it holds are its next block's. This one did not touch it.
- **The other packages' readers** (`kash`, `identity-server`, `muffler`, `lexicons`) were not searched.

### The end checks, at `3422838`

| Check | Result, as seen |
|---|---|
| attest: `bun run typecheck:test`, then `bun test --timeout 120000` | passed: 1,097 pass, 1 skip, 0 fail, across 57 files. The one skipped is the founder's `NEXT:` test, as in KS-A1b |
| predicate, the same | passed: 415 pass, 0 fail, across 33 files, against this repository's attest |
| wallet, the same | passed: 320 pass, 3 skip, 0 fail, across 25 files, against the same attest. The three skipped are earlier blocks' |
| attest's `tsc --noEmit -p tsconfig.json`, and predicate's `tsc --noEmit` | exit 0, no output, each |
| `bun scripts/check-boundary.ts` | *licensing/publishing boundary OK* |
| `bun run check:kash-floor` | *the floor holds, with 5 waiver(s)*, the five already there |
| `bun scripts/export-public-tree.ts <a scratch folder>` | *1183 files; nothing closed; links resolve; trusted publishing lists every open package*. This block's six new files were in the tree. The folder was deleted |

The code at `3422838` is `67d0918`'s, but for one comment. **A whole run before this one is said here.** At `f88abf6` six tests failed:
- **One read a sample that was past its date.** The sample thank-you, `packages/attest/test/vectors/exchange/thank-you.v1.txt`, was good for ninety days, to 2026-12-24 00:00 UTC, and a command-line test read it by today's clock. The reader was right to refuse it, and is not changed. `3422838` gives that test a time inside the ninety days, as it already gave its presentation.
- **Five hit the tests' own time limits,** while other programs held the machine's memory. Each of those files then passed alone, and in the table's run.

## Dated note 2026-12-24 — KS-A1d

Built by one session with no helpers, on Claude Opus 5.6, the same day as KS-A1c. It closes the two inputs that note says still ended a check in a thrown error, and what a search for the same pattern found beside them. Every fix has its failing test committed before it. Nothing is pushed, published or tagged. No code and no type is new, no format, no row of the DST registry and no frozen identifier changed, and nothing of the wallet's. attest stays `0.3.0-alpha.12` and predicate `0.3.0-alpha.14`.

### Which published versions have the stall KS-A1c closed

As the npm registry had the two packages on 2026-12-24. attest's were read, each version in its own published source, and predicate's by the attest version each one pins. None was run.

| Package | Published versions that have it | Versions that do not |
|---|---|---|
| `@kashscript/attest` | all 21 from `0.2.0-alpha.1` to `0.3.0-alpha.11` | the eight of the 0.1 line, which have no SD-JWT reader. `0.3.0-alpha.12`, not published yet, is the first with the bound |
| `@kashscript/predicate` | all 15 from `0.1.0-alpha.0` to `0.3.0-alpha.13`: each pins one of those attest versions exactly | `0.0.0-stage`, a placeholder with no code in it. `0.3.0-alpha.14`, not published yet, pins attest `0.3.0-alpha.12` |

**Any other package that pins one of those attest versions has it too, until it pins a later one.** On such a version, a check of a token made to be hostile may never end. What that takes is not written here.

### The texts, fetched on 2026-12-24 and quoted exactly

- **RFC 7515** (JWS), from `https://www.rfc-editor.org/rfc/rfc7515.txt`. §4.1.1: *"The "alg" value is a case-sensitive ASCII string containing a StringOrURI value. This Header Parameter MUST be present and MUST be understood and processed by implementations."* §4.1.4, of the `kid`: *"Its value MUST be a case-sensitive string. Use of this Header Parameter is OPTIONAL."*
- **RFC 8259** (JSON) §6, from `https://www.rfc-editor.org/rfc/rfc8259.txt`: *"This specification allows implementations to set limits on the range and precision of numbers accepted."*
- **The Encoding standard**, from `https://encoding.spec.whatwg.org/`: a `TextEncoder` takes a `USVString`. **Infra**, from `https://infra.spec.whatwg.org/`, on making one: *"replace any surrogates in input with U+FFFD (�)."*

### The rule

**A value from a stranger's JSON is asked what it is before it is used:** as a text, as the name of a member, as a time, or as a list. Where it is not what its reader takes, the reader gives the answer it already had for what it cannot read. One bad record is one bad record, and the rest are judged. An engine that cannot run an algorithm still says that nothing was judged.

| What is read | What ended in an error, or was taken for what it is not | Now |
|---|---|---|
| An SD-JWT, held or presented (`verifySdJwt`, and every reader that rests on it) | an `alg` or a `kid` in the issuer's header, or an `alg` in the key binding's, that is there and is no text | `MALFORMED_SD_JWT` · `KEY_BINDING_INVALID`. A header with no `alg` stays `ALG_UNSUPPORTED`, and one with no `kid` reads |
| Two presentations compared (`linkabilityBetween`) | a status entry whose list or place is no text | the two entries are compared as JSON writes them |
| A session receipt | a `profile` that is no text, or is not there · one named as every object names a member of its own, such as `toString` | `MALFORMED_RECEIPT` · `PROFILE_VIOLATION` |
| An ask | a `title` that is no text | one `SHAPE` violation, at `$.title` |
| A key claim, alone, in a set or in a bundle | a `priorDid` or `successorDid` that is no text · a claim that is no object | `MALFORMED_CLAIM`, and the report says that name as empty. In a countersigned bundle this is the claim's fault now, and not the bundle's |
| A held record, alone or in an export | an `artifact` that has no `value`, is no object, or holds a number no double can · a record that is no object | `MALFORMED_ARTIFACT` on that record, which has no record id. Every other record is judged, and two records with no id are no longer said to be one record twice (`DUPLICATE_RECORD`) |
| A held record's manifest | such a number in its `status` | `MALFORMED_MANIFEST` |
| A status list | an `issuedAtUnix` no date can hold | `MALFORMED_STATUS_LIST` |
| A trust log | a checkpoint whose time no date can hold · a witness that is none · a descriptor that says a start no date can hold | `MALFORMED_CHECKPOINT`, and `signCheckpoint` makes none · read past · said as the number it is |
| A trust log's entry | a member named as every object names one of its own | `EXTRA_FIELD`: *the log's guard*, below |
| An attestation copy, on a page or at the command line | one that does not say what it attests, says no end or one no date can hold, or has a member of another kind | `NOT_AN_ATTESTATION_COPY`: *a copy*, below |
| A page (`openPage`) | a stored copy or a link's fragment that is no text | `MALFORMED_SD_JWT` |
| A copy's commitment (`openRecordCommitment`) | an `_sd` that is a text, and no list | it commits to nothing |
| An Indus token | a prefix named as above · a header or a body that is no object · a key set, or an entry of one, that is none | `MALFORMED_TOKEN` · the same · `UNKNOWN_ACTOR` |
| A thank-you | an act that does not read | `ANSWER_CARRIED`, as before, and the report no longer gives the act back |
| A predicate presentation | a rule's `version` that is there and is no text · a record handed over beside it that has no id | `PREDICATE_MALFORMED` · `ATTACHMENT_NOT_BOUND`, never bound to a hash disclosed as empty |
| predicate's `checkPacket` | a `vp_token` that is a text and no JSON · a mandate beside a record, in an envelope that does not read | the problem *the vp_token is not an object* · *the mandate beside it does not read*, and the record beside it is still judged |
| predicate's `validateDecision` | a cited mandate that is none, or whose envelope does not read | `MANDATE_MISMATCH` |
| A rule's condition | a date moved by a duration too long for any date | null, as any other date out of range already is here |
| `attest verify` | a time no date can hold, in a report · a file that holds `null` | printed as `unix time`, then the number · *unrecognized artifact*, exit 2 |

**A text has one form in bytes on every runtime.** JSON can carry a text that ends in half a character. The Encoding standard gives it one form, and not every runtime's encoder does. attest and predicate write it as the standard does before they encode a text a stranger may have written. Every other text has the bytes it had, so no name, hash or signature made before changes.

### The trust log's guard had a gap

The guard refuses every member an entry's kind does not list, and that is what keeps persons, records and salts out of the log. It asked in a way that is answered *yes* for the names every JavaScript object has of its own, such as `toString`, `constructor` and `__proto__`. **So an entry could carry a member under such a name, whatever the member held,** in every published version that has the log, `0.3.0-alpha.0` to `0.3.0-alpha.11`. Now only a member the kind itself lists is one. The logs in this repository's vectors hold none. Whoever keeps a log written with an earlier version can audit it again: such an entry is `EXTRA_FIELD`.

### What an attestation copy is asked first

`shownOnPage`, `openPage` and `attest verify` took a credential of the copy's type as a copy, and gave its members back as `AttestationView` types them. Now it is asked first whether it says what it attests (a kind and an outcome), when it ends, and whether every member that is there is of its kind. **One with no `attestation` member at all was read before, and is refused now.** `copyClaimsOf` and `copyClaimsOfCountersigned` have always written every one of these. An `iat` no date can hold is no fault: the view has no day of issue then.

### The commits, in order

| Commits | What |
|---|---|
| `8837400`, then `6a217ad` | texts: a token's header, a key binding, a session receipt, an ask, a key claim, a status entry |
| `1f32fb6`, then `5874a37` | the held record and its manifest |
| `77cf197`, then `61997f6` | times no date can hold, names every object has, and what is no list or no text |
| `b86dc45`, then `74850d7` | what a report gives back, a record handed over beside a presentation, and the command line |
| `863dddf`, then `aad9285` | predicate: a packet, a decision, a condition |
| `5b8d68d`, then `0566639` | a text's bytes |
| `4b20a06` | the conformance cases |
| `b91c20f`, `c04f0cb` | words: a comment of the reader's and a few of the tests' |

The records follow: this note, the specs, the security baseline, attest's README, the ADR index, the roadmap and the run log.

### The search for the pattern

**Read:** every reader of attest and predicate that takes a stranger's bytes, for a value used as a text, as a name, as a time or as a list without being asked what it is. The run log names each file read in full, each read in part, and each only run.

**Run:** every such reader was given valid samples with an odd value put at each place in turn, and each member left out in turn. That is how most of the rows above were found. After the fixes it was run again whole: 108,777 calls on Bun 1.2.5, and the same on Node 22.14. The same readers throw on both, and each promises no report, or was given what no stranger writes:
- **It refuses by throwing, with its own code:** `verifyIndusToken`, `readBatchItemsFile`, `verifyAuditBundle`.
- **It answers for a value it can read, and throws for one it cannot:** `verifyDuedaleReport`, `findMarkRevocation`, `recordIdOf`, `contentIdOf`, and what KS-A1c lists beside them.
- **It was given what its caller writes, and not a stranger:** an audit's list of witnesses that is no list, a commitment that is `null`, and `checkStatus` told a record's expiry that is no number.

`attest verify` was given 5,100 files, each a valid artifact with one value changed, and signed again where the change was under a signature. Six ended in an error: five that it reads as an audit bundle and one as an Every-Rupee report, whose readers promise none.

### The conformance cases

`specs/tck/presentation@1/cases.json` has 20 cases more, 65 in all: a reader must take 20 and refuse 45. They hold an `alg` and a `kid` in the issuer's header, and an `alg` in the key binding's, as a list of the right text, an object, a number, a boolean and a null; a `typ` as a list; and, beside them, a header with no `alg` and a `kid` that is a text. `make-cases.mjs` now adds the cases the file does not have, under an issuer of its own, and never makes one again. `attestation-copy@1` has one case more, a copy whose `_sd` is a text. The trust log and the held record have no conformance folder; attest's own tests hold them.

### Each new guard, switched off by hand once

As in KS-A1c, a script outside the repository changed one exact text, ran the guard's tests alone, put the file back byte for byte and listed what failed. **Of 86 guards, 85 failed a test.** The last asks whether a page's sealed artefact is a text, and gives the same answer either way: what opens it already gives nothing for what is no text. It stays, since it says so in the type.

| Part | Guards | What was switched off | Tests |
|---|---|---|---|
| Texts and names | 10 | an issuer's `alg` and `kid` · a key binding's `alg` · a status entry compared · a session receipt's `profile`, and its own names only · an ask's `title` · a key claim's two names, and one that is no object | attest's `member-kinds`, `presentation-cases` |
| Held records | 3 | an artifact named where its fault is caught · a manifest's status · records with no id | `member-kinds` |
| Times, names and lists | 21 | a status list's and a checkpoint's time · a time said as the number it is (2) · a witness that is none · a log entry's own fields · a copy's day of issue · a commitment's two lists · a page's parts (4) · an Indus token's prefix, header and body · its key set (5) | `member-kinds`, `copies` |
| What a report gives back, and the command line | 31 | a thank-you's act (3) · a rule's version · an attached record (3) · an attestation copy, member by member (18) · `attest verify` (6) | `member-kinds`, `member-kinds-cli`, `nesting` |
| A text's bytes | 12 | the one function, and each place that uses it | `text-end` |
| predicate | 9 | a packet's text · a mandate beside a record, and one cited (3) · an engine that cannot run the algorithm, in each (2) · a condition's duration · a condition's text (2) | predicate's `member-kinds`, `text-end` |

The conformance cases were also run against the two readers as they were before this block: 11 of the 20 new presentation cases fail there, and the copy's one. None of the 11 was taken for a good token; each ended in an error or under another code.

### What a caller meets on the next version, beside KS-A1c's table

The table under *The rule*: for each row, a thrown error or another answer stood there before. Four rows refuse what was read:
- **a status list or a checkpoint** whose time no date can hold (the list threw at its first use, the checkpoint in an audit);
- **a log entry** with a member under such a name;
- **an attestation copy** that is none by *what an attestation copy is asked first*;
- **a commitment** whose `_sd` is a text.

No credential, record or issuer found here is refused by any of them.

### Found on the way, and not built

- **Two more faults, of other kinds,** both older than this block. They are not closed, so their details are in the run log and not here.
- **What throws for a value it cannot read** still does: the first two lines under *The search for the pattern*.
- **`issueSdJwt` signs claims nested past the bound,** as KS-A1c left it.
- **The wallet's own readers,** and those of `kash`, `identity-server` and `muffler`, were not searched.

This supersedes KS-A1c's line above, that two inputs still end a check in a thrown error.

### The end checks, at `e41d4fd`

| Check | Result, as seen |
|---|---|
| attest: `bun run typecheck:test`, then `bun test --timeout 120000` | passed: 1,156 pass, 1 skip, 0 fail, across 60 files. The one skipped is the founder's `NEXT:` test, as in KS-A1b |
| predicate, the same | passed: 420 pass, 0 fail, across 35 files, against this repository's attest |
| wallet, the same | passed: 320 pass, 3 skip, 0 fail, across 25 files, against the same attest. The three skipped are earlier blocks' |
| attest's `tsc --noEmit -p tsconfig.json`, and predicate's `tsc --noEmit` | exit 0, no output, each |
| `bun scripts/check-boundary.ts` | *licensing/publishing boundary OK* |
| `bun run check:kash-floor` | *the floor holds, with 5 waiver(s)*, the five already there |
| `bun scripts/export-public-tree.ts <a scratch folder>` | *1194 files; nothing closed; links resolve; trusted publishing lists every open package*. This block's eleven new files were in the tree. The folder was deleted |

The code at `e41d4fd` is `c04f0cb`'s. Each suite ran once, and none had to be run again.

## Dated note 2026-12-24 — KS-A1e, the plan

KS-A1e (`KASHSCRIPT-SESSIONS-2026-11-07.md`) closes the two faults KS-A1d found and left open, before the one publish. This note is committed alone, before any code, and is adopted as recommended in the same run. One session with no helpers builds it, on Claude Opus 5.6. No code is new, no format, signing context, derivation label or row of the DST registry changes, and nothing of the wallet's does. attest stays `0.3.0-alpha.12` and predicate `0.3.0-alpha.14`: neither is published.

### Three rulings

The governance session made them on 2026-12-24, on the founder's delegation. Each is his to overrule by a line.
1. **A token's parts are read in the one base64url spelling RFC 7515 gives:** no padding, no other alphabet, no stray bits at the end. So one token has one id.
2. **A rule that counts receipts across two queries of one type is held like a query for several:** it names the record id, or the validator says `COUNTS_COPIES`.
3. **A status list is at most 1 MiB once unpacked:** 1,048,576 bytes, which is 8,388,608 entries of one bit, sixty-four times the 131,072 that W3C's list starts at. It is unpacked in parts, so that nothing larger is ever held, and a longer one is `STATUS_LIST_UNDECODABLE`. The number is a hypothesis one edit changes.

### The texts, fetched on 2026-12-24 and quoted exactly

- **RFC 7515** (JWS) §2, from `https://www.rfc-editor.org/rfc/rfc7515.txt`: *"Base64 encoding using the URL- and filename-safe character set defined in Section 5 of RFC 4648 [RFC4648], with all trailing '=' characters omitted (as permitted by Section 3.2) and without the inclusion of any line breaks, whitespace, or other additional characters."*
- **RFC 4648** (base64) §3.5, from `https://www.rfc-editor.org/rfc/rfc4648.txt`, of the unused bits of a last character: *"These pad bits MUST be set to zero by conforming encoders"*, and where they are not, *"there is no canonical representation of base-encoded data, and multiple base-encoded strings can be decoded to the same binary data."* A decoder may refuse them, and *"The specification referring to this may mandate a specific behaviour."* RFC 7515 says nothing of those bits: refusing them is ruling 1's.
- **RFC 9901** (SD-JWT), from `https://www.rfc-editor.org/rfc/rfc9901.txt`: *"Denotes the URL-safe base64 encoding without padding defined in Section 2 of [RFC7515]."*
- **W3C Bitstring Status List v1.0**, from `https://www.w3.org/TR/vc-bitstring-status-list/`: *"The uncompressed bitstring MUST be at least 16KB in size."* It names no most. Neither does the IETF's Token Status List, `draft-ietf-oauth-status-list-22` (December 2026). So ruling 3 is a bound of this reader, and not of the format.
- **RFC 1952** (gzip) §2.3.1, from `https://www.rfc-editor.org/rfc/rfc1952.txt`, of the last four bytes of what is packed: *"This contains the size of the original (uncompressed) input data modulo 2^32."*
- **DSSE**, `envelope.md` version 1.0.2: *"Either standard or URL-safe encoding is allowed."*

### Step 1: one token, one id

A token is named by the hash of its text. Its header, its payload and its disclosures are held as text, by the signature or by a digest. Its signature's own text is held by nothing, so it could be written another way for the same bytes, and the same token had another name.

**A part that is not the one spelling of its bytes is not read.** It is decoded, written again and compared. The answer is the one its reader already has for what it cannot read. Every place attest or predicate decodes a stranger's base64url:

| What is decoded | Held | The answer, or why it is not held |
|---|---|---|
| An issuer's token: header, payload and signature | yes | `MALFORMED_SD_JWT` |
| A disclosure | yes | `INVALID_DISCLOSURE` |
| A key binding: header, payload and signature | yes | `KEY_BINDING_INVALID` |
| A door's signed request (`openRuleRequest`) | yes | `RULE_REQUEST` |
| The binding of a record sent to a door (`kash-artifact`) | yes | the packet's problem *its binding does not read* |
| A seat's signature on a decision | yes | `SEAT_SIGNATURE` |
| An Indus token: header, body and signature | yes | `MALFORMED_TOKEN` |
| A page's sealed artefact | yes | nothing, as for one that does not open |
| A status list's `encodedList` | yes | `STATUS_LIST_UNDECODABLE` |
| The `x` and `y` of a JWK | no | a key is named by its bytes, and never by this text |
| The encrypted backup in a wallet's export | no | nothing is named by it, and attest reads no more of it than its header and its shape |
| The base64 of a DSSE envelope | no | DSSE allows either alphabet. A record is counted by the bytes it signs (`contentIdOf`), however they are written |

`base64UrlToBytes`, which other packages call, stays as it is.

### Step 2: one booking, one receipt

**The validator, as ruled.** In one criterion, every SD-JWT query for several receipts, and every one that shares a type with another, reads the record id: a claim whose id is `record`, in every option of its `claim_sets`. On an attestation's copy the record id is the claim `["record"]` and no other. The codes exist: `COUNTS_COPIES` and `DISCLOSURE_GAP`.

**Two more ways found while planning,** each tried with a rule and a packet made for it, and each older than this block:
- **Across criteria.** A desk matches every receipt against every criterion's queries, so a criterion that asks for one receipt also meets the copy sent for another.
- **A record beside its own copy.** One criterion can take the countersigned record itself and an attestation's copy of it.

The validator refuses neither. Two criteria that each read one receipt of a type are an ordinary rule, and so is one that takes the record or a copy of it. To ask for the record id there would have a person show, for nothing, what links their copies. **So both are closed where receipts are counted:** `evaluateCriterion`, the one place a condition is read, for the person's checklist and for the desk.
- **A record and a copy whose record id names it are one receipt.** The view of an artifact gains one member, the hash such a copy names it by (attest's `recordHashOf`).
- **Two receipts that may be one record never stand together behind a yes.** Two SD-JWT receipts of one type may be one, unless the rule reads both record ids and they differ. An attestation's copy may be the record beside it, unless the rule reads the copy's record id and it is another's.
- **Where a yes rests on two such receipts, the condition is read again** over those the rule tells apart, and over each of the others alone. If none of those readings holds, the criterion is not met. Nothing that was not met is read again, and the readings have a bound, past which a person decides.
- **What an honest person can meet:** two different bookings, under a rule that counts and reads no record id, are *not yet*. Their checklist says why.

**No rule found is refused.** The rule bodies in the JSON files here are 17, and those in the four other repositories and the engine's are 22: none asks for one type twice in a criterion, and no attestation's copy is asked for beside a record. The rules written in code here and in the engine were read by hand, with the same answer.

### Step 3: a status list has a size

**Each of the three ways to unpack holds the bound.**
- **The runtime's zlib** (Bun, and Node where it has no stream) is told the most it may give, and stops there.
- **The platform's own stream** (browsers, Node) is fed in small parts and read in parts, and is stopped at the first part past the bound.
- **An unzipper the caller hands in** (`setInflate`; the wallet on a phone) is given the bound beside the bytes. It is not called for a list whose last four bytes say it is longer, and what it gives back is measured. While it runs nothing outside can stop it, so that part is its maker's to hold.

**What is packed has a bound too:** 2,097,152 characters, twice the number. A list of the greatest size takes about two thirds of that with nothing saved by packing.

**Our own writer makes no list our reader refuses:** `createStatusBitstring` and `signStatusList` refuse a longer one.

**The lists of one file, together: this session's number, and not one of the three rulings.** A wallet's export may carry many lists, and each is kept until the report is done, so a bound on one is not yet a bound on a file. The lists read for one export come to at most **64 MiB** unpacked: 4,096 of the least size, or 64 of the greatest. One past that is `STATUS_LIST_UNDECODABLE`, the file is `STATUS_LIST_INVALID` as for any list that does not read, and the report says why. It too is a hypothesis one edit changes.

### Steps 4 to 6

- **4, the trust logs** written with the guard's gap: which exist goes to the run log, and the one command to audit a log again goes to the trust log's specification. Nothing is built.
- **5, half a character:** what the governance session saw goes into the note *as built*.
- **6, the conformance cases,** each signed, made once with Node's built-ins and none of our packages, its keys thrown away: more cases in `specs/tck/presentation@1` for the spelling; a new `specs/tck/rule@1` for rules and for what counts under them; a new `specs/tck/status-list@1` for the size.

### Tests

Each step's failing test is committed before its fix. Every guard is switched off by hand once, to see its test fail, and put back. Every vector, conformance case and fixture in the repository is read again: if one no longer reads, the run stops and says which. The whole suites of attest, predicate and the wallet run once at the end, with both type checks, the boundary and the floor.

### Not built here, and written down

- **How large a body may be that a caller's own `fetch` brings back** (`fetchStatusLists`): the caller's to bound.
- **The readers of the wallet, `kash`, `seat` and `identity-server` that decode base64url for themselves.** Each is its own package's.

## Dated note 2026-12-24 — KS-A1e, as built

Built by one session with no helpers, on Claude Opus 5.6, the same day as the plan. Every fix has its failing test committed before it. Nothing is pushed, published or tagged. No code is new. No format, signing context, derivation label, frozen identifier or row of the DST registry changed, and nothing of the wallet's did. attest stays `0.3.0-alpha.12` and predicate `0.3.0-alpha.14`.

**This supersedes KS-A1d's line** that two more faults are found and not closed. Both are closed here, with the two more ways the plan found.

### The commits, in order

| Commits | What | What failed before |
|---|---|---|
| `0842535`, then `b7aae0e` | step 1: one token, one id | 8 of attest's 11 tests and all four of predicate's. Every part was read in each of the five other spellings tried, and one receipt written six ways counted six times at a desk |
| `a813498`, then `75ae1c6` and `7af74d9` | step 2: one booking, one receipt | 14 of 17 tests. Two copies of one booking gave an automatic yes by each of the three ways: two queries of one type, two criteria, and a copy beside the record itself |
| `cc4ecbe`, then `63d4d33` · `d0e350f`, then `cc2a7ac` | step 3: a status list has a size, and so have the lists of one file | 14 of 15 tests, then 2 of 16. A list was unpacked whole by each of the three ways, whatever it came to |
| `63ef124` | a test for each of four guards that no test held | |
| `073d7ec`, `6630f17` | step 6: the conformance cases | under *The conformance cases* |
| `db37181` | the specifications: presentation v1.8, holder contract v1.4.10, rule v5.6, and trust log v1.3, whose §10 has step 4's one command | |
| `aa12673`, `4d46757` | the floor's two manifests, for the new generator | the floor's check, here and in the public tree |

The other records follow: this note, attest's row and README, the ADR index, the security baseline, the roadmap and the run log.

### Where the build differs from the plan

- **A list that says of itself that it is longer is not begun, whichever way would unpack it.** The plan had that for a caller's unzipper alone.
- **The lists of one file are counted where they are unpacked.** Once they have come to 64 MiB nothing more is begun. A list that was begun and is refused counts as the greatest there may be, since it may have been unpacked so far.
- **A seat's signature.** The shape of a decision already refused every other spelling but one, the spare bits of the last character. That one is now `SEAT_SIGNATURE`, and the others stay `SHAPE`.
- **What a type gained,** each of them optional or new beside what was there: attest exports `STATUS_LIST_MAX_BYTES` and `STATUS_LIST_MAX_ENTRIES`, and an `InflateFunction` is given a second argument. predicate's `ReceiptView` has `recordHash`, and its `CriterionResult` has `mayBeOne`.
- **The note of a list that does not decode says why,** its size among the reasons.
- **Three things are held by tests and by no conformance case.** The greatest list with nothing saved by packing, and the bound on what is packed: the files would be megabytes. And a record beside its own copy.

### Nothing of our own is refused

- **Tokens, records and lists.** Every signed one in this repository, its public copy and the five product repositories was read for its spelling. Each is in the one spelling. Five texts are not, and none is a signed token: four made-up ones in tests, and a placeholder in a conformance configuration that was replaced.
- **Rules.** Every rule body in the same repositories' JSON files was read by the new validator, and none is `COUNTS_COPIES` or `DISCLOSURE_GAP`. Two are templates with a place left to fill in, which stop at their shape. Those two, and the rules written in code, were read by hand: none takes one type of receipt twice in a criterion. **So no published rulebook's rule is refused.**
- **Status lists.** Every one kept in these repositories is of the least size.

### The conformance cases

Each was written once with Node's built-ins and none of our packages, and its key thrown away. The readers of this repository agree with all of them. The readers as they were before this block were given them too.

| Folder | Cases | The readers as they were |
|---|---|---|
| `specs/tck/presentation@1` | 37 more, 102 in all: a reader must take 22 and refuse 80. Seven parts of a token, each in five other spellings, and two tokens to be taken beside them | took all 35 they must refuse |
| `specs/tck/rule@1`, new | 13 signed rules, of which a validator must take 6 and refuse 7, and 12 rules with receipts, for what counts as one | took 6 of the 7, and said yes in 4 of the 12 where the answer is *not yet* |
| `specs/tck/status-list@1`, new | 13 signed lists: take 3 and refuse 10. The least size and one byte short of it, the greatest and one byte more, lists that say they are shorter than they are, and an `encodedList` in other spellings | took 8 of the 10 |

### Each new guard, switched off by hand once

As before, a script outside the repository changed one exact text, ran the guard's tests alone, put the file back byte for byte and listed what failed. Some were made stricter instead, to see that an honest rule or list still reads. **Of 73 guards, 71 failed a test.** Four of those failed nothing at first, so each has a test now. The other two read a part that an earlier look has already held, so the answer is the same either way. They stay, so that a stranger's part has one decoder in each file.

| Part | Guards | What was switched off | Tests |
|---|---|---|---|
| Step 1 | 16 | the comparison itself · each place that reads a part: a JWS's header, payload and signature, and its signature where it is checked · a disclosure, and a part asked whether it names a member twice · an Indus token's three, and its signature where it is checked · a sealed artefact's four · a status list's text | attest's and predicate's `one-spelling`, `presentation-cases`, `status-list-cases`, `rule-cases` |
| Step 2, the validator | 7 | two queries that share a type, and a query beside itself · a query for several · an attestation's record id read at another claim or inside it, and no other type's · every option of `claim_sets` | `one-receipt`, `rule-cases`, `batch-rule` |
| Step 2, what counts as one | 19 | the whole of it · what may be one: two copies of one type, a record and its copy, one with no record id, two with the same (8) · the record standing for its copies, and no copy for it (2) · those told apart, and each of the others alone (2) · the bound on the readings, and a condition that ran out of steps (2) · a person's decision, the mark on the result, the checklist's note, the record's hash (4) | the same |
| Step 3, one list | 20 | what a list says of its own length (2) · each of the three ways: what zlib is told and answers, the stream's running total, its parts and its letting go, what an unzipper is told and gives back (8) · what is packed · our own writer (2) · why a list was refused (2) · each number, one less and one more (5) | `status-list-size`, `status-list-cases`, and `bin-node-smoke` for Node's own stream |
| Step 3, the lists of one file | 11 | that they are counted, carried and fetched · nothing begun past the total, and the one that passes it not kept · what a refused list and a good one count for · the caller's unzipper · the file's note (2) · the total, one list less and one more | `status-list-size` |

### What a caller meets on the next version, beside KS-A1d's table

| Read before | Now |
|---|---|
| A token with a part in another spelling: padded, in the other alphabet, with white space, or with the spare bits of its last character set | `MALFORMED_SD_JWT` for the issuer's part, `INVALID_DISCLOSURE` for a disclosure, `KEY_BINDING_INVALID` for the binding's, `MALFORMED_TOKEN` for an Indus token. In the holder's export, `MALFORMED_ARTIFACT`, or `SIGNATURE_INVALID` for a disclosure. A signature that is no signature, such as a short made-up text, may now be answered as a token that does not read, where it was one whose signature does not hold |
| A page's sealed artefact, or a status list's `encodedList`, so written | it does not open · `STATUS_LIST_UNDECODABLE` |
| In predicate, the same of a door's request, a record's binding, a seat's signature | `RULE_REQUEST` · the packet's problem *its binding does not read* · `SEAT_SIGNATURE` |
| A rule with two SD-JWT queries of one criterion that share a type, where either does not read the record id | `COUNTS_COPIES`, or `DISCLOSURE_GAP` where an option of `claim_sets` leaves it out. `readRule` refuses one signed before |
| A query for several attestation copies whose claim `record` is read at another path | `COUNTS_COPIES` |
| A yes that rested on two receipts that are, or may be, one record | *not yet*, and the person's checklist says that they count as one. A person decides, where there are more ways to tell them apart than are tried |
| A status list past 1 MiB once unpacked, or past 2,097,152 characters before | `STATUS_LIST_UNDECODABLE`. `createStatusBitstring` and `signStatusList` refuse to make one |
| The lists of one wallet's export past 64 MiB together | those past it are `STATUS_LIST_UNDECODABLE`, the file is `STATUS_LIST_INVALID`, and its note says why |

### Half a character, by runtime

This extends KS-A1d's paragraph *A text has one form in bytes on every runtime*. JSON can carry a text that ends in the first half of a pair. Given to `TextEncoder` on Bun 1.2.5, such a text **ends the process on Windows, and on Linux gives other bytes than the standard's.** The first was seen by KS-A1d's session, and again by the governance session. The second is the governance session's own run of 2026-12-24, on the image `oven/bun:1.2.5`: the process goes on, the half is dropped, and `"a\ud83d"` comes to one byte, where the Encoding standard gives four. attest and predicate write such a text as the standard does before they encode it, so they do neither.

### Found on the way, and not built

- **An unzipper a caller hands in** is told the bound, and attest cannot stop it while it runs. Stopping there is its maker's.
- **What a caller's own `fetch` brings back** (`fetchStatusLists`) is the caller's to bound.
- **Two receipts of two types are two,** even where one issuer gave one record under both. A rule has only the types' names to go by.
- **Two different bookings can be *not yet*** under a rule that counts and does not read the record id. Its author mends that by reading it.
- **The readers of the wallet, `kash`, `seat` and `identity-server`** that decode base64url for themselves were not changed. Each is its own package's.

### The end checks, at `4d46757`

| Check | Result, as seen |
|---|---|
| attest: `bun run typecheck:test`, then `bun test --timeout 120000` | passed: 1,237 pass, 1 skip, 0 fail, across 63 files. The one skipped is the founder's `NEXT:` test, as in KS-A1b |
| predicate, the same | passed: 471 pass, 0 fail, across 38 files, against this repository's attest |
| wallet, the same | passed: 320 pass, 3 skip, 0 fail, across 25 files, against the same attest and predicate. The three skipped are earlier blocks' |
| `module-manifest`, `muffler`, `seat`, `whiffin` and `identity-server`, which stand on attest here: `bun test` | passed: 477, 33, 406, 47 and 87 tests, 0 fail. Of `kash`, the type check alone was run, and passed |
| attest's `tsc --noEmit -p tsconfig.json`, and predicate's `tsc --noEmit` | exit 0, no output, each |
| `bun scripts/check-boundary.ts` | *licensing/publishing boundary OK* |
| `bun run check:kash-floor` | *the floor holds, with 5 waiver(s)*, the five already there. It failed first: the new generator in `specs/tck/rule@1` writes conditions that count receipts, and the floor asks what every count is. The floor's manifest now says that these are data and are never run, here and in the public tree's own |
| `bun scripts/export-public-tree.ts <a scratch folder>` | *1207 files; nothing closed; links resolve; trusted publishing lists every open package*. This block's 13 new files were in the tree. In it the floor, the boundary and this block's seven test files passed too. The folder was deleted |

The code at `4d46757` is `63ef124`'s. Each suite ran once, and none had to be run again.

## Dated note 2026-12-27 — the cost this record states (KS-B3)

*Two faults of this block's own*, in the note *KS-A1b, as built*, says what a text made to be slow took to read, and what the same text takes now. It stands as it was written. Such a text is read with no path built since `a09e4d9`, in the same block, so no published version read it any other way. The files that are kept up to date state no such cost: they say the bound, and what it guards.
