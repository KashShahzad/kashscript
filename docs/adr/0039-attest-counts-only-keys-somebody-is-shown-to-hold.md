# ADR-0039: attest counts only keys somebody is shown to hold — an Ed25519 key, a key that signed the request or an acceptance naming it, or a key the record names; two or more keys with fewer than two held fail as `KEY_NOT_SHOWN_HELD`

- **Status:** Accepted
- **Date:** 2026-12-04
- **Kept private until the fixed versions were published,** because this file says how the refused files are made, at the level of Indorania's ADR-0007. They went to npm on 2026-12-05, and the public tree takes this file and the `packages/*/test/ks-h1/**` folders since 2026-12-26 (KS-B2, step 8). Where it says *held back* below, it was, until then. Two costs a reviewer had measured are now told in words, without their figures. Where it gave the path of a file in a private repository, it names the part since 2026-12-27 (KS-B3).
- **Decision drivers:**
  - **WS-7's finding** (Indorania's ADR-0007, `1c91e5a`, 2026-12-02): attest `0.3.0-alpha.2` to `alpha.6` count one P-256 signature as two signers.
  - **d26 and d41:** two signatures or it is not proof. Two keys somebody holds, never one key and a key made to fit it.
  - **The prompt KS-H1** (DUEDALE-SESSIONS-2026-11-24): every honest bundle passes byte for byte; no format, entry point's shape or frozen sample changes; no count an honest bundle has is lowered; nothing is published.
  - **ADR-0007's rule:** a count only ever lowers. A refusal never turns into a yes.

## Context

An ECDSA signature `(r, s)` over a message hash `z` does not commit to the public key it is checked with. The signer's key is `Q = r⁻¹(sR − zG)`, where `R` is the nonce point. Two other kinds of key also verify:
- **the twin:** `r⁻¹(s(−R) − zG)` verifies the same `(r, s)`, and anyone holding the signature can compute it. Its private key, `−d − 2z/r`, is computable by the original signer and by nobody else, so a twin "held" by them is no more than a second key of their own, and gives no second party;
- **a key nobody holds:** for any point `R` with `x(R) = r` and any `s`, the key `r⁻¹(sR − zG)` verifies `(r, s)`, a signature nobody made.

Both are functions of `z`, the hash of the signed bytes. So neither can be named inside those bytes, and neither can name itself in a request or an acceptance it signs: each would need a fixed point of the hash. Ed25519 is different: its challenge hashes the key, and identity-core refuses small-order and non-canonical keys (ADR-0007 tried 100 of 100).

WS-7 made three kinds of file. Each passed `verifyCountersignBundle` and `attest verify` as a two-signature proof on `alpha.6`:
1. **One key and a key nobody holds.** A P-256 key signs and accepts, its twin rides beside it, and a third key asks.
2. **One key and another nobody holds.** An Ed25519 key signs and accepts, a key nobody holds carries a signature nobody made, and a third key asks.
3. **Two parties and keys nobody holds.** Two real parties sign, and keys nobody holds ride beside them; the count read four.

The engine, the desk, Indusland and the wallet all read attest's count. Indorania's UI already counts a second time, in its own checker; the kernel is the place to fix it.

## Decision

**`packages/attest/src/held.ts`**, internal and not in `exports`: `heldSigners(keys, { payload, signedTheirName })` keeps each key, in the order given, that is any of:
- **Ed25519;**
- **in `signedTheirName`:** the requester, when the request's own signature verifies under it, and the countersigner of each acceptance whose own signature verifies under it. Each body names its signer, so a key that was made to fit cannot have signed it;
- **named by the record:** the base58 body of its `did:kash` occurs in the payload's bytes. A `did:key` spelling of the same P-256 key carries the same body (an Ed25519 `did:key` adds a multicodec prefix, but an Ed25519 key is counted without being named).

**`verifyCountersignBundle`:**
- The acceptances' own signatures are checked first, and then the held set is formed. A malformed acceptance keeps its place, so the first fault in bundle order stays the reason.
- **`held` replaces the verified keys wherever signers are counted or compared:** `subjectVerifiedKeyids`, `independentSignatureCount`, `twoSignatureProof`, `requesterSignedSubject`, each acceptance's `countersignedSubject`, and the requester note's list.
- **Fewer than two distinct keys verifying leaves the report as it was.** One key is never lowered to none: with no second key, there is no count to double, and an honest record waiting for its other side keeps its one signer.
- **Two or more keys verifying and fewer than two held fails as `KEY_NOT_SHOWN_HELD`,** a new reason. Earlier reasons still win, as `fail` always did.
- **A note names each key left out.** Its words avoid *reason*, *fault* and *FAIL*, the plain layer's rule.
- `subjectSignatureOk` still means that some signature verifies.

**The other paths:**
- **The holder's bare envelope** (`analyseDsse`): the note *would count as countersigned* appears only for two keys shown held from the envelope alone (Ed25519, or named by its bytes). Otherwise a different note says that the envelope alone does not show two keys somebody holds.
- **The cohort profile:** `UNEXPECTED_SIGNER` reads every key whose signature verifies (`everySigner`), not the held set. A real, unnamed third P-256 signer is still refused.
- **`verifyEnvelope`:** its doc comment says it reports signatures, not who holds their keys.
- **Paths already bound against a key nobody holds, now tested:** session receipts, where the open line names both parties (`FOREIGN_SIGNER`), and helper quorums, which count the set the prior key named (`helperSetSha256`). Session receipts were **not** bound against one key named twice: the review found it, and it is closed below.
- **No code change in** copies (`eligibleIssuers`), the holder's `keySources` and `attestation`, predicate's `readReceipts`, the wallet, kash's `verify` and pack install, or the CLI. They read the report.

**Versions:** attest `0.3.0-alpha.7`, predicate `0.3.0-alpha.9`, wallet `0.1.0-alpha.9`, and kash `0.6.0-alpha.3`, whose bundle carries attest's checker; after the review, terms `0.1.1` (F4, below). identity-server, whiffin and muffler count nothing and stay as they are.

**Held back from the public tree until the publish:** `packages/*/test/ks-h1/**` (the P-256 arithmetic, the fixture maker, WS-7's three kinds of file as fixtures, and their tests in attest, predicate, the wallet and kash), and this ADR. The public words (the specification, attest's README, the change log, the code's comments and the commit messages) say the rule, what is refused, and why in general words.

## The review, and what it closed

A fresh session on Opus 5.5 was given the block and the commit `59f6364`, not the run log, and tried to make one key count as two by any path. It found nothing that makes a key nobody holds count through `verifyCountersignBundle` or anything that reads its report. It found three older paths where **one key a person holds fills two places**, and one new softening. Each finding was closed test-first, the test red on the code as it was:
- **F1, session receipts** (`exchange/session.ts`). The parties were compared as strings, so a `did:kash`, its `#fragment` and its `did:key` named one key as both parties. Only that key's holder could do it, but the receipt was proof, the holder called it countersigned, the wallet *signed by both*, and the CLI passed. Now each party is compared by `canonicalSignerOf`, so one key named as both fails as `PARTIES_INVALID`, with a note. Honest receipts are untouched: their parties are two keys.
- **F3, the attestation record** (`attestation/forms.ts`). `verifyAttestationRecord` never asked the two sides to be two keys. Four shapes passed with one key's signature: the counterparty's mandate names the issuer's key · the issuer's delegate is the counterparty · both mandates name one delegate · a `did:web` issuer that the caller resolves to the counterparty's `did:kash`. Now the key answering for each side (its own, or its delegate's) is compared as a key, through the resolver, and one key for both fails as `COUNTERPARTY_SIGNATURE`. `COUNTERPARTY_IS_ISSUER` in `faults.ts` stays a structural check: a party there is a `did:kash`, which has one spelling, or a `did:web`, which only the verifier's resolver can tie to a key.
- **F4, terms' quorum** (`terms/src/manifest.ts`). `compileManifest` took an attestor listed twice, under a second commitment, and the strict-majority guard counted list entries. Now, in the attestors, the dispute arbitrators and the witnesses, each entry's `kid` is a key of its own `did`, its `didCommitment` is keccak-256 of the `did` (as `PartyRef` says), and no key is listed twice; a draft that breaks one fails as `INVALID_MANIFEST`. terms `0.1.1`. Indusland's doors, its one consumer, build every attestor this way already.
- **F2, new with this change.** (a) `subjectVerifiedKeyids` now lists the keys counted, so a reader that refuses extra signers from that list sees fewer. The desk's invoice intake asks that exactly one key signed, from the report. It pins `alpha.2` and is unaffected until it re-pins, when it must read the envelope's own signatures. The specification says so. *(Wrong about the intake: it already reads the envelope. Corrected 2026-12-05, below.)* (b) An organisation asks, two phones sign, one accepts, and the record names neither. The second phone is refused, because its bytes are those of a twin. No such bundle exists at hand. Read literally, this lowers a count an honest bundle could have; it is the founder's call (*Negative*, below).

## The second review, and what it closed

A second fresh session on Opus 5.5 was given the block and the commits to `bd8a5fe`, not the run log, and tried again. Within the rule as `bd8a5fe` worded it, the session receipt and terms' check of parseable spellings held. It found six things, each closed test-first, every case red on `bd8a5fe` (`test/ks-h1/review.test.ts` in attest and terms, held back; honest counterparts in the public `attestation.test.ts`, `au3.test.ts` and `manifest.test.ts`):
- **R1, a party's own key on the other side** (`attestation/forms.ts`; medium, older). F3 compared the key answering for each side, but a side answered through a delegate was only its delegate, so the client's mandate to the agency's key passed while the agency signed through its seat, and so did the mirror and the crossed case. A `did:web` principal acting through a delegate passed the same way. Now each side is its party and its delegate, compared by name and by key — the key of each signature that verified for it, on the record and the party's own on its mandate — and the two sides share none. Where a mandate does not check, the overlap is still reported: declared so, it is refused as such.
- **R3, the comparison skipped what it could not name** (`attestation/forms.ts`; low, new in `bd8a5fe`). It resolved each key a second time and skipped a key it could not name: a resolver typing a P-256 key `ES256`, answering once per keyid, or failing on a second lookup. A key whose bytes read differently the second time did the same. Now one check asks the caller's resolver once for each keyid it answers, reads the key once into a copy, and checks every signature with the key that copy's `did:kash` names, Ed25519 when its type says so and P-256 otherwise, as `verifyBytes` reads a key (`src/check-keys.ts`, internal). What is compared is the very key each signature was checked with. The holder's note on a bare envelope takes the same rule: it called one key, held under two keyids, two keys when a resolver answered differently the third time, or when a P-256 key was held once compressed and once not. `keyIdentityOf` now names a P-256 key by its compressed point.
- **R2, terms' classes** (`terms/src/manifest.ts`; medium, older). The state machine resolves when any one class reaches its own threshold, but compile checked only `threshold`, so "2 of 3" with class 1 at 1 resolved on one signal. Now each class with a threshold is a strict majority of the attestors assigned to it, never more than all of them; classes are 1, 2 or 3; and `threshold` is the classes' sum, as its type says.
- **R4, spellings terms could not parse** (low, older). A did with a space, a zero-width character, an upper-case method, a query or a path was compared raw. Now each listed signer's `did` is a `did:kash`, a `did:key` or a `did:web`, written as a DID and at most 1,024 characters long, which also bounds the cost of reading it (the reviewer's note: that cost grew with the square of the length). A `did:web` is named by its domain in lower case, without a trailing dot or the default port, and its path, with escaped unreserved characters written out. Two `did:web` signers on two domains stay two names: whether they hold one key is known only to whoever resolves them, and the README says the caller that maps a signal to an attestor counts one key once.
- **R5, three honest refusals in `bd8a5fe`** (low). A commitment in upper-case hex now passes, as a completion receipt's does; a `kid` that is its `did` itself passes. Two entries under one `did:web` stay refused: a signal is counted under its did's commitment, so they would be one signer counted twice by the guards, and the second could never be heard.
- **R6, a draft missing a list** threw a `TypeError` (very low). Now `parties`, `validation`, `witnesses` and `priorityClasses` are refused by name.

**Not changed, and why.** The state machine trusts its caller for every event: a truth signal's class and commitment, and the arbitrators' settlement as one event, whose quorum the caller gathers. A session receipt that names a party by a very long name still costs more to read than it should, as before KS-H1; that cost is identity-core's base58 decoding, outside this prompt. *(Closed on 2026-12-26 by KS-B2: identity-core refuses a name longer than any key before it decodes any of it.)* Indusland's manifest compiles to the same id on terms 0.1.0 and now. Every report at hand is as at `bd8a5fe`: countersign bundles, held envelopes, cohort records, holder exports, session receipts and attestation records, 0 changed. Thirty planted removals of this round's clauses and eleven of the earlier rounds', on the code as it is now, each turn a test red.

## Consequences

### Positive
- **The three kinds of file are refused by every path that counts,** under Node from `dist` and under Bun from source. Each planted removal of a clause turns a test red.
- **Every honest bundle at hand reports as before.** A read-only inventory with the old checker over every JSON file in the repositories found 116 bundles in Duedale 2.0, 9 in Indusland 2.0, 40 in Oreoasis and 9 here, with no key left out. The only keys left out at hand are in the samples Indorania's site tests its checker with, WS-7's three files. A work record names who did the work, and every other P-256 signer accepted in its own name.
- **The engine's six served practice bundles are pinned** to the full reports they gave on `alpha.6` (`test/vectors/held-honest`), field for field.

### Negative / accepted trade-offs
- **A P-256 key that signs beside another key, and neither asks, accepts nor is named by the record, is not counted.** Nothing at hand does this. A future flow that adds such a co-signer must name it in the record, or have it accept. A second phone that signs and does not accept is that case: by its bytes alone it cannot be told from a twin (the review's F2b).
- **A key named in another spelling** (a JWK, hex) is not seen as named.
- **With two or more keys verifying and none held, the count is zero,** as in Indorania's UI. Only a padded file reaches this case.
- **A reader outside attest that takes `subjectVerifiedKeyids` as everyone who signed,** to refuse extra signers, no longer sees the keys left out. It must read the envelope itself, as the cohort profile now does. RP-1 checks the engine and Oreoasis for this.
- **Indorania's UI needs a sentence for `KEY_NOT_SHOWN_HELD`,** and its test of the forged files expects `NOT_COUNTERSIGNED`. Its own count reads only the `did:kash` spelling, so it is stricter than the kernel; that is its own choice.

## Alternatives considered
- **Filter in `verifyEnvelope`:** it would refuse honest single-signer P-256 envelopes, such as device-asserted records. Rejected.
- **Filter even when one key verifies:** it would lower an honest record waiting for its other side to none. Rejected.
- **Reuse `NOT_COUNTERSIGNED`:** a reader could not tell why. The prompt asked for a reason code of its own.
- **Carry the key inside every P-256 signature's protected bytes:** a format change, which the prompt forbids.
- **Leave it to each reader,** as Indorania's UI did: every reader would have to write it again. The count is the kernel's.

## Ruled 2026-12-05, at the founder's delegation: the second phone

The founder's *"do all yourself"*, given to KS-H1's *Yours to do*, which asked him to decide the second phone (its point 3). **The first trade-off above stands, with no exception.** A key that signs beside another, and neither asks, accepts nor is named by the record, is not counted.
- **How a second device counts:** it accepts in its own name. An acceptance that names its key is one of the three ways a key is shown to be held, and a bundle carries one acceptance for each acceptor. No format changes.
- **Why:** by its bytes, such a phone cannot be told from a twin, so counting it would count the twins again. ADR-0007's rule is that a count only lowers. No flow, sample or record in any repository has this shape (the inventory above).
- **When to open it again:** only for a flow that cannot have the device accept, with that flow's design in hand.

## Corrected 2026-12-05: the desk's intake needs nothing

F2(a) above says the desk's invoice intake would have to read the envelope's own signatures when it re-pins. **It already does.** Its step 2 refuses any subject whose envelope does not carry exactly one signature, before attest is asked, on any kernel. Step 5's check of `subjectVerifiedKeyids` comes after that.
- **The desk's `a9dda24`** holds step 2 in place with a test: a second signature the kernel does not count, or the same signature twice, is refused as `subject`. With step 2's guard removed, the test fails.
- **The rule in F2(a) still stands:** a reader that refuses extra signers reads the envelope, not the report. The intake was such a reader all along.
