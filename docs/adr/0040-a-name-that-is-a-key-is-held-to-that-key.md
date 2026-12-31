# ADR-0040: a name that is a key is held to that key — an audit bundle that lists a `did:kash` or `did:key` beside another key, or is shown signed under one by another key, fails as `SIGNER_MISNAMED`; a key read from the file stays marked as read from the file

- **Status:** Accepted
- **Date:** 2026-12-05
- **Kept private until the fixed versions were published,** because this file says how the refused files are made, at the level of Indorania's ADR-0007. They went to npm on 2026-12-05, and the public tree takes this file since 2026-12-26, with ADR-0039 and the `packages/*/test/ks-h1/**` folders (KS-B2, step 8). Where it says *held back* below, it was, until then. One cost the review had measured is now told in words, without its figures. Where it gave the path of a file in a private repository, it names the part since 2026-12-27 (KS-B3).
- **Decision drivers:**
  - **WS-7's F4** (Indorania's review, 2026-12-04; its ADR-0007's note, RUN-LOG and ROADMAP row 17): attest's audit-bundle check takes the key a file, or a caller's key file, lists beside a name, and never asks whether a `did:kash` or `did:key` name is that very key.
  - **The founder's ruling of 2026-12-04:** the kernel's part joins KS-H1, before RP-1, so that the engine and Oreoasis move once. A `did:kash` or `did:key` name that is not the key that signed is refused, with a reason code of its own. A key read from the file stays marked `selfAsserted`. A name that names no key keeps today's behaviour. Every honest record passes as before. The ruling never reached KS-H1's block in the root, so attest `0.3.0-alpha.7` was published without it. Asked again on 2026-12-05, he chose: hold RP-1, build this, publish once more, then move every consumer once.
  - **d26, d28 and d41:** a record is checked by its keys, and never by what a file says about them.

## Context

An audit export (`oreoasis-audit-export/1`) is one DSSE envelope over a session's ledger rows. Its `dids` list each name, the envelope's signer and every row's actor, beside a public key, and both checks read those keys: the envelope's signature, and each row's.

A `did:kash` or `did:key` name, with or without a `#fragment`, is itself a key (`resolveVerificationKey`, `canonicalSignerOf`). On `0.3.0-alpha.7` and before:
- **A file that lists somebody's `did:kash` beside the maker's own key** checks as signed by that `did:kash`. The maker signs the envelope under the name, writes rows under it, and lists the name beside their own key. `attest verify` prints the name as the signer. The CLI says INTEGRITY ONLY, because the key came from the file. A library caller that reads `ok` and `dsseVerifiedKeyids` sees the name.
- **A key file that pairs a `did:kash` with the maker's key** does the same, and lifts *integrity only*. This is so even when the file never lists the name.
- **A row's actor** can be named the same way inside a record its host signed honestly.
- **`selfAsserted` was all or nothing.** A key given for one name made the report say nothing came from the file, while another name's key, read from the file, was what verified. So `attest verify --key "<A> <hex>" --signer-did <B>` exited 0.

The holder and the attestation record were already bound by their default resolvers, which answer a `did:kash` with its own key. A caller's own resolver could answer otherwise.

## Decision

**One rule, `heldToItsName` (`check-keys.ts`, internal):** a keyid that names a key is answered only with that key. Answered with another, it is answered with nothing. A keyid that names no key (a `did:web`, a label such as `visa:<hex>`, a colon name such as `did:kash:oreoasis:kernel:host`, which `resolveVerificationKey` does not parse) is the caller's, as it always was. `bytesHeldToName` reads a file's bytes as the type of key the name names. A keyid written to be read as a key that it is not is answered with nothing too (*The fresh review*, below).

**`verifyAuditBundle`:**
- **A new `reason` field,** `AuditBundleFailureReason = "SIGNER_MISNAMED"`, null otherwise. `ok` also needs it null. It is set when:
  - an entry in the file's `dids`, the signer's or a row actor's, lists a name that is a key beside another key; or
  - a signature under a name that is a key verifies under the other key it was offered, by the file or by the caller. That is the record saying a key signed it that did not.
- **Never reported as a signer.** The resolver answers such a name with nothing, so it is never in `dsseVerifiedKeyids`.
- **A key file that is only wrong about an honest record** is not called misnamed. Its signature does not verify under the key given (`dsseOk` false, `reason` null), as before. Indorania's checker calls this a key-file mismatch, and its record test pins that.
- **`selfAsserted` is false only when trusted keys were given and every key that verified is one of them.** A key given for one name lifts nothing from another. With no key given it is true, and with the signer's key given it is false, as before.

**`attest verify`** prints `reason : SIGNER_MISNAMED`. Its plain layer adds what was checked (*that any name written as a did:kash or did:key is that very key*) and, on a refusal, *who made it — a name in it written as a did:kash or did:key does not match its key*. Its file-key clause follows `selfAsserted`, not whether `--key` was passed. The exit codes are unchanged: a refusal is 1, and *integrity only* is 3.

**The caller's resolvers:**
- The attestation record (`keysOnce`) applies the same rule to the resolver's answer. Every other check that takes a resolver holds it at its entry (`heldResolver`, from the review's round): `verifyHeldRecord` for every kind it reads, `makeKeyResolver`, `verifySdJwt` and `verifyStatusList`. predicate's readers reach attest through the last two.
- A signature under a `did:kash` keyid answered with another key verifies nothing, so the check fails with the reasons it already had (`ISSUER_SIGNATURE`, `SIGNATURE_INVALID`, `ISSUER_KEY_UNRESOLVED`).
- No union gains a member there, so no consumer's table of reasons breaks.

**Unchanged:**
- `verifyEnvelope`, every format, entry point and frozen sample.
- `importAndVerify`, which checks rows under the keys the file lists; its report names nobody.
- The spelling `requireSignerDid` compares.
- A name that names no key, even one listed twice with two keys: the ruling keeps today's behaviour.

**Shown by:**
- **Tests first** (`packages/attest/test/ks-h1/misnamed.test.ts`, held back): 13 of 13 failed on the code as it was. The public `test/names-held.test.ts` failed 5 of 5 only for the new field. The review's round added `misnamed-review.test.ts` (held back), whose 17 failed before its fixes, predicate's `test/ks-h1/misnamed.test.ts` (held back, 1 of 1 failed), and one public test of did-shaped labels, which passed before and after.
- **Planted removals:** twenty-five over both rounds, each turning a test red.
- **Old against new:** every audit-bundle-shaped file on disk under A-List (the Oreoasis fixture, here and in the public clone) reports as before with `reason: null`, under no key, a required signer and the signer's key given.
- **kash:** its held-back test runs the misnamed file through the checker it carries.

**Versions:** attest `0.3.0-alpha.8`. predicate `0.3.0-alpha.10`, wallet `0.1.0-alpha.10` and kash `0.6.0-alpha.4` change only their attest. terms, identity-server, whiffin and muffler read no name against a key and stay as they are.

## Consequences

### Positive
- No file, and no key file, can make attest name a `did:kash` or `did:key` that is a key as the signer of a record that key did not sign, and a name written to be read as one is refused too. A plain-ASCII name that differs from a key's, by a character added or a colon name after it, names no key, and is a label read beside the key it is given, as the ruling keeps (*Residual*, below).
- A key read from the file is always said to be one.
- The rule lives in one function, used by the bundle, the attestation record and the holder.

### Negative / accepted trade-offs
- **Indorania's checker** derives its failing reason from `dsseOk` and `requiredSignerVerified`. On the fixed kernel, its F4 tests read `SIGNATURE_MISMATCH` or `KEY_FILE_MISMATCH` where they expect `SIGNER_MISNAMED`, until one line reads the kernel's `reason` first. Its peer range admits `alpha.8`. The line is Indorania's to commit.
- **Oreoasis's check of its ledger** passes a caller's host name and key unchecked. Honest pairs pass as before; a misnamed pair now fails.
- **The engine and Oreoasis keep copies of the old check,** the engine in its audit export and its stand-alone verifier, Oreoasis in an older host, with the same fault. They are theirs, for a prompt of their own. *(2026-12-26: the engine's check calls attest's own since 2026-12-07, its RP-1c. Oreoasis's copy stands with its older code, which is outside its build and is never run.)*
- **A name that names no key** is still read beside whatever key it is given, and Indorania's `answersTo` remains the caller's way to tie such a name to a key. This is the founder's ruling, not an oversight.
- **Indorania's record test** builds an `AuditBundleVerifyReport` literal without `reason`, so its typecheck fails (TS2741) on `alpha.8`. Since it typechecks on every kernel its range admits, where an annotated literal with `reason` would fail the other way, the literal takes `reason: null` under a type assertion. That is the same commit as its checker's line.
- **A report can now fail with every other field passing.** Indorania's checker, as it is, would then call it an anchor mismatch, and Oreoasis's check says *envelope or anchor does not verify*. Both read wrong for a misnamed record; neither passes one. The first is Indorania's line above; the second is Oreoasis's wording, reported for RP-1.

## The fresh review (2026-12-05)

A fresh session on Opus, given F4's text and the two commits only, worked in a scratch clone and tried to make a record name a key that did not sign it, or keep a file's key unmarked, by any path. Every parsing spelling, a name listed twice, upper-case hex, the per-key `selfAsserted` and the honest fixture's exit codes held. Each finding below became a held-back test that failed (`misnamed-review.test.ts`, predicate's `misnamed.test.ts`), then a fix:

1. **A name written to be read as a key passed as a label.** A zero-width or invisible character, a no-break space, a direction override, a path or a query after the key, `DID:KASH:` in capitals, or another script's look-alike letter all fail to parse, so they were labels, and a file could pair one with any key. **Now:** `standingOf` reads the first characters of a name that does not parse after NFKC, without the characters nobody sees, in lower case, and with other scripts' look-alike letters read as Latin. If that reads `did:kash:` or `did:key:` and the name is not a plain-ASCII name in a did's shape (a word, colon names, an optional fragment: `DID_SHAPED_LABEL`), it is *a key it is not*, and is answered with nothing and refused beside any bytes. Real names (`did:kash:oreoasis:kernel:host`, `did:kash:operator:shop-owner`) keep their behaviour, and a public test pins four such names.
2. **A caller's resolver was held only on the audit bundle and the attestation record.** A resolver answering a `did:kash` with another key made a held SD-JWT, Kash-Event or Indus token, `verifySdJwt` and `verifyStatusList` count that other key's signature as the name's, and predicate's `readReceipt` with it. **Now:** `heldResolver` wraps the resolver at each entry. The narrower guard inside `analyseDsse` went, so each path has one guard.
3. **`attest verify` on an Indus token** checked a token whose `kid` is a `did:kash` with a key file's other key, and printed the `kid` as its signer. **Now:** `verifyIndusToken` holds a `kid` that names a key to the key given (`signer-misnamed`, before any other reason), and the plain layer then names nobody. A `kid` that names no key is paired by the caller, as before.
4. **A very long name took quadratic time** to decode, so one name in a file could hold up whoever read it. **Now:** `resolveDidKey` and `resolveVerificationKey` refuse a did longer than 128 characters before decoding (`LONGEST_KEY_DID`); no key's did is near that length.
5. **A name could write its own lines in the CLI's output:** a line break, then `RESULT: PASS`, then a terminal escape that hides the rest. This was there before F4. **Now:** `out()` writes every control character, line break, invisible character and direction mark as `\u{XXXX}`.
6. **The plain words** said *nobody — the file carries no signature* when a signature was there but did not check, and named the signer when only a row's actor was misnamed. They now say *nobody — no signature on it checks* and *who made it*.
7. **The options' documentation** now says that `trustedKeysByDid` sets the key for the envelope's signature, and that rows are checked under the file's keys.

**Kept, and why:**
- `selfAsserted` stays false when trusted keys were given and nothing verified. Nothing is then claimed, and the report already fails.
- `importAndVerify` checks rows under the file's keys and ignores the caller's map, and the envelope's `payloadType` is not compared. Both were there before; the rows' names are held by the `dids` check, so neither lets a name pass beside another key. They are left for a prompt of their own. *(2026-12-27: an export signed under another `payloadType` than an audit export's is refused since KS-B3, as `PAYLOAD_TYPE_MISMATCH`. Rows are still checked under the file's keys.)*
- The public `specs/attest.md` row and attest's README line now say the rule in general words, with nothing on how a refused file is made (KS-H1's rule).

**Residual, for the founder:** a plain-ASCII name one character off a key's (`<a key's did>2`, `<a key's did>:x`) is either another key or a label: the ruling keeps a name that names no key as it was. Any letter outside plain ASCII makes such a name one written as a key that it is not, and it is refused. A reader compares a name in full; the CLI shows it as it is written, with nothing hidden.

## Alternatives considered
- **Throw on a misnamed name.** Refused: the verifier reports what it found and throws only on malformed input (AU-3).
- **Check rows under the caller's keys.** Refused: a mismatch would surface as a `TamperError`, which says a row changed. It did not.
- **Refuse a name that names no key when the key file and the file disagree, or when it is listed twice.** Refused by the ruling: such a name keeps today's behaviour. Where it is the signer, a wrong key file already fails its signature.
- **Keep `dsseOk` true for a signature valid under the offered key**, so that a consumer's reading of `dsseOk` stays as it is. Refused: the name would then count among the verified signers, which is the fault.
