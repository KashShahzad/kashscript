# ADR-0041: The module manifest and the seat's device join the open protocol as `@kashscript/module-manifest` and `@kashscript/seat`; their names join attest's registry, the acts in force become the checker's own input, and Oreoasis keeps the rules

- **Status:** Accepted
- **Date:** 2026-12-06
- **Decision drivers:**
  - **ECOSYSTEM d102:** the manifest's package is published from KashScript's protocol, and the manifest's rules stay Oreoasis's to write.
  - **d87:** whatever checking a record needs is Apache-2.0. A part that reads a manifest, or checks a seat's sign-in, needs these two packages.
  - **The workspace plan (§4.4, §10, §12):** both packages are to be open and published from this protocol, with conformance cases. Then Oreoasis, the engine, Indusland and the renderer each pin one copy, and anyone can check a manifest and a seat's signature from npm. No provisional name may enter a real ledger before the studio's first real day.
  - **The prompt OS-11 (2/2)** (OREOASIS-SESSIONS-2026-11-22): the founder approved its plan and chose the two names on 2026-12-06.

## Context

OS-11 (1/2) and its review settled two things in Oreoasis's repository on 2026-12-04: the manifest's next version, `module-manifest/2`, and a sign-in that several parts can check. They also cut the seat's device out into a package of its own. Both packages were Oreoasis's private workspace code. Every identifier they wrote was provisional, on a list kept in Oreoasis's ROADMAP. A provisional name cannot go into a ledger that has to be replayed for years: renaming it later would be a format revision.

## Decision

### 1. The names

The packages are **`@kashscript/module-manifest`** and **`@kashscript/seat`**. Each directory under `packages/` takes its package's name, because the publish script publishes `@kashscript/<directory>`.
- *module-manifest* is the format's own name. The kernel already has other manifests (`floor.manifest.json`, attest's export manifest, `package.json`), so the plain word would be ambiguous.
- *seat* covers the `seat-*` formats.

Both names were free on npm on 2026-12-06. Taking them is the founder's step (`docs/publishing.md`, §2a and its note of 2026-12-06).

### 2. The registry

**attest `0.3.0-alpha.9` appends every name the two packages write, and edits nothing.** A test holds every row registered in `0.3.0-alpha.8` against a snapshot taken before the edit. predicate `0.3.0-alpha.11` changes only the attest it names, so that the manifest's package and predicate name the same attest.

**Six domain-separation tags join `DST_REGISTRY`:**
- **`dsse-type`:** `application/vnd.kash.module-manifest+json` and `application/vnd.kash.seat-request+json`.
- **`merkle-leaf`:** `kash-ledger-row-v1\n` and `kash-ledger-head-v1\n`. A leaf is `SHA-256(0x00 ‖ tag ‖ 32 bytes)`, as the family already defines it.
- **A new family, `tagged-hash`:** `kash-seat-part-v1\n` and `kash-seat-statement-v1\n`. A tagged hash is `SHA-256(utf8(tag) ‖ utf8(JCS(value)))`, a hash that something else signs or lists. As with a leaf, nothing signs the tag alone. Widening `DstFamily` is additive: its readers store the value and never switch on it.

**Format ids go in a second append-only list, `FORMAT_REGISTRY`** (`lookupFormat`, `isRegisteredFormat`). A format id is the version string inside signed or hashed bytes, such as `seat-sign-in/2`. It is not a domain-separation tag.
- **The list is separate so that `isRegisteredDst` keeps its meaning.** A trust list names the tags its issuers may sign under. If format ids were rows of `DST_REGISTRY`, a trust list naming `seat-sign-in/2` as a tag would pass. Two tests check that it does not: the publisher's side refuses to sign such a list, and a list signed by hand fails as `TRUST_LIST_UNREGISTERED_DST`.
- **It holds the one list's ids as written:** `module-manifest/2`, `words/1`, `procedure-steps/1`, `seat-sign-in/2`, `seat-register/2`, `challenge/2`, `seat-request/1`, `seat-evidence/2`, `ledger-entry/2`, `/log/ledger`, and the ids that stay in Oreoasis's own code (`ledger-witnesses/1`, `prepared/1`, `helper-key/1`, `model-acceptance/1`, `model-recording/1`).
- **It also holds ids that were not on the list, so that none of them can ever be reused:**
  - the first forms the seat's device still reads or refuses: `seat-sign-in/1`, `seat-register/1`, `challenge/1`;
  - OS-3k's versions, which are already in recorded bytes: `ledger-entry/1`, `work-mandate/1`, `audit-line/1`, `ledger-export-request/1`, `seat-export/1`.
- **`seat-evidence/1` is registered with `refused: true`.** The device holds the string only in order to refuse it. Registering it marked refused takes the name for good.

**What is not registered:** act names, since there is nothing to register; and `catalogId`, which waits for WS-11. **No identifier names a product, so none was renamed.**

**The owner field is documentation, and no reader compares it.** In rows written before 2026-11-20, `oreoasis` names the receipts engine, which is now Duedale (d99). In the rows added here, `oreoasis` names the operations system. `oreoasis → @kashscript/<package>` marks an id that Oreoasis writes the rules for and the package writes.

### 3. What moved, and what stayed in Oreoasis

The packages are copied from Oreoasis's commit `87b03b0`. They change only where an open package needs it.

- **The acts in force are the checker's own input.** Oreoasis's copy pinned the classes and confirmations of its 59 acts in force (its core at version 6 and its agencies cartridge at version 3), as `CORE_CLASS_FLOOR` and `CORE_CONFIRMED`. That is one host's data. In the package, every check that uses it takes a required `inForce: { classes, confirmed }`:
  - the functions are `heldClass`, `heldConfirm`, `wordKeysOf`, `lintManifest`, `checkSignedManifest`, `heldOffer` and `offerProblems`;
  - a reader with no acts in force passes `NONE_IN_FORCE`, and `readInForce` reads a table strictly;
  - a missing table throws, so no caller gets a different verdict without choosing to;
  - **the rules do not change:** lints 9 and 13, R3 and R8 read exactly as before, and only the table's source moves. A stranger's manifest is never judged by Oreoasis's act names.
- **The practice publisher stays in Oreoasis,** with its committed keypair and its trusted list by mode. A key that everyone holds belongs in no public package. The one test that signed as that publisher now signs with a generated key.
- **A device's relying-party name defaults to its `rpId`.** Oreoasis's copy defaulted to "Oreoasis". The name is display only and never in signed bytes. Oreoasis's own layer keeps its name.
- **Comments:** a sentence that named Oreoasis as the format's actor names the role instead ("the host", "the part"). The provisional markers say *registered*. Paths into Oreoasis's tree and its decision records' numbers are gone, and provenance labels such as OS-11 and R1 stay.
- **`POWERED_BY` is kept byte for byte, though it holds product names.** It is a lint's list of words a manifest may not use to say who powers it. Those are not identifiers, and this decision changes no lint.
- **The four sample manifests are test material.** They are drafts of Oreoasis's four modules, and they are neither exported nor packed. Oreoasis keeps its own copy for its bench.
- **The build:** the sources import `./x.ts`, so the package configs set `rewriteRelativeImportExtensions` and emit declarations. They also set `exactOptionalPropertyTypes: false`, as Oreoasis's base did; `sign.ts` would fail under it, and the source stays unchanged.
- **The seat's bundle test is this repository's own.** Bun's browser bundle of the package may load only the package's source, attest's and identity-core's. It may hold no manifest, no manifest package, nothing under a `cartridges` folder, and no act's name from any manifest this repository holds. Each of those is planted once and must fail.

### 4. The specifications and the conformance cases

`specs/module-manifest.md` and `specs/seat.md` (the text is CC BY 4.0) were written from the copied source, each with a worked example checked against its package. The conformance cases are `specs/tck/module-manifest@2/` and `specs/tck/seat@2/`. Each folder's `make-cases.mjs` uses only Node's built-ins and imports none of our code, and its keys come from hashes of fixed public labels. Each package's `test/tck.test.ts` runs every case, and is shown to fail when its checker accepts everything or refuses everything.

**The generators were written from the specifications alone,** by people who never opened the packages. That tests whether a stranger can build from the text.
- **The manifest:** the generator wrote `cases.json` byte for byte on its first run, matching the size and SHA-256 the specification gives. Its author named six things the text left them to infer, and §10 now says them (text v1.1). The package passes all 159 cases.
- **The seat:** the generator wrote all 270 cases, across the 30 kinds `specs/seat.md` §11 defines, and the package agrees with every one. Its author was stopped before reporting what the text left them to infer (the founder's budget, 2026-12-07), so the seat's text has had no such pass yet.
- **The forged take, fixed on 2026-12-07 at the founder's ruling:** evidence took a seat's take at its word for the passkey's `did` and `alg`, so one passkey could stand behind two seats under two names. It now derives them from the take's COSE key, as `rememberSignIn` already did. The case `take-names-another-key` was added first and failed, then passed: 271 cases.

### 5. How a change to the rules arrives

Oreoasis writes the rules (d102). This repository changes them only after Oreoasis has.
1. Oreoasis writes the rule in its own decision record.
2. A kernel prompt here changes the conformance cases first, then the code, bumps the version, and mirrors the public repository.
3. The founder publishes.
4. Oreoasis re-pins, and so does every other part that pins the package.
5. Oreoasis's own data (its acts in force, the publishers it trusts, its practice publisher) changes with no release.

A new version of a format takes a new id, appended to the registry. A conformance case is never edited to make code pass. If a case and the code disagree, the specification is read again; if the code breaks a rule it documents, that is raised, not quietly fixed.

### 6. The switch in Oreoasis, after the publish

Nothing changes in Oreoasis until the packages are on npm. Then a session at the founder's word:
- **`packages/manifest` becomes a thin `@oreoasis/manifest`.** It does `export *` from the package, and adds Oreoasis's own acts-in-force table, its practice publisher and `TRUSTED_PUBLISHERS`. It also adds local exports of `heldClass`, `heldConfirm`, `wordKeysOf`, `lintManifest`, `checkSignedManifest`, `heldOffer` and `offerProblems`, bound to its table; a local export takes precedence over `export *`. It keeps its fixtures and their export.
- **`packages/seat` becomes a thin `@oreoasis/seat`** with every subpath. Its root and `./device` export a subclass whose relying-party name is "Oreoasis". It keeps its bundle test.
- **Imports elsewhere in Oreoasis do not change.** Tests that read the copied sources by path read the installed package's source instead.
- **Its root `overrides` pin attest, predicate, module-manifest and seat** to the published versions.

The switch is tried before the publish, in a scratch clone of Oreoasis on the packed tarballs, and this repository's RUN-LOG gives the counts.

## Consequences

### Positive
- Every part pins one copy of each package, and anyone can check a manifest and a seat's signature from npm, without us.
- Every name is fixed and registered before any real ledger holds it.
- Oreoasis's data stays Oreoasis's: no stranger's manifest is judged against its acts.
- Each specification has been tested by implementers who had only the text.

### Negative / accepted trade-offs
- A change to the rules now crosses two repositories and a publish.
- Every caller must pass `inForce`. That breaks code written against Oreoasis's copy, and it is meant to.
- The first version of each package needs the founder's placeholder route, because npm takes a trusted publisher only for a package that exists.
- Two more packages to keep, and their cases to carry forward with every version.

## Alternatives considered

- **One package for both:** lost. The seat's device must hold no manifest (ruled 2026-12-01), and a page that only signs should not load the lints.
- **Format ids as rows of `DST_REGISTRY`:** lost. A trust list would then accept a format id as a tag.
- **Oreoasis's table as the default `inForce`:** lost. A stranger's manifest would be judged by one host's acts.
- **Exporting the sample manifests:** lost. Every install would carry one host's drafts.
- **Publishing the practice publisher's key:** lost. A key that everyone holds proves nothing.
- **Keeping the names provisional until the first real day:** lost. A provisional name in a real ledger can only be renamed by a format revision.

## Dated notes

- **2026-12-08 — OS-11 (2/2)f: closing F1 to F7 from the Gemini review (`docs/reviews/os-11-2-gemini-2026-12-07.md`), and disposing of the review's host-choice items (step 1 and fixes on Gemini 4 Neon (High); fresh adversarial re-check held for Claude from 2026-12-10 before any publish).**
  - **F1 (closed, test-first, `packages/seat`):** A seat's own passkey link made under a passkey whose wait has not ended is refused (`linkAt < under.worksFrom`), and a chained self-link inherits `Math.max(takenAt, under.worksFrom)`. Added TCK cases `put-self-link-before-wait`, `recovery-self-link-before-wait`, and `put-self-link-after-wait` (`specs/seat.md` §7).
  - **F2 (closed, test-first, `packages/seat`):** Every passkey link signed by a seat must carry a passkey-vouched `ceremony.signIn` for its device key, and a link from another seat (`maker !== seat`) counts only when `seats[maker]` is placed in the ledger, its passkey chain resolves without cycles, the link was made at or after that passkey's `worksFrom`, and `answers` inherits `maker`'s own answering seat. Added TCK cases `put-by-unknown-seat`, `put-link-unvouched`, `self-link-unvouched`, and `put-by-waiting-seat`; updated `put-before-wait` and `put-after-wait` inputs to include `[A.seat]` in `seats` with unchanged verdicts (`specs/seat.md` §7).
  - **F3 (closed, test-first, `packages/seat`):** Every ledger entry envelope checked in `checkEvidence` (opening, entries, takes, links, grants) and `rememberSignIn` (confirming the review's previously unconfirmed path) must carry DSSE `payloadType === "application/vnd.kash.ledger-entry+json"` and `body.v` equal to `"ledger-entry/2"` or `"ledger-entry/1"`. Added TCK cases `wrong-payload-type-opening`, `wrong-payload-type-entry`, and `wrong-entry-version`, plus unit tests in `packages/seat/test/review-fixes.test.ts`.
  - **F4 (closed, test-first, `packages/seat`):** `passkeyOfCose` and `checkAssertion` decode the stored COSE key via a strict map decoder that refuses trailing bytes and non-map CBOR as `PASSKEY_UNREADABLE`, matching `parseAuthenticatorData`. Added TCK cases `seat-key/trailing-bytes` and `assertion/cose-trailing-bytes` (`specs/seat.md` §4.8).
  - **F5 (closed, test-first, `packages/module-manifest`):** `namesOf` now includes `acts.<a>.inputs.<i>.oneOf`, `devices`, and `exchanges` (scanned by lints 2, 3, 5, and 8); lint 1 (`personalWordIn`) also checks `oneOf`, `devices`, and `exchanges`; lint 8 (`poweredByIn`) also checks `objects.<o>.term`, `acts.<a>.entry`, `acts.<a>.joint`, `acts.<a>.boundary.receipt`, and `views.<v>.rows.compute` / `nest.<n>.compute`. `term` and `compute` stay prose/display checks under lint 8 alone (like `words`) to avoid false positives on retention sentences. Added TCK cases `lint-8-term`, `lint-2-one-of`, `lint-1-one-of-personal`, `lint-8-exchange`, and `lint-8-compute` (`specs/module-manifest.md` §3.2–§3.3).
  - **F6 (closed, test-first, `packages/module-manifest`):** For objects with `about: "seat"`, `id`, `name`, and `key` are omitted from `fieldTypesOf` and from runtime `rowsAsFeel`, preventing `rows.when`, `choose.when`, and `setup.done.when` from filtering by a person's chosen name, passkey DID, or seat ID while keeping `count(rows)`, `state`, `role`, and `mandate`. Added TCK cases `lint-14-seat-view-name` and `lint-15-setup-seat-key` (`specs/module-manifest.md` §4.3).
  - **F7 (closed, test-first, `packages/module-manifest`):** `heldOffer` now constructs a closed `Offer` directly from the manifest's `ActDecl` instead of spreading `{ ...o }`: unknown host keys are stripped, `ruleFrom` and `exactlyOne` come from the declaration alone, `joint` is kept only when declared with a declared `gives` input, and `fromChoice` keeps only own inputs declaring `fills: { from: "choice" }` whose source input is asked. Added unit tests in `packages/module-manifest/test/offers.test.ts` (`specs/module-manifest.md` §8).
  - **Host-choice items from §2 of the review (kept or changed, one sentence each):**
    1. *DSTs and `FORMAT_REGISTRY` ids (`packages/attest/src/dst.ts`):* **Kept** — no product or person name appears in any tag or format id, and `owner` is documentation only (§2 above).
    2. *`readers.ts:108-113, 124` (`procedure.title`, `place.name`, `thing.name`, `project.title`, `fd.kind === "system"`):* **Kept** for `0.1.0-alpha.0` — copied from Oreoasis `87b03b0`; removing hardcoded object/field names belongs to Oreoasis's rule revision (OS-13) and will arrive via §5 once merged there.
    3. *`LANGUAGES = ["en", "ur", "ur-Latn"]` (`format.ts:65`) and `RefusalLanguage` (`refusals.ts:16, 45-86`):* **Kept** — the three languages are part of `module-manifest/2` and `seat@2` as specified and tested, and changing the required language set requires a format revision.
    4. *`GROUPINGS` (`"project"`) and `SETTING_TOPICS` (`"sign-offs"`, `"bookings"`) (`format.ts:58, 73`):* **Kept** — they are closed enums of `module-manifest/2` pinned by the conformance cases; generalising them waits for Oreoasis's next manifest format version under §5.
    5. *`POWERED_BY` (`lints.ts:114`):* **Kept** — already settled in §3 above as a lint deny-list of ecosystem and model-provider names rather than an identifier.
    6. *Core object/act/state names in `floor.ts` and `lints.ts` (`rule`, `model`, `helper`, `deviation`, `exception`, `invitation`, `account`, `seat`, `mandate`, `stop`, `stopped`):* **Kept** — these are the domain concepts that enforce the protocol's floor (d43, d100(c), R5) across every host.
    7. *`USER_HANDLE` regex `est_<24 hex>` (`device.ts:83`):* **Kept** — it is part of `seat@2`'s `user-handle` conformance cases (`specs/seat.md` §4.10), and widening it waits for a future seat version if outside hosts adopt another establishment id shape.
    8. *Generated id prefixes `seat_`, `inv_`, and `${orgDid}/mandate/m-…` (`device.ts:472, 602, 621, 687, 709`):* **Kept** — they are neutral device-side id shapes specified in `specs/seat.md` §5 and leak neither a product nor a person.
    9. *`defaultRpName` (`device.ts:194-196`):* **Already changed** in OS-11 (2/2) to default to `this.ledger.rpId` rather than `"Oreoasis"`.
    10. *`practice?: true` mandate flag (`device.ts`, `entry.ts`):* **Kept** — it is a safety marker preventing practice mandates from entering real ledgers, not a product name.
- **2026-12-09 — OS-11 (2/2)g: closing G1 to G4 from the fresh Claude adversarial review of OS-11 (2/2)f (`OREOASIS-SESSIONS-2026-11-22.md`, status note of 2026-12-09 night; on Gemini 4 Neon (High); next fresh Claude read held for 2026-12-10 before any publish).**
  - **G1 (closed, test-first, `packages/seat`):** A seat's own passkey link must be made under the chain's current (latest) passkey (`chain[chain.length - 1]`), never an earlier or replaced passkey; a put-link from another seat must be made under a passkey that has not been replaced at `linkAt` (honouring `replaces` strings on seat-signed links, `"all"` on host recoveries, and `"all"` on put-links when `replaces` is `null` or absent), and a passkey cannot be taken twice in a seat's chain. Added TCK cases `self-link-under-replaced-passkey`, `put-replaces-then-old-self-link`, `recovery-replaces-then-old-self-link`, and `put-link-under-replaced-maker-passkey` (`specs/seat.md` §7).
  - **G2 (closed, test-first, `packages/seat`):** Every seat's passkey pairs must run in ledger order from the seat's first take through each `(link, take)` pair (`stepIndex` strictly increasing, `claimedAt` never decreasing), and every signing entry and cross-seat link must appear strictly after the signing passkey's take (`stepIndex > takenAtStep`). Added TCK cases `passkeys-reversed-pairs`, `passkey-take-before-link-step`, `passkey-link-before-take-time`, and `entry-before-passkey-take-step` (`specs/seat.md` §7).
  - **G3 (closed, test-first, `packages/seat`):** `chainOfSeat` resolves another seat's chain only up to the link's `stepIndex` (`upToStep`), after verifying placement and G2 ledger order across the full `passkeys` array. Lawful mutual recovery (sequential and concurrent) now passes, while real cycles still fail because `upToStep` strictly decreases at each step. Added TCK cases `mutual-recovery`, `mutual-recovery-concurrent`, and `mutual-recovery-real-loop` (`specs/seat.md` §7).
  - **G4 (closed, test-first, `packages/seat`):** `passkeyOfTake` in `evidence.ts` now enforces the same take checks as `rememberSignIn` in `device.ts`: `body.establishment === ctx.establishment`, `body.principal === ctx.orgDid`, and a passkey-vouched `ceremony.signIn` for the take's device key at `ctx.origin` / `ctx.rpId`. Added TCK cases `take-unvouched`, `passkey-take-unvouched`, and `take-other-principal` (`specs/seat.md` §7).

- **2026-12-10 — OS-11 (2/2)h: closing H1 to H3 from the fresh Claude read of OS-11 (2/2)g, and what a device must be shown (Claude Sonnet 5.5, plan first; the prompt asks for Opus 5.5 · max). The fresh read that follows is held for a session that is given the commits and not the report.**
  - **The question and its answer.** *What must the device be shown to know a seat's chain is whole up to the signing step, and that its first take is the seat's own?* The chain a device checks is the signing passkey's own ancestry. Each step of it is fixed by signed content: a take names its link, a link names the key it was made under (the seat's own previous passkey, or a passkey in another seat's chain, fixed the same way), and the chain's start is the seat's take. So **a host that chooses the rows chooses nothing in the middle of the chain; the one thing it chose was the start, and the start is a fact the take proves** (H1). What no choice of rows proves is a negative: that nothing off the chain (a replacement, a halt, an end) was left out. Proving it needs a head that commits to each seat's rows, a format revision. **It is not made, and is the founder's:** it would buy earlier detection of a row the ledger's own rules already refused (see H2), at the cost of a second structure under every head.
  - **H1 (closed, test-first, `packages/seat`):** the seat's first take must name a role (`data.role` a string), as the take that takes a seat does, and a take on a link must name none (§11.4; the ledger takes the two in exact shapes, `checkSeatTake` and `checkPasskeyTake`). A host that left out the pairs could show a take on a link, a put passkey's or a recovery's, as the seat's first: it would be read as the seat's own, unmarked and unwaited, and a put passkey signing beside its maker counted as two signers. No act name is read (the package names none), and no member, format id or published name changed. Five conformance cases, each failing before the fix: `put-take-shown-as-first`, `put-beside-maker-take-shown-as-first`, `recovery-take-shown-as-first`, `first-take-names-no-role`, `later-take-names-a-role`. I did not choose to ship the placed invitation row beside the first take: it adds a member to the evidence format (a new id) and buys nothing the shape does not, since a take on a link cannot be the take that takes a seat in a valid ledger.
  - **H2 (not closed; stated):** with the replacing pair shown, a link made under a replaced passkey is refused (G1); with it left out, the same link is checked. The package's `EVIDENCE_LIMIT` and `specs/seat.md` §7 now say it: the device refuses what the rows it is shown prove wrong, and a host can hide a replacement, a halt or an end only so far as to pass a signature the ledger's own rules refuse, which it can do only by writing that signature into its ledger, where it is for good and fails any export check. **Leaving rows out never changes whom a row the ledger admitted is answered by,** because the chain's every step is forced. A package test pins it both ways (a test and not a conformance case, so that a checker that replays the whole ledger is not failed by it).
  - **H3 (does not reproduce as a false check; the reason is written):** a passkey put in a seat's place **names the one it replaces** (`replaces`, or every earlier one for a recovery), in the ledger (`passkeyWorks`: `w.replaces.includes(p.passkey.did)`) and in the device alike. A passkey made under the replaced one *in the put's wait* halts the put in the ledger (C5, `checkPasskeyTake`: the seat's own take halts what waits), so the put reaches nothing; one made *before* the put is taken stays beside it after its wait (the put named a passkey that had ended). Reaching what was made under a replaced passkey would change what every ledger replays to and defeat C5's halting by the seat's own passkey: the owner's tool for removing every passkey is the recovery, whose replacement is `all`. Tests: Oreoasis's `packages/core/test/os11-2h-ledger.test.ts` (the ledger), and `os11-2h-hidden-rows.test.ts` in both seat packages (the device: the descendant's chain does not contain the put, and checks).
  - **A reading withdrawn.** The plan named a *side finding*: that a seat's own working passkey signing in a put's wait would be refused, because the signing passkey must be the chain's last. It is not so for an honest chain: the chain is the signing passkey's ancestry, and the waiting put is not on it, so the signature checks (test above). Only a host that adds the waiting passkey to the chain makes it refuse, which is the safe way.
- **2026-12-14 — OS-11s: the switch, one implementation (ADR-0043).** §6's switch ran on 0.1.0-alpha.2, not alpha.1: Oreoasis had grown its copies past alpha.1 (OS-13, OS-7's money words, WS-11/WS-12's device), so the cases moved first (text v2 of `specs/module-manifest.md`, the seat's new kinds), then the code, by a three-way merge from Oreoasis `84467f6`. alpha.2 drops the five files a host keeps (`offers`, `readers`, `objects`, `rows`, `compiler`), which §2 had put here: their inputs are a host's API, not the format, and no case covered them. The format id, every registered name and §5's route are unchanged. §6's wrappers were built as written: bound local exports (`heldClass`, `heldConfirm`, `lintManifest`, `wordKeysOf`, `checkSignedManifest`) over `export *`, a device subclass naming the product, the host's tests reading the installed `src/`, and one root override (predicate `0.3.0-alpha.10`, until alpha.12 is on npm).
