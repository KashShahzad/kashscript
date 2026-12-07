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
