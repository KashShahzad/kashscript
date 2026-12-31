# @kashscript/module-manifest

The module manifest, `module-manifest/2`. It is one strict document in which a module or a cartridge declares its objects, acts, roles, views, totals and words, and its publisher signs it. This package holds:

- the reader, which refuses any key the format does not name;
- the fifteen lints, and the checks the specification's §3.4 adds (rows, offers, the boundary, `does`, the state guard, `follows`, the engine, `exports`, names);
- the conditions, written in FEEL and run through `@kashscript/predicate`;
- the words in each language, each held by its hash;
- the publisher's signature, checked against the reader's own trusted list;
- the classes' floor, with the acts in force as the caller's input, held to their shape (`heldInForce`: a table `readInForce` would refuse throws one `TypeError`, as a missing one does; 0.1.0-alpha.3).
- a closed shape for an id the engine minted, `foreign-ulid`: exactly a ULID, no prefix (0.1.0-alpha.4; `foreign-id` is unchanged).

What a host computes from a manifest (its rows, readers and offers, and the objects an act's data names) is the host's own and is not here: 0.1.0-alpha.2 dropped the five files 0.1.0-alpha.1 shipped for it ([ADR-0043](../../docs/adr/0043-one-implementation-of-the-manifest-and-the-seat.md)).

Apache-2.0. The specification is [specs/module-manifest.md](../../specs/module-manifest.md) (CC BY 4.0). Its conformance cases are in [specs/tck/module-manifest@2/](../../specs/tck/module-manifest@2/), made by a script that uses none of this code. The decision record is [ADR-0041](../../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md).

## Who writes the rules

**The manifest's rules are written by Oreoasis, the operations system whose modules it declares (ecosystem decision 102).** This repository publishes the code and the cases, and changes them only after a rule has changed there. ADR-0041 describes the route: the cases change here first, then the code, then the version, and the founder publishes. The package was copied from Oreoasis's workspace at its commit `87b03b0` (OS-11 (2/2), 2026-12-06), and 0.1.0-alpha.2 from its commit `84467f6` (OS-11s, 2026-12-14): Oreoasis now runs this package and keeps no copy. It differs only where an open package needs it, and ADR-0041 and ADR-0043 list each difference.

## The acts in force are your input

Lint 9 and lint 13 hold an act to the class and the confirmation of an act already in force with the same name. Which acts are in force depends on who is checking, so the package holds no list of them. **Every check takes `inForce`, and none has a default.** A reader with no acts in force passes `NONE_IN_FORCE`. A host passes its own table, read with `readInForce`.

```ts
import { checkSignedManifest, NONE_IN_FORCE } from "@kashscript/module-manifest";

const result = await checkSignedManifest(envelope, {
  words: { en, ur, "ur-Latn": urLatn }, // its words document in each language, held by the hashes the signature covers
  trusted: [publisherDid],              // the publishers you trust; any other key is refused, however valid
  inForce: NONE_IN_FORCE,               // or your own table: readInForce({ classes, confirmed })
});
if (!result.ok) console.log(result.problems);
```

`readManifest` checks a document's shape alone. `lintManifest` runs the lints on a manifest you have already read. `signManifest` signs it as its publisher, with the key whose `did:kash` or `did:key` the `publisher` field names.

## What it never holds

The package holds no manifest of anyone's, no act's name in force anywhere, and no publisher's key. Its tests read sample manifests from `fixtures/`, which are not in the published package.

## Working on it

```bash
bun run typecheck
bun run test       # the tests' typecheck, then every suite, the conformance cases included
bun run build      # dist/, with declarations
```

## Changelog

| Version | Date | Change |
|---|---|---|
| **0.1.0-alpha.6** | 2026-12-26, and 2026-12-27 | Takes `@kashscript/attest` `0.3.0-alpha.14` (from `0.3.0-alpha.13`) and `@kashscript/predicate` `0.3.0-alpha.16` (from `0.3.0-alpha.15`). No change to the format or to what a publisher signs. What a caller can meet is in those two's changelogs (KS-B2): where the runtime has no memory, a check that reaches them may throw the runtime's own error, which is no verdict.<br>**The same for this package's own readers (KS-B3).** Where the runtime has no memory for a step, `checkSignedManifest`, `checkCondition`, `lintManifest`, `evaluateCondition`, `toFeel`, `fromFeel` and `heldInForce` throw its own error; where it has not the algorithm of the publisher's key, `checkSignedManifest` throws an error whose code is `ALG_UNAVAILABLE`. Until then a signed manifest was called no JSON, a condition was null or had the problem *Out of memory*, and a host's own table of the wrong shape. A caller that takes any error for a bad manifest asks first (`rethrowIfOutOfRoom`, `isAlgorithmUnsupported`, both in `@kashscript/attest/errors`). **A number written in a condition** has at most 34 significant digits, in at most 64 characters, and a longer one is refused by lint 14. |
| **0.1.0-alpha.5** | 2026-12-24 | Takes `@kashscript/attest` `0.3.0-alpha.13` (from `0.3.0-alpha.11`) and `@kashscript/predicate` `0.3.0-alpha.15` (from `0.3.0-alpha.12`). No source change here, and none to the format or to what a publisher signs. What a caller can meet: a condition that moves a date by a duration too long for any date gives null. |
