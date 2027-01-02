# Two companies sign one piece of work

From empty folders to a record that two companies signed and a third person checked, using only what npm serves. No
account, no server and no key of ours. Every name and figure here is SAMPLE.

## Run it all

You need [Bun](https://bun.sh) 1.2.5 or later and Node 20 or later. From this folder:

```bash
bun run.mjs
```

It makes four new folders (company A, company B, a third person, a desk), installs the packages from npm, and does the
eight steps below. It stops at the first step that does not do what it says.

**Use Bun or Node for the steps.** From these versions on plain Node loads the packages too, so each `bun company-a.mjs …`
below is also `node company-a.mjs …`. `run.mjs` itself needs Bun, and runs the verifier under Node.

## Do it by hand

Make two empty folders, one for each company. Copy this folder's files into each, and in each run:

```bash
bun add --exact @kashscript/identity-core@0.5.0-alpha.2 @kashscript/attest@0.3.0-alpha.16 @kashscript/identity-server@0.3.0-alpha.3 @kashscript/predicate@0.3.0-alpha.17 @kashscript/module-manifest@0.1.0-alpha.8
```

Give the numbers as written. `npm i @kashscript/identity-server` without one takes npm's `latest`, which has been 0.2.0, an older line.

1. **Each company makes a key.** `bun company-a.mjs name` in A's folder, `bun company-b.mjs name` in B's. The key is
   made the first time and kept in `keys.json`, **not encrypted**. The name printed, `did:kash:…`, is the public key
   written as text. Tell each other your names: a file shows which keys signed, never which company holds them.
2. **Agree the work, then A signs it.** Say you agreed four pages. In A's folder: `bun company-a.mjs send 4 to-b.json`.
   The file holds the work, A's signature on it, and A's question to B. Send it to B by any road.
3. **B reads it, and refuses a wrong detail.** In B's folder: `bun company-b.mjs answer from-a.json 4 record.json`,
   where `from-a.json` is the file A sent. If the work does not say four, B signs nothing and writes nothing. To see it,
   have A send 5.
4. **B signs, and both keep the file.** With the right figure B's command writes `record.json`: the work with both
   signatures. B sends a copy back to A. (Signing a work a second time with one's own key is *countersigning*.)
5. **A third person checks it, offline.** Give them `record.json` and an empty folder with the packages. `bun reader.mjs
   record.json` prints the words that were signed; `bun run attest verify record.json` checks the signatures. Both work with
   the network off. Look for `two-signature proof: yes` and `RESULT: PASS`, and compare the two names with the ones the
   companies told you.
6. **A changed byte fails.** Change the work inside a copy of the file and check it again: `RESULT: FAIL`, and the
   report says which signature or binding no longer holds. (`run.mjs` shows how to make such a copy.)
7. **A desk's rule reads such records, and answers yes or not yet.** A third organisation, in its own folder:
   `bun desk.mjs rule` writes `rule.json` and `ask.json`. Send both to A. In A's folder:
   `bun company-a.mjs show rule.json ask.json record.json` writes `packet.json`. Back at the desk:
   `bun desk.mjs decide packet.json` answers `not-yet`. With a second job signed the same way,
   `bun company-a.mjs show rule.json ask.json record.json record-2.json` is answered `automatic-yes`. No rule says no
   by itself.
8. **A module's manifest is read, and a mistake is named.** `bun manifest.mjs` reads `tool-room.json`, the worked
   example of [the specification](../../specs/module-manifest.md). Change `"who": ["keeper"]` of `tool.lend` to
   `["borrower"]` and run it again.

To have a host keep and show records behind an address, see [indorania.org/developers](https://indorania.org/developers).

## What this does not show

- **Who holds a key, or whether the work is true.** The record shows that two keys signed the same bytes.
- **When.** Signing times are the signers' own.
- **That nothing was withdrawn.** Offline, the absence of a withdrawal proves nothing.
- **Delivery.** Files pass between folders here as a person would send them.

The formats are [`specs/countersign.md`](../../specs/countersign.md), [`specs/rule.md`](../../specs/rule.md) and
[`specs/module-manifest.md`](../../specs/module-manifest.md).
