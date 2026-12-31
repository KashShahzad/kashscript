# @kashscript/seat

A seat's device, on its own. A seat is one person's place in an organisation: a role, a sign-in and a mandate. This package is what that person's device does and checks:

- **its key,** which never leaves the device;
- **the sign-in statement** it builds over each part's challenge. A passkey signs the statement through a tagged hash, with ES256 or EdDSA, so that several parts can each check one sign-in;
- **the entries, reads and prepared bytes** it signs;
- **the ledger's heads** it holds the host to: an RFC 6962 Merkle tree, with consistency and inclusion proofs and witnessed heads;
- **the rows placed under a head it holds** (`placedIn`): the opening, the zones and a seat's own takes, each proven in the ledger (0.1.0-alpha.2), and each take counted only as evidence counts a take: signed by the device its actor names, under a sign-in a passkey made at this address, never by the host's key (0.1.0-alpha.3). Like evidence, it does not prove the seat was given that passkey, so a caller holding a sign-in's seat to a take matches the take's key to its own passkey;
- **one touch for a sibling establishment** at the same address (`signInWith`; 0.1.0-alpha.2);
- **the check of a row's evidence,** which says how many seats answer for the row;
- **the organisation's day,** in its own time zone.

Its developer sentences fold when a host's release defines `KASH_DIAG` false: each error keeps its code, and an error with no code, which a page may show, keeps its sentence (0.1.0-alpha.3).

It names no act, reads no manifest and imports no cartridge. `test/bundle.test.ts` checks this against the package's own browser bundle.

Apache-2.0. The specification is [specs/seat.md](../../specs/seat.md) (CC BY 4.0). Its conformance cases are in [specs/tck/seat@2/](../../specs/tck/seat@2/), made by a script that uses none of this code. The decision record is [ADR-0041](../../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md).

## Who writes the rules

**The seat's formats are written by Oreoasis, the operations system that hosts the seats (ecosystem decision 102).** This repository publishes the code and the cases, and changes them only after a rule has changed there. The package was copied from Oreoasis's workspace at its commit `87b03b0` (OS-11 (2/2), 2026-12-06), and 0.1.0-alpha.2 from its commit `84467f6` (OS-11s, 2026-12-14), with the device's placed rows (`placedIn`), the sibling establishment's challenge and `signInWith`: Oreoasis now runs this package and keeps no copy. It differs only where an open package needs it (a new passkey given no name is named for its address), and ADR-0041 and ADR-0043 list each difference.

## The parts

Each part has its own subpath, so a page loads only what it uses:

| Import | What it holds |
|---|---|
| `@kashscript/seat/statement` | The challenge, the statement over the parts' challenges, and the tagged hashes a passkey signs |
| `@kashscript/seat/webauthn` | The checks on a passkey's registration and its assertions (ES256, EdDSA) |
| `@kashscript/seat/entry` | An entry, its body and its id |
| `@kashscript/seat/tree` · `/proof` | The ledger's tree, its row and head leaves, and its proofs |
| `@kashscript/seat/device` | `SeatDeviceBase`: the device that signs and refuses a ledger it has not seen |
| `@kashscript/seat/evidence` | `checkEvidence`: who answers for a row |
| `@kashscript/seat/day` | The organisation's day, in its own time zone |
| `@kashscript/seat/format` · `/bytes` · `/refusals` | The format ids, the byte helpers, and the device's words for a refusal |

Every format id and tag the package writes is registered in `@kashscript/attest`'s lists (`FORMAT_REGISTRY` and `DST_REGISTRY`). A test checks each one.

## Working on it

```bash
bun run typecheck
bun run test       # the tests' typecheck, then every suite, the bundle test and the conformance cases included
bun run build      # dist/, with declarations
```

## Changelog

| Version | Date | Change |
|---|---|---|
| **0.1.0-alpha.5** | 2026-12-26, and 2026-12-27 | **Where the runtime has no memory, its own error is thrown (KS-B2),** where a reader here said that a signature, a head or a day does not check. **Where it cannot run a key's algorithm, an error whose code is `ALG_UNAVAILABLE` is thrown (KS-B3),** and a browser without Ed25519 no longer says of a genuine passkey, take or row that it is not: `verifyPasskeySignature` (`false` until then), `checkAssertion` (`PASSKEY_SIGNATURE`), `rememberSignIn` (`SIGN_IN_SEAT`), `signedBy` (`false`), `checkEvidence` (*not checked*) and `placedIn` (`ROW_NOT_WHAT_WAS_SIGNED`, which says that the ledger changed). Nothing is kept or let go on it. `readHead` still answers `signatureChecked: false`. A page that catches every error of these as a refusal asks first (`isAlgorithmUnsupported` of `@kashscript/identity-core`). **A page that looks at the head before a stop, and goes on past `LedgerNotAsSeen`, has to go on past this error too, and past the runtime's own: a stop needs no head.** And at a sign-in it lets its person in on it, or no stop is in reach. A text that ends in half a character has bytes on every runtime (`sha256Hex`, `checkAssertion`). Takes `@kashscript/attest` `0.3.0-alpha.14` (from `0.3.0-alpha.13`) and `@kashscript/identity-core` `0.5.0-alpha.1` (from `0.5.0-alpha.0`). No format changed, and nothing a device signs. |
| **0.1.0-alpha.4** | 2026-12-24 | Takes `@kashscript/attest` `0.3.0-alpha.13` (from `0.3.0-alpha.11`). No source change here, and none to a format or to what a device signs. What a caller can meet: `readHead` answers `HEAD_NOT_THIS_LEDGERS` for a signed head whose time no date can hold. |
