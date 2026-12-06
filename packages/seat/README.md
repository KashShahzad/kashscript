# @kashscript/seat

A seat's device, on its own. A seat is one person's place in an organisation: a role, a sign-in and a mandate. This package is what that person's device does and checks:

- **its key,** which never leaves the device;
- **the sign-in statement** it builds over each part's challenge. A passkey signs the statement through a tagged hash, with ES256 or EdDSA, so that several parts can each check one sign-in;
- **the entries, reads and prepared bytes** it signs;
- **the ledger's heads** it holds the host to: an RFC 6962 Merkle tree, with consistency and inclusion proofs and witnessed heads;
- **the check of a row's evidence,** which says how many seats answer for the row;
- **the organisation's day,** in its own time zone.

It names no act, reads no manifest and imports no cartridge. `test/bundle.test.ts` checks this against the package's own browser bundle.

Apache-2.0. The specification is [specs/seat.md](../../specs/seat.md) (CC BY 4.0). Its conformance cases are in [specs/tck/seat@2/](../../specs/tck/seat@2/), made by a script that uses none of this code. The decision record is [ADR-0041](../../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md).

## Who writes the rules

**The seat's formats are written by Oreoasis, the operations system that hosts the seats (ecosystem decision 102).** This repository publishes the code and the cases, and changes them only after a rule has changed there. The package was copied from Oreoasis's workspace at its commit `87b03b0` (OS-11 (2/2), 2026-12-06). It differs only where an open package needs it, and ADR-0041 lists each difference.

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
