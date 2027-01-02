# KashScript — the open protocol

Fifteen packages for issuing, holding and checking signed records: identity keys, evidence bundles,
the holder's wallet, countersigning, rules and agreements, a module's manifest and a seat's sign-in.
Each is published to npm under `@kashscript/*` and licensed under Apache-2.0.

**Checking never needs us.** A record carries its signatures, and the verifier runs offline on your own
machine. Nothing here searches for people, scores them or moves money.

## From an empty folder

Two companies sign one piece of work, and a third person checks it. The same eight steps are on
[indorania.org/developers](https://indorania.org/developers); the files and commands are in
[`examples/two-companies/`](examples/two-companies), and `bun run.mjs` there does them all on what npm serves.

1. Each company makes its own key.
2. Company A signs the work and asks company B to sign it.
3. B reads it. If a detail is wrong, B does not sign, and nothing is written.
4. If it is right, B signs. Both keep the file.
5. Anyone checks the file on their own machine, with the network off.
6. One changed byte fails the check.
7. A rule over such records answers yes or not yet.
8. A module's manifest is read, and a mistake in it is named.

You need Bun 1.2.5 or later for `run.mjs`, and Node 20 or later. The packages themselves load in Bun, in plain Node and in
what a bundler builds.

## The packages

| Package | What it does |
|---|---|
| [`@kashscript/identity-core`](packages/identity-core) | Keys, `did:kash` documents, canonical JSON (JCS) and signed events. No network, no storage |
| [`@kashscript/lexicons`](packages/lexicons) | The record envelope, schema language, registry and validator |
| [`@kashscript/attest`](packages/attest) | Evidence bundles: DSSE envelopes, witnessing, hash chains, and a standalone offline verifier (`npx @kashscript/attest verify`) |
| [`@kashscript/identity-sdk`](packages/identity-sdk) | Passkey sign-in for `did:kash`, as a React provider and hooks |
| [`@kashscript/identity-zkp`](packages/identity-zkp) | Selective disclosure by Merkle commitments, and a zero-knowledge prover and verifier |
| [`@kashscript/identity-server`](packages/identity-server) | Server-side identity: guest DIDs, the handshake, DID resolution, JWKS |
| [`@kashscript/muffler`](packages/muffler) | A client for public, organisation-authored records, with a firehose indexer |
| [`@kashscript/terms`](packages/terms) | Agreements with a declared split, as a deterministic state machine. It holds no balance |
| [`@kashscript/predicate`](packages/predicate) | The rule engine: a rule's criteria as OpenID4VP DCQL queries plus FEEL conditions |
| [`@kashscript/wallet`](packages/wallet) | The holder's wallet component: keys first, no account; receives, holds, presents and exports records |
| [`@kashscript/whiffin`](packages/whiffin) | Purpose-bound mandates. It never moves money |
| [`@kashscript/kash`](packages/kash) | The `kash` CLI: a station's own keys, issuing and countersigning records as files, checking them |
| [`@kashscript/floor`](packages/floor) | The floor as tests: a scanner (`kash-floor`) that checks a repository against the manifest it keeps — no person lookups, no scores of persons, no price per record, every exported count suppressed at *k* = 5 — and the `suppress` it requires. It also runs under Node 20 |
| [`@kashscript/module-manifest`](packages/module-manifest) | A module's manifest (`module-manifest/2`): its strict reader, its fifteen lints and the checks since, its conditions, its words in each language held by their hashes, and the publisher's signature. The acts already in force are the checker's own input, never the package's. Its rules are written by Oreoasis (decision 102) |
| [`@kashscript/seat`](packages/seat) | A seat's device, alone: its key, the sign-in statement each part checks (a passkey signs it through a tagged hash), the entries it signs, the ledger's heads it holds the host to (an RFC 6962 tree), the rows placed under a head it holds, and the check of a row's evidence. It names no act and reads no manifest |

The specifications are in [`specs/`](specs), the decision records in [`docs/adr/`](docs/adr), and
open rulebooks in [`docs/rulebooks/`](docs/rulebooks).

## Working on it

```bash
bun install --frozen-lockfile
bun run typecheck
bun scripts/test-packages.ts            # every package's own suite, one after another
bun scripts/test-packages.ts --only attest
bun run check:node                      # every export, packed and loaded in plain Node
```

The packages need Bun 1.2.5 or later. Every package's suite runs in CI on every push.

## Publishing

Packages are published only from [`.github/workflows/publish.yml`](.github/workflows/publish.yml).
It uses npm's trusted publishing (OIDC, no long-lived token) with provenance, attaches a CycloneDX
SBOM to each package, and makes a Sigstore-signed GitHub release. Each version's provenance names the
commit it was built from. [`docs/publishing.md`](docs/publishing.md) describes the path.

## Licence, contributions, security

- Every package is Apache-2.0; see [LICENSE](LICENSE) for the rest of the repository.
- Contributions need a signed contributor licence agreement first: [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md).
- Report anything exploitable privately, as [SECURITY.md](SECURITY.md) says, never in a public issue.

This repository starts from a clean history. The packages' earlier development happened in a private
repository, and the versions published from it went out without provenance.
