# @kashscript/muffler — the Data Protocol (PDS + firehose)

**Portable hosting is free.** Apache-2.0. Where record hosting/sync is the concern, ventures consume
Muffler and never reach beneath it.

Built in phase **M3** of the protocol Manifestation
([ADR-0016](../../docs/adr/0016-protocol-manifestation.md)). An **atproto-style PDS + firehose**: a
transport-agnostic client writes `did:kash`-bound repos, a firehose indexer projects them into read
models, records are content-addressed (CIDv1) and validated through an injectable **Refiner**. The
generic machinery is derived from the `@indus/muffler` venture seed; the venture-specific lexicons,
refine *rules*, `rm_*` projections, and Supabase schema stay venture-side. Full contract:
[`specs/muffler.md`](../../specs/muffler.md).

## What's inside

- **`client`** — `MufflerClient(transport, did, refiner?)`: `put`/`deleteRecord`/`uploadBlob`/`listRecords`
  over a transport-agnostic `XrpcTransport` seam (+ `tid()` sortable rkeys). Writes to a handled
  collection are refined (validated + JCS-canonical) before they leave the process.
- **`indexer`** — `MufflerIndexer`: subscribes a `FirehoseTransport`, refines each record, and pushes
  idempotent upserts/removes into a `RecordSink` keyed by `(did, collection, rkey)`. **Account
  deactivation purges the whole repo** — the decentralization guarantee, operational. Cursor-persistent,
  per-message failures isolated (an invalid record is dropped, not fatal).
- **`refine`** — the **`Refiner`** seam (`handles` + `refine` → validate · canonicalize · content-address).
  A venture supplies its own; `createLexiconRefiner` is the reference, backed by
  [`@kashscript/lexicons`](../lexicons) (`validateBody`).
- **`guard`** — `createPublicRecordGuard()`: the `Refiner` for the open protocol's public records (ECOSYSTEM d59:
  public, organisation-authored, never a person's). It admits only `PUBLIC_RECORD_LEXICONS` from
  `@kashscript/lexicons/extensions/public` — the door's rule and adoption, places, listings, guides, the trust and
  status lists — refuses any other `kash.*` collection with a report (`PERSON_RECORD`), refuses a record that carries
  a person's identity in words (`PERSON_IDENTITY`) or breaks a cross-field rule (`INVALID_ATTRIBUTES`), and verifies
  no signature (attest does). `composeRefiners(guard, yours)` indexes the public records beside your own `app.*`
  records through one indexer. It cannot tell a person's key from an organisation's — a trust list says that
  (KS-Q4). `specs/public-records.md`.
- **`cid`** — `cidForBytes` (CIDv1, raw codec, sha2-256 over the JCS bytes) — the change-detection key.
- **`identity`** — `mintOrgIdentity` + `createOrgBindingRecord`/`verifyOrgBindingRecord`: bind a sovereign
  `did:kash` to the atproto repo it publishes to, verifiable with **no server round-trip**.
- **sinks** — `MemoryRecordSink` (in the barrel) and `SupabaseRecordSink` (behind the
  **`@kashscript/muffler/sink-supabase`** subpath, `@supabase/supabase-js` peer-dep) whose `rm_*`
  projections are injected as config.

## The seam

The indexer + client depend only on the `Refiner` interface — never a concrete schema. A venture keeps
its lexicons + refine rules + read-model projections and injects them:

```ts
import { MufflerIndexer, MemoryRecordSink, createLexiconRefiner } from "@kashscript/muffler";

const refiner = createLexiconRefiner({
  registry,                                     // a @kashscript/lexicons LexiconRegistry
  collectionToLexiconId: (c) => `${c}@1.0.0`,   // NSID -> lexicon id
});
await new MufflerIndexer({ firehose, sink: new MemoryRecordSink(), refiner }).run();
```

For the protocol's own public records, the refiner is the guard, and an index rebuilt from the records alone
equals the original (d28 — `test/rebuild.test.ts`):

```ts
import { MufflerIndexer, MemoryRecordSink, createPublicRecordGuard, composeRefiners } from "@kashscript/muffler";

const refiner = composeRefiners(createPublicRecordGuard(), yourOwnRefiner);
await new MufflerIndexer({ firehose, sink: new MemoryRecordSink(), refiner }).run();
```

A dev-grade reference host that serves repos + emits a firehose ships as
`@kashscript/muffler-pds`, an operated service kept out of the open source.

## Status

`0.x` — the API stays `0.x` until the venture consumer (`@indus/muffler`) thins onto the published
package and its indexer test stays green (consumer-as-acceptance, ADR-0016). Depends on
[`@kashscript/identity-core`](../identity-core) + [`@kashscript/lexicons`](../lexicons).

Licensed Apache-2.0 — see `LICENSE`.

## Changelog

| Version | Date | Change |
|---|---|---|
| **0.2.0-alpha.3** | 2026-12-26, and 2026-12-27 | `MUFFLER_VERSION` is the package's own version, and a test holds it so (it said `0.1.0`). Takes `@kashscript/identity-core` `0.5.0-alpha.1` (from `0.5.0-alpha.0`). No record, feed or index changed (KS-B2). Where the runtime has no memory for a moment, `verifyOrgBindingRecord` throws its own error, where it answered `false` (KS-B3). |
