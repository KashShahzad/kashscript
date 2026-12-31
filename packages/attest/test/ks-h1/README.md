# KS-H1: one key is one signer, and a name that is a key is held to that key

These files show how a file that one key signed was made to look signed by two, and how a file was made to name a key
that did not sign it. So every `packages/*/test/ks-h1/` folder stayed out of the public repository until the versions
that refuse both were on npm (attest `0.3.0-alpha.8` and the packages that read through it, 2026-12-05), and they are
in it since 2026-12-26 (KS-B2). The decisions are `docs/adr/0039` and `docs/adr/0040`.

- `p256.ts`: P-256 arithmetic for these tests alone. It never signs anything and never ships.
- `shapes.ts`: WS-7's shapes, remade with generated practice keys, and the honest shapes a rule that is too eager would refuse.
- `make-fixtures.ts`: made `fixtures/` once, on 2026-12-04, and refuses to overwrite them. Signatures are random, so the
  committed files are the fixtures. No private key was written anywhere.
- `fixtures/`: WS-7's three kinds of file (Indorania's `apps/site-indorania/scripts/checker-ghosts.json`), and
  `expected.json`, which names each file's real signers and every key nobody holds.
- `held.test.ts`: every path that counts or compares signers, held to the rule. predicate, the wallet and kash read
  the same fixtures from their own `test/ks-h1/`.
- `review.test.ts`: the two fresh reviews' findings, closed test-first: one key, which its holder signs with, named as
  both parties of a session receipt, or answering for both sides of an attestation record, its own or a delegate's;
  and the resolver's answers and key readings that could make one key look like two, there and in the holder's note
  on a bare envelope. terms' findings are in `packages/terms/test/ks-h1/`.

- `misnamed.test.ts`: WS-7's F4 (Indorania, 2026-12-04), ruled into KS-H1. An audit export, or a key file, that pairs a
  did:kash or did:key name with another key, as the signer or a row's actor, is refused as `SIGNER_MISNAMED`. A key
  given for one name lifts nothing from another name's key read from the file. A resolver that answers such a name
  with another key verifies nothing, in the attestation record and the holder. The records are made in the test with
  `../helpers/audit-export.ts`; the honest side is `../names-held.test.ts`, which is public. kash's is in
  `packages/kash/test/ks-h1/held.test.ts`.
- `misnamed-review.test.ts`: F4's fresh review (2026-12-05), closed test-first. A name written to be read as a did:kash
  or did:key that it is not (characters nobody sees, a no-break space, a direction mark, a path or a query, capitals,
  another script's look-alike letters, full-width letters), as the signer, in a key file or as a row's actor; a
  resolver that answers a did:kash with another key, on every kind the holder reads, `verifySdJwt` and
  `verifyStatusList`; an Indus token whose did:kash `kid` is checked with another key, in the library and in
  `attest verify`; a name longer than any key's, none of which is decoded; and a name that tries to write its own lines in the
  CLI's output. predicate's reader is in `packages/predicate/test/ks-h1/misnamed.test.ts`.

Practice records with practice keys. Nothing here is a real person's record.
