# The book's conformance vectors (BK-0)

Made once by `scripts/book-vectors.mjs`, with Node's own crypto and nothing of ours; `--check` re-verifies
every committed file from the spec's rules alone (specs/book.md). `test/book-vectors.test.ts` reads the same
files with attest — the kernel and a stranger's implementation must agree on every byte.

- **The heads are unsigned, as the design's are** (specs/book.md §3): a head's name is the SHA-256 of its
  payload's RFC 8785 bytes, and nobody's signature is needed to work it out. The `head-*.dsse.json` copies are
  signed by the SAMPLE key in `keys.json` — practice only, signing nothing real — solely so the kernel's
  signed-checkpoint reader can read them (BK-P, finding 8). A grade-3 book, where the host cannot sign, is the
  same case.
- `refusals/check-N.json` is one case per check of specs/book.md §6, with the outline it runs against
  (`outline.json` unless the case carries its own) and what must show.
- `faults/` are planted faults; each must fail, in attest and in any checker built from the spec.
- The `acceptance`, `contentId` and `chainHash` values are SAMPLE hashes: the engine's real rules for them
  are specs/book.md §1's words, which BK-1 builds and tests engine-side.
