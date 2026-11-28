# Open rulebooks

Rules written in `kash.rule`, published as open data under CC BY 4.0 (the root [LICENSE](../../LICENSE); ecosystem decision 87(b)). Anyone may read one, adopt it or fork it.

| Folder | Author | What it decides | State |
|---|---|---|---|
| [signed-down-the-chain](signed-down-the-chain/v1/rule.md) | KashScript | When a piece of a client's work, passed to another organisation, may be shown to the client as done properly | Version 1, not signed yet: its author is a placeholder |
| [host-standards](host-standards/README.md) | Indorania | The standards a host meets to list at a door of Indusland's app: eight rules | Version 1 of each, signed; practice |

**How the folder is laid out.** Each rule, or each set of rules, has a folder. Each version of a rule has its own folder inside it, `v<n>/`, holding:
- `rule.json`: the rule;
- `rule.md`: the rule in plain words;
- `rule.dsse.json`: its signed copy, once its author has signed it.

**Changes.** A published version never changes. A change is a new version, in a new folder beside the old one.

**Checking a signed copy.** Read it offline with `readRule` from [`@kashscript/predicate`](../../packages/predicate). It takes the key from the author's identifier, checks the signature and the rule, and returns the rule's hash.

**Adopting a rule.** An adoption record (`kash.adoption`) names the rule by its id, version and hash, never by where it was read.

**What holds them to the format.** [`packages/predicate/test/rulebooks.test.ts`](../../packages/predicate/test/rulebooks.test.ts) reads every version here on every run:
- each must pass the floor;
- each must name its own version and folder;
- a signed copy must read back under its rule's author and carry exactly that rule.
