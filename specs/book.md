# The book — an organisation's record a stranger can check, from hashes alone

- **Status:** names frozen 2026-12-10 (BK-0). The construction is the engine's and is built at its BK-1; nothing of it is live, and no real book exists. The adopted plan is `Duedale 2.0/docs/adr/a-book-a-stranger-can-check-plan.md` (adopted 2026-12-09 with BK-P's three *must* findings written in); this file is the open contract a checker is built from.
- **Licence:** Apache-2.0, like the kernel that reads it — checking is free (d87).
- **Decision drivers:** ECOSYSTEM d41 (presentation, never lookup; no central ledger; arrival, not consumption) · d49 (a decline leaves no trace) · d43 (no count on a person) · d27 (hashes, never content) · d91(f) (*book* is the public vocabulary's word for an organisation's holder) · d91(i) (time, witnessed, as the moat) · BK-P (the plan attacked before adoption).
- **What a checker needs:** SHA-256, RFC 6962 (the Merkle tree), RFC 8785 (JCS) — and nothing more. No signature is needed to work out a head, so the check holds for an organisation that signs with its own key as well.

## 0. What the book is, and is not

An organisation's **book** is what the engine keeps for it: its rows (signed records), its approvals, and its events. The book's fingerprint rides in every acceptance request as one disclosure, the **Book line** (§4), so every approval a client signs pins the book as it stood. Whoever later holds an approval and is shown the book can check, without the engine, that nothing that was in it has been changed or taken out.

The book is handed over, never served to the public: **no list, no lookup, no directory.** An outline is a file the owner hands to somebody; no route takes a hash and says whether it is there. A decline adds no entry, and nothing is kept about an open request.

## 1. The entries

A book's entries are its rows, its approvals and its events, with two of the host's own: the **opening**, which is the first, and a **restore** (§6.1). An entry is **two hashes**:

- **held** — what whoever holds the record can work out without asking anybody;
- **kept** — what only the host knows.

Each is the SHA-256 (64 lowercase hex) of the RFC 8785 canonical bytes of a **text**: a closed JSON object that names its kind. Every text carries `v: "book/1"`, `side` (`held` or `kept`) and `kind` (`row` · `approval` · `event` · `opening` · `restore`), so no text of one slot or kind can be read as another's. A text carries exactly the fields listed for its kind and side — nothing else. Strings are one line; `random` is 64 lowercase hex (32 random bytes), fresh per text; times are whole unix seconds; numbers are safe integers.

| Kind | The held text's own fields | The kept text's own fields |
|---|---|---|
| `row` | `contentId` (64 hex — the kernel's `contentIdOf` the signed record) · `receipt` (its receipt number, ≥ 1) | `chainHash` (64 hex) · `stream` (≤ 256) · `step` (≥ 0 — the row's place is its stream and step) · `receivedAtUnix` · `writtenAtUnix` · `random` |
| `approval` | `acceptance` (64 hex — the SHA-256 of the RFC 8785 form of the **earliest-signed** acceptance in the bundle: the **last** in its list, which a strengthening never reorders, so this hash never changes) · `request` (the request's id, ≤ 256) | `receivedAtUnix` · `random` |
| `event` | `random` | `what` (what it is, ≤ 256) · `random` |
| `opening` | `random` | `logId` (the book's log id, fixed here for ever — §3) · `random` |
| `restore` | `random` | `restoredAtUnix` (the day of the restore) · `copyOfUnix` (the moment of the copy; what came between is lost) · `random` |

**Why two hashes.** A stranger who holds an approval must be able to find it in an outline without asking anybody; the received time is the host's alone, so it cannot be part of what they work out, and it must be fixed all the same. **Why random bytes everywhere the host alone knows the rest:** without them, a received time is guessed from its hash in seconds, and every event would share one *held*, so an outline would show which entries are events and when each thing came.

## 2. The leaf and the tree

The leaf is

```
SHA-256( 0x00 ‖ "kash-book-entry-v1\n" ‖ held ‖ kept )
```

— RFC 6962's leaf prefix, then the tag registered in attest's registry (family `merkle-leaf`), then the two hashes **as 32 raw bytes each** (the hex decoded), 84 bytes in all. The tree is RFC 6962's over the leaves in the journal's order; inclusion proofs are its §2.1.1 and consistency proofs RFC 9162's §2.1.4.1. The order is the journal's: rows by their place, events by theirs, approvals by when they were kept — an approval that becomes visible late is simply put in late.

## 3. The head and its name

A head is the kernel's checkpoint payload (`kashscript-log-checkpoint/1`), **every field of it fixed by the entries**:

```json
{
  "format": "kashscript-log-checkpoint/1",
  "logId": "<the organisation's did:kash as it stood at the opening>/log/book",
  "treeSize": 9,
  "rootHash": "<64 hex>",
  "timestampUnix": 0,
  "previous": { "treeSize": 8, "rootHash": "<64 hex>" }
}
```

- **The log's id is fixed at the opening** — the organisation's `did:kash` as it stood then, written in the opening's kept text — **and never changes while the book lives.** A key change is an event entry, and since no head needs a signature, the old id goes on naming the book. The rule is the kernel's one rule for a log id, `<did:kash>/log/<slug>`, the same that names a ledger's `/log/ledger`.
- **It states no time:** `timestampUnix` is 0. The last entry's time would tell whoever holds a head when somebody else last acted.
- `previous` is null at one entry and names the head one entry before on every other, so there is one head for each length of the book.
- **Its name is the kernel's `checkpointHash`:** the SHA-256, 64 hex, of the payload's RFC 8785 canonical bytes. **Nobody's signature is needed to work it out.** A checker recomputes heads from the outline; where a head travels inside a signed envelope whose payload is those canonical bytes, the kernel's `checkpointHash` of that envelope is the same name. The head shows neither the book's size nor anything in it.

**What the kernel reads, said exactly:** the checkpoint's payload shape and its hash, the RFC 6962 leaf, and the two proof verifiers. The kernel's signed-checkpoint path (`verifyCheckpoint`) refuses an unsigned head and is **not** the book's checker — a book whose organisation signs with its own key (grade 3) is the same case, not a new one.

## 4. The line

One disclosure, added where an acceptance request is composed and nowhere else, so no caller can forget it:

> **Book** — `book/1 <64 hex> — the fingerprint of this organisation's book as it stood when this was asked. It shows nothing of the book. Whoever is later shown the book can check that nothing that was in it has been changed or taken out.`

The 64 hex is the head's name (§3) as the book stood when the request was composed. No name, number or time of anyone's is in it; the organisation's name is left out on purpose, because a name is text somebody chose. Its first clause — *as it stood when this was asked* — holds only with check 2's second sentence in (§6).

## 5. What is handed over

Two files, each handed over by the owner and **never public, never at an address** — an outline says how many entries the book has.

**The outline** (`book-outline/1`): each entry's two hashes, in the journal's order, and nothing of what they are.

```json
{ "format": "book-outline/1", "key": "<the organisation's did:kash>", "madeAtUnix": 0,
  "entries": [ { "held": "<64 hex>", "kept": "<64 hex>", "open": { "held": { }, "kept": { } } } ] }
```

`madeAtUnix` is the outline's own day, never an entry's. `open` carries an entry's two texts where it is opened: **the opening and any restore are always opened**; the owner may ask for others (a receipt by its number). An **erased** entry (one a person was owed by law) is handed over as its two hashes with `"erased": true` in place of `open`, and check 7 counts it present.

**The whole file** (`book-whole/1`): the same shape with every entry opened. It is the organisation's own record and is on every plan.

## 6. What a checker says

A checker that is handed an outline and whatever somebody holds says, each in a sentence:

1. **an approval names a book that this is not** — its 64 hex is no head of this outline, recomputed from the entries. If the outline is older than the approval it says that instead, and asks for a newer one — **but only where nothing in the outline says otherwise** (v1.1): the approval is not in it, the outline's own day is earlier than the approval's signed time, no opened entry that is what stands at its place is as late, and no approval the checker holds that *is* in it was signed as late. Then that approval, and the work it approves where that is not in the outline either, are not judged by check 3. On the host's own day alone, a host that took an entry out and dated the outline early would be answered *ask for a newer one*;
2. **an approval names a book that does not yet hold the work it approves** — without this a host could name the same old head in every request and keep its hands free for everything after it; **or an approval names a book that does not hold another approval of the same book the checker also holds, signed more than a day before this one was asked** — an honest host brings the journal up to date before composing, so only a stale head fails this, and the line's *as it stood when this was asked* holds only with this sentence in. *When it was asked* (v1.1) is the request's own time (`issuedAtUnix`), read no earlier than 90 days before the approval's signed time (the longest a request may be open): judged from the signed time instead, a link approved on Thursday whose head was named on Monday makes an honest week look stale. A host that keeps this sentence true refuses an acceptance handed in more than a day after its own signed time, so an approval it has not yet journaled is never one the sentence counts (the engine's `SIGNED_TOO_LONG_AGO`);
3. **an approval, or a record, that somebody holds is not in the book** — its held hash (§1) stands at no place — **or stands in it twice**;
4. **an approval names no book, though it was asked after the opening.** The opening's time comes from the first head's stamp (the stamps are a later gear); before that, it is the host's word. The checker also says it from the bytes it holds (v1.1): an approval of this book with no line, asked after one that names this book;
5. **an opened entry is not what stands at its place** — a text's hash differs from the outline's, or a text's shape is not its kind's. Only an opened entry that *is* what stands at its place counts for anything else — a restore's window, a time an outline cannot be older than (v1.1);
6. **an older outline is not the beginning of this one** — RFC 9162's consistency between the two recomputed heads fails;
7. **with the whole file:** an entry is not the outline's at its place (v1.1: the whole file is held to the outline, entry by entry, over their common length); an entry is neither opened nor erased, or fails its hash or its shape; two entries claim one place, one receipt number or one request; or a place is missing. *v1 also named "a link does not hold":* a kept row's text carries the row's own chain hash and not the one before it, so no checker can test a link from these texts; a later text version that carries the previous hash may add it back.

A file that is not a book's — an `open` that is not two texts, an `erased` that is not `true`, a first entry that is not an opened opening naming its log — is refused on reading, never half-checked (v1.1).

And, whatever the answer, it says what the book does not show (§8). **A restore never takes an alarm away:** an unknown fingerprint stays an alarm; where a restore stands beside it, the checker adds that the book admits losing a window and this approval was asked in it — and the alarm still stands (v1.1: only a restore that is what stands at its place, only for an approval asked in its window, by the request's own time, and never one the book holds from before the restore). Two hosts run at once are a fork no restore heals; what is done is a restore to the last common head, said as such.

### 6.1 A restore that lost something

Point-in-time recovery can lose minutes, and whoever approved in those minutes holds a book that no longer exists, for ever. So a restore is an entry of the book itself (§1): every outline opens it, and a checker that meets an unknown fingerprint from that window says so and points at it.

## 7. What it never shows

- The client learns a hash — not the book's size, not whether anybody else was asked.
- Whoever is handed an outline learns how many entries there are and where the things they already hold stand — **never** what another entry is, whether something was approved, or what share was.
- Somebody who holds an unapproved delivery's record and an outline learns that it is in the book — not whether anyone answered: a *no* still leaves no trace (d49).
- An entry names no seat, and a count of entries is of the book, never of a person (d43).
- Nothing is kept about an open request, and a decline adds no entry.

## 8. What it cannot show, and says each time

1. **The newest entries** — what came after the last thing somebody else signed.
2. **That the host is not the client as well.** It runs the approval ceremony, so it could make up a client, and with enough of them a book. Against that: what real clients hold, and time that is not the host's. An organisation that signs with its own key closes half of it.
3. **A fork that nobody compares.** Two versions, each shown to its own people for ever, are found when one approval from one meets the outline of the other.
4. **An entry the host never wrote.** Whoever sent it got no receipt.
5. **Two versions of one entry, both put in beforehand.** Whoever holds the record sees it stand there twice (check 3), and the whole file shows both (check 7). After the fact, nothing can be put in that was not there.
6. **What an unopened entry is.**
7. **That a page of *everything accepted* left nothing out.** To show it, a checker would have to see what the entries between are not, or how many there are — either would show what was not approved. So it stays the host's word, on purpose, and the page goes on saying so.
8. **What is not covered at all:** times before the first head that holds a thing · deviations (there is no list) · a rule's dates · what is in no chain.

## 9. Conformance vectors

`packages/attest/test/vectors/book/` holds a book of every kind of entry with its texts, every head with its name, inclusion and consistency proofs, an outline and a whole file, one case for each of §6's seven checks, and planted faults, each of which must fail. They were made by a script that uses Node's own crypto and none of ours (`packages/attest/scripts/book-vectors.mjs`), and the same script re-checks the committed files (`--check`). **The test heads are unsigned, as the design's are; beside them stand copies signed by a SAMPLE key** (its seed is in the vectors, practice only, signing nothing real) **solely so the kernel's signed-checkpoint reader can read them** — the book's checker never needs them.

## Changelog

| Version | Date | Change |
|---|---|---|
| **v1.1** | 2026-12-13 | The engine's BK-1r, a fresh session's attack on BK-1, carried here at the founder's word. §6 only; no name, shape or vector changes, and both of the engine's checkers pass these vectors case by case. Check 1's *older* only on evidence; check 2's day measured from when the head was asked, and the host's matching refusal; check 4 also from the bytes held; check 5's entries the only ones believed; check 7 holds the whole file to the outline, and drops *a link does not hold*, which these texts cannot show; a file that is not a book's refused on reading; the restore's words narrowed. |
| **v1** | 2026-12-10 | BK-0. The names frozen: the tag `kash-book-entry-v1\n` (attest's registry, family `merkle-leaf`), the line's word *Book* and label `book/1`, the log id `<did>/log/book`, the two files `book-outline/1` and `book-whole/1`; the texts' shapes; the head with no time and no signature; §6's checks with BK-P's finding 2 in; BK-P's findings 5, 8, 9, 10 and 12 answered in the text. The construction itself is BK-1's, in the engine. |
