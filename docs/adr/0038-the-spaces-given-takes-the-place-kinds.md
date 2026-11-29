# ADR-0038: A rule's spaces given takes INDORANIA.md §14.1's twelve place kinds (`kash.rule@1.4.0`); the eight it named before are still accepted and never mixed with them; a place record's kind waits for PD-4

- **Status:** Accepted
- **Date:** 2026-11-28. Changed 2026-11-29, before any commit: wording that claimed more than the code checks was corrected, a fresh-session review ran, and the founder held the place record's kind for PD-4.
- **Decision drivers:**
  - **ECOSYSTEM d101(e):** INDORANIA.md §14.1's place kinds decide which places can ever carry a door. It says the rule format's `spaces` given *"is to take §14.1's kinds instead"* of the eight it lists, in a revision of the lexicons that the founder publishes.
  - **VISION §2** (binding): the spaces pillar asks *"what is built, and what is each thing for?"*
  - **d85(c):** every rule has an address, and the seven givens are its context in space and time.
  - **`docs/lexicon-versioning.md`:** a new optional enum case is a minor version. The same line says a minor is one old consumers go on parsing; 1.4.0 does not keep that for a rule that names the twelve, as 1.1.0 and 1.2.0 did not for what they added, because the shapes are closed.
  - **d46:** no corridor- or sector-specific code enters a package.
  - **ADR-0035's order:** read the old form; move what writes it after the readers re-pin.
  - **The prompt PD-3** (PLACES-SESSIONS-2026-11-27): the founder approved its plan on 2026-11-28, and ruled on the review on 2026-11-29.

## Context

`kash.rule@1.1.0` (KS-Q1b) gave the `spaces` given eight kinds of its own: premises, workplace, campus, site, vehicle, home, public-space, online. They describe the **setting** a service happens in: who holds the ground, and in what form.

INDORANIA.md §14.1 sorts the kasbah's words a second time, into twelve kinds of what a place is **for**: first, second, third, third-and-a-half, fourth, virtual, liminal, non-place, civic, heterotopia, sanctuary and the works. The source is Indorania's `apps/site-indorania/content/place-kinds.ts`, `PlaceKind`.

The two lists are not the same thing:
- **One to one, or nearly:** home is first, workplace and campus are second, online is virtual.
- **A stretch:** a vehicle is at most liminal, the between.
- **Several kinds each:** premises, site and public-space. An inn is liminal, a restaurant third, a market fourth; a field is second, a historic site a heterotopia; a park is third, a street liminal, a court civic.
- **Eight of the twelve have no kind of their own among the eight:** third, third-half, fourth, non-place, civic, heterotopia, sanctuary and works.

Indorania's eight host standards (PD-1, signed, in `docs/rulebooks/host-standards/`) show it. Each wrote §14.1's kinds in its `spaces.text` and the eight in `kinds`. For a place to stay, the text says "liminal places, and a first place only as a stay" and `kinds` says premises, site and home.

Those rules are signed, and a signed version never changes; *Signed down the chain* names the eight too. So a rule that names the eight must keep validating, with the same canonical bytes and the same hash.

## Decision

1. **`kash.rule@1.4.0`: `spaces.kinds` may be §14.1's twelve** (`SPACE_KINDS`, in §14.1's order and with its keys).
   - The given is either a list of the twelve or a list of the eight (`SPACE_KINDS_1_1`), never both. In the lexicon DSL it is a union of two arrays; in the published JSON Schema, an `anyOf`. So a mixed list is refused by the shape itself, for any implementation that reads the schema.
   - Every 1.3.0 body is a 1.4.0 body.
   - The shapes of 1.0.0 to 1.3.0 are unchanged, so a reader on an earlier version of the package refuses a rule that names the twelve.
   - `SPACE_KINDS` is re-pointed: until lexicons 0.8.0 it held the eight. Nobody in this repository or in the five consuming repositories imports it.
2. **Nothing in the format translates the eight into the twelve.** Three of the eight span several kinds, and a translation would report a kind the rule's author never signed. `specs/rule.md` §1.1a gives authors a guide for a rule's next version; no code applies it.
3. **That new rules name the twelve is a convention, not a check.** A rule's body does not say which version it was written under, so 1.4.0 accepts a list of the eight from any rule, old or new, and gives **no warning**.
   - Its `dates.published` does say when. A check by that date could be added in predicate later, without touching the lexicon. It is not built; the founder chose to leave it so (2026-11-29).
   - A rule that is valid on 1.3.0 validates as it did: no refusal, and the same warnings, completeness and hash.
   - A warning was weighed and left out: it could never be answered on a signed version; it would stop `kash pack build`, which fails on any warning without a written answer, non-answerable ones included; and Indorania's rulebooks test, which expects no warning, would fail on re-pinning.
4. **d101(e)'s table is not the format's, or the floor's: neither checks any of it.**
   - The spaces are context: the evaluator never reads them, so naming a kind never makes a place a condition. A guide's rule may name the heritage sites and civic places its service happens in, and a movement anchor's upkeep rule may name the works.
   - Which places carry Indusland's doors is that product's policy (d46). The eight host standards say two of the table's lines in their purposes: which places never carry a door, and that a civic place is never a condition. Indusland's listing desk has practice rules since IL-V5; they do not apply the rest of the table, and PD-2 has not run.
   - "Never a door, never located" binds by what a place holds, and a kind alone cannot settle that: *first* holds a home opened as a stay and a shelter alike.
   - The floor (d85(b)) is unchanged.
5. **A place record's kind waits for PD-4, and so does the kasbah word.** `kash.place` stays at 1.1.0. See *The place kind that was built and held*.
6. **Versions:** `@kashscript/lexicons` `0.9.0-alpha.0` and `@kashscript/predicate` `0.3.0-alpha.8`. predicate validates against the 1.4.0 shape, and nothing else in it changes.
   - Publish as `lexicons predicate`, in that order.
   - attest, muffler, wallet and kash are not republished; their source does not change.

## The place kind that was built and held

The plan added `kash.place@1.2.0` with an optional `spaceKind`: the twelve but *virtual*, on premises, landmarks and landscapes only, and *first* on premises only. The founder approved it on 2026-11-28, on a question that said *first* would be allowed "only on premises opened as a stay". No code can check that. He was told so, and held it on 2026-11-29, after the review showed:

- **It labelled what d101(e) says is never located.** Muffler's guard admitted a premises marked *first*, and a landmark marked *sanctuary* or *civic*, each `within` a named kasbah. The records were admitted without the label too. What it added was a machine-readable mark, so that one kasbah could be filtered for private homes or refuges.
- **It could not be taken back.** A published enum can gain a value in a minor version and lose one only in a major. Nothing reads the field before PD-4, and PD-3's prompt allowed it to wait.
- **The two checks were beside the shape,** so a reader of the JSON Schema alone did not make them. The shape can express both, as a union of closed objects; moving them in after publishing would be a major version.

For PD-4: design the never-located guard first, put any check in the shape, and leave out the kinds that hold people unless something can check what the record holds.

The kasbah word waits for §13's next version (d101(h)2) as well. The list is moving, a closed enum in a published lexicon can only grow, and a copy of §13 in the kernel drifts toward the third list §13.1 forbids.

## What is checked, and what is not

| | Checked by | Not checked |
|---|---|---|
| One list or the other, never a mix | the 1.4.0 shape, and the JSON Schema's `anyOf` | — |
| A new rule names the twelve | nothing | the convention (Decision 3) |
| Which places carry a door | nothing here | Indusland's listing desk, once PD-2 is built |
| A place that holds people who could be harmed by being found is never published | nothing here | the publisher's to keep. Indusland's `check:explore` refuses such a landmark in its Explore data, by kind and by name; it reads no place record |
| An older version's shape never moves | `packages/lexicons/test/frozen.test.ts`, by the hash of each version's own shape | — |

## Consequences

### Positive

- A rule can name what its places are for, in §14.1's words.
- The nine rulebooks in `docs/rulebooks` validate as before, with no warning. `packages/predicate/test/spaces.test.ts` holds the eight signed host standards to their hashes. It shows that the six fixtures ask for the same receipts in either list, and that the hiring fixture's two forms are checked and routed alike.
- The never-mixed rule is in the published schema, so a second implementation inherits it.

### Negative / accepted trade-offs

- **Two lists live in one field** for as long as the format's major version is 1.
- **The convention can be ignored.** A new rule that names the eight is accepted in silence. The fixtures, the set-up packs and the rulebooks do name them today, and go on doing so until the readers re-pin.
- **Old readers refuse a rule in the twelve.** Run on 2026-11-29 against the published predicate `0.2.0-alpha.0` and every published `0.3.0` version, `alpha.0` to `alpha.7`: each read the eight and refused the twelve and a mix. The published wallet and kash, and the engines' current pins, are among those versions.
- **Consumers that pin one lexicons version across their tree** (Indusland, Duedale, Oreoasis) must move lexicons together with predicate. `0.3.0-alpha.8` imports `KASH_RULE_1_4_BODY_SCHEMA`, which earlier lexicons lack. Indorania's rulebooks test validates on `KASH_RULE_1_1_BODY_SCHEMA`, so it moves before a rulebook there names the twelve.
- **A refusal of `spaces.kinds` is vaguer than it was.** Whatever is wrong with the list (a mix, a misspelt kind, an empty list, one that is too long, not a list) is now one generic union error at `spaces.kinds`. Before 1.4.0 a wrong kind was refused at the item (`spaces.kinds.0`), each wrong item on its own line, and a wrong length by name.
- **The registry answers an older id with the newest version of its major,** as it always has: `validateBody("kash.rule@1.1.0", …)` now validates on 1.4.0. A caller that wants the 1.1.0 shape reads it directly.

## Alternatives considered

- **Two fields:** keep `kinds` and add one for §14.1. It keeps a list d101(e) replaces, and asks authors to fill both.
- **Readers translate the eight:** impossible honestly; see Decision 2.
- **Refuse the eight:** a major version that every signed rule would fail.
- **A non-answerable warning on the eight:** it costs the packs and Indorania's test, and answers nothing on a signed rule.
- **A check by the rule's date, now:** the fixtures, the packs and Indorania's next versions would have to move first.
- **A format or floor check for d101(e)'s table:** it contradicts the guide's case and every non-Indusland door, and a kind cannot tell what a place holds.
- **The place kind now, with or without the kinds that hold people:** see *The place kind that was built and held*. Holding it costs one more kernel release before PD-4.
