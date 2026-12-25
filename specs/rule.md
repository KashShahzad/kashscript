# The rule — what a door decides, and what counts

**`specs/rule.md` — v5.6 · 2026-12-24 · KS-A1b, KS-A1c, KS-A1d, KS-A1e · `kash.rule@1.5.0` (1.4.0 to 1.0.0 still read) (`@kashscript/lexicons/extensions/door`), evaluated by `@kashscript/predicate` (Apache-2.0).**
Decisions: ECOSYSTEM d27, d41, d43, d59, d60, d62(d)2–3, d71, d83(b), d84 (a; f: P3, P4), d85 (b, c, e, l), d101(e) · companions: [decision.md](decision.md) · [adoption.md](adoption.md) · the condition language: [feel-subset.md](feel-subset.md) · schema: [`schemas/rule.schema.json`](schemas/rule.schema.json) (1.5.0) · decision records: [ADR-0021](../docs/adr/0021-rule-and-decision.md), [ADR-0038](../docs/adr/0038-the-spaces-given-takes-the-place-kinds.md) (the spaces in §14.1's kinds), [ADR-0042](../docs/adr/0042-a-decision-names-the-record-it-is-about.md) (what a decision is about).

> **What exists, and what does not.** The format, its validation, the person-side checklist, the packet, the desk's check and the routing are built in source with fixtures and tests (`packages/predicate`, `packages/lexicons`, `packages/wallet`'s `doors`). **v1 was published under `alpha` on 2026-10-28** `[v 10-28, npm view]`: predicate `0.1.0-alpha.0`, lexicons `0.2.0-alpha.0`, attest `0.2.0-alpha.7`, wallet `0.1.0-alpha.4`. **v2 (KS-Q1b) was published under `alpha` on 2026-10-28 (21:19 UTC)** `[v 10-29, npm view]`: predicate `0.2.0-alpha.0`, lexicons `0.3.0-alpha.0`, attest `0.2.0-alpha.8`, wallet `0.1.0-alpha.5`. **A reader on predicate `0.1.0-alpha.0` refuses a 1.1.0 rule**, because the 1.0.0 shape is closed. **v3 (KS-Q11) was published to npm on 2026-11-08** `[v 12-25, npm view]`: predicate `0.3.0-alpha.0`, lexicons `0.4.0-alpha.0`, wallet `0.1.0-alpha.6` (attest unchanged). A reader on predicate `0.2.0-alpha.0` refuses a rule whose query names `holder`, for the same reason: it never falls back to the requester. **v4 (PD-3, `kash.rule@1.4.0`) was published under `alpha` on 2026-11-29:** lexicons `0.9.0-alpha.0`, predicate `0.3.0-alpha.8` `[v 12-05, registry]`. An older reader refuses a rule whose spaces name §14.1's kinds, and reads a rule that names the eight earlier kinds as before (§1.1a). **v5 (TM-29, `kash.rule@1.5.0`) is published:** lexicons `0.10.0-alpha.0` and predicate `0.3.0-alpha.12`, both on 2026-12-14 `[v 12-22, npm view]`. An older reader refuses a rule that declares `about` whole (its shapes are closed, §1.3), and reads every rule without one as before: the frozen shapes of 1.0.0 to 1.4.0 are held to their hashes by test. **v5.4 (TM-29r) is published under `alpha`:** predicate `0.3.0-alpha.13` and wallet `0.1.0-alpha.13`, at 18:03 UTC on 2026-12-22 `[v 12-22, npm view]`. The rule's format is unchanged; a door now signs its request (§6). **v5.5 (KS-A1b):** predicate `0.3.0-alpha.15`, which needs attest `0.3.0-alpha.13`, is the first version published to npm with it (`0.3.0-alpha.14`, where it was built, was not published by itself; `npm view @kashscript/predicate versions` says whether it is there yet). The format is unchanged; an envelope goes into a packet, and comes back from a request, in DSSE's own members alone (§6). Wallet `0.1.0-alpha.14` (TM-29w) was published to npm on 2026-12-22 `[v 12-25, npm view]`. It changes nothing here: it holds the ask path to its signer and ends a door's decision's wait after 30 days (`specs/wallet.md` §9). No door has run with a person. The evaluator ran in headless Chrome 156 and in the wallet's practice harness; never on a phone.

## 0. The equation, and this document's part in it

A door is anywhere someone decides on evidence (d84(a)). It publishes a **rule**; the person's side checks it first, **as a checklist and never a score**; the person sends a **packet** by choice, a copy per viewer; the desk checks it free and **routes** it; the **decision** comes back as a receipt ([decision.md](decision.md)).

Nothing here is invented where a standard speaks (d71):
- each criterion is an **OpenID for Verifiable Presentations 1.0 DCQL** query (§6) for the receipts that answer it, plus a **DMN FEEL** condition over what the query returns ([feel-subset.md](feel-subset.md));
- the rule is a **DSSE** envelope its author signs;
- receipts travel as **SD-JWT VC** presentations with key binding, or as the holder contract's `kash-artifact` with its own binding (§6).

## 1. The rule

| Field | Meaning | Checked |
|---|---|---|
| `id` | `did:kash:<author>/rule/<slug>` — the publisher's DID plus a path, as d60 names places | the DID is `author` |
| `version` | an integer ≥ 1. A predicate cites it as a string | — |
| `author` | the organisation that publishes it, answers for it and decides under it (d62(d)2) | a `did:kash`; never a person |
| `title`, `purpose` | plain words: what the door decides, and why it reads these receipts | — |
| `visibility` | `public`, or `private` (§5) | — |
| `parameters` | named thresholds the conditions read, each `{type, value}` (public) or `{type, sealed}` (private) | in clear on a public rule, sealed on a private one; a value reads as its type |
| `dates` | `published`, `renewBy`, `endsAt` | **every rule renews and ends (d43):** published < renewBy ≤ endsAt; renewal within 366 days; an end within three years |
| `decider` | `{role}` — who decides, as a role | never a name; no email, phone number or person's DID anywhere in the rule's text |
| `outcome` | `{grants, binds, sensitive, automaticYes}` | `automaticYes` — the author's signed standing yes — is refused with `binds` (credit, a contract, a debt) or `sensitive` (P3) |
| `reasons[]` | `{code, outcome, text}`: the reasons a decider may give, for `yes`, `not-yet`, `no` or `partial` | at least one `yes` and one `not-yet` reason; codes unique |
| `contest` | `{windowDays, answerDays, how}` | — |
| `anotherWay` | the other way to show the same thing — paper is the floor (P4's first rule) | required |
| `criteria[]` | 1–32 criteria (§2) | ids unique |
| `answers[]` | the author's written answers to the warnings validation raised (§4.2) | published with the rule |
| `address` | **1.1.0** — sector, anchor family, authority, journey and the seven givens (§1.1) | the sector is a real ISIC Rev 5 code; all seven givens answered, or `draft` |
| `draft` | **1.1.0** — published for reading and comment, never decided under (§1.2) | required on an incomplete rule |
| `about` | **1.5.0** — what the decisions are about (§1.3): `{kind, criterion, path}` — a public record kind (`listing` is the only one), the criterion whose verified evidence names it, and the scalar claims path where its id sits | the criterion exists, takes no predicate, and every query reads the path in every disclosure option (`ABOUT_INVALID`) |
| `practice` | `true` on everything built before its gate | — |

The shape is closed: a field not named here is refused, so a rule can carry no score and no person.

**Parameters may carry bounds (1.1.0, d85(b) rule 8).** A public rule's parameter may add `bounds` — `{min?, max?}` for a number, a date, a date and time or a duration of one kind, compared with FEEL's own ordering (`P18M` sits between `P12M` and `P36M`), or `{allowed: [...]}` for anything. The rule's own value sits inside its bounds (`BOUNDS`). **A bounded parameter is adoptable; an unbounded one is fixed by the rulebook** ([adoption.md](adoption.md)). A sealed parameter carries no bounds (`SEALING`): an adoption's values are public.

### 1.1 The address (1.1.0, d85(c))

**Every rule has an address**, so any two rules can be compared field by field:

| Field | Meaning |
|---|---|
| `sector` | `{classification: "ISIC", revision: "5", code}` — one of the UN's **22 sections** (A–V) or **87 divisions** (two digits; a division names its section). Source: UN Statistics Division, `ISIC_Rev_5_english_structure.csv`, read 2026-10-28; the table is `@kashscript/predicate`'s `ISIC_REV5` |
| `anchorFamily` | `movement` · `knowledge` · `work` · `community` — which kind of institution adopts it |
| `authority` | `{kind: floor · law · standard · institution · community, name?, url?}` — whose rule it is |
| `journey` | `move` · `learn` · `earn-and-spend` · `live` · `leisure` — which part of a person's life it touches |
| `givens` | the seven givens below |

**The seven givens** are VISION's pillars read as the context every service has in space and time. Each is written twice: `text` in plain words, which is required, and optional fields a machine can compare.

| Given | Means | Machine fields |
|---|---|---|
| `area` | where it applies | `anywhere: true`, **or** `countries` (ISO 3166-1 alpha-2) and/or `places` (`did:kash:<publisher>/place/<slug>` — **never a coordinate**, d60) |
| `spaces` | what is built, and what each thing is for (VISION §2) | `kinds`: **1.4.0** — INDORANIA.md §14.1's twelve: first · second · third · third-half · fourth · virtual · liminal · non-place · civic · heterotopia · sanctuary · works; or the eight of 1.1.0 to 1.3.0: premises · workplace · campus · site · vehicle · home · public-space · online. One list or the other, never both; that a new rule names the twelve is a convention the format does not check (§1.1a); `places` |
| `capitals` | which resources it needs | `needs`: `[{kind: people · systems · resources, what}]` |
| `culture` | which norms of conduct | `codes`: `[{title, url?}]`; `languages` (BCP 47) — the service's norms, never anyone's identity |
| `economy` | on what terms | `level`: primary · secondary · tertiary · quaternary · quinary · uncounted |
| `time` | how long, and when it renews | `lasts`, `renews` — ISO 8601 durations |
| `relations` | which rulebooks it recognises | `recognises`: `[{rule, version?}]`; `within`: `[{id}]` — the pacts or rulebooks it sits in |

The givens are context: the evaluator never reads them, and no one is decided about on them. Their text is read for contact details like the rest of the rule (`PERSON_IDENTITY`).

The internship fixture's address is the worked example on d85's page: Education (division 85) · knowledge · the law (the higher-education regulator) · learn · any campus in Pakistan · a host workplace · a qualified supervisor · the host's code of conduct · paid or unpaid, stated in advance · three credit hours, reviewed yearly · minimum weeks between six and twelve.

### 1.1a The spaces, in §14.1's kinds (1.4.0, d101(e))

- **What the kinds mean.** The `spaces` given answers VISION §2's question for a rule's service: what is built, and what each thing is for. Since `kash.rule@1.4.0` its kinds may be INDORANIA.md §14.1's twelve, in its order and with its keys (Indorania's `apps/site-indorania/content/place-kinds.ts`):
  - **first** (private, domestic) · **second** (productive: the workplace and the school) · **third** (the public living room) · **third-half** (one room, several programmes, changed by the clock) · **fourth** (productive and social at once);
  - **virtual** (a door's service delivered remotely; a virtual place has a physical door) · **liminal** (the between) · **non-place** (functional, interchangeable);
  - **civic** (where power is done in public) · **heterotopia** (places that hold a different rule from the town around them) · **sanctuary** (refuge, care, repair) · **works** (the grammar and the plumbing that make places possible).
- **One list or the other.** `kash.rule@1.1.0` to `1.3.0` named eight kinds of setting instead: premises · workplace · campus · site · vehicle · home · public-space · online. They answer another question (who holds the ground, and in what form), so nothing in the format or in `@kashscript/predicate` translates them.
  - A rule that names them validates as it did before 1.4.0: no warning, and the same hash.
  - A rule names the twelve or the eight, never both. The shape refuses a mix (`SHAPE`), and the published JSON Schema says the same as an `anyOf`.
  - **That new rules name the twelve is a convention, and the format does not check it.** d101(e) means the twelve to take the eight's place. But a rule's body does not say which version it was written under, so 1.4.0 accepts a new rule that names the eight, with no warning (a check by its `dates.published` could be added, and is not built); and for now the fixtures and the set-up packs go on naming them, until the readers have re-pinned ([ADR-0038](../docs/adr/0038-the-spaces-given-takes-the-place-kinds.md)).
- **A guide for a rule's next version.** It is for the rule's author; nothing in the format applies it:

  | Written with | Its next version names, by what the place is for |
  |---|---|
  | home | **first**: a door only when its owner opens it as a stay |
  | workplace | **second** |
  | campus | **second**; its library is **fourth**, its hostel **first** |
  | online | **virtual** |
  | vehicle | **liminal**: a vehicle and the stand it leaves from |
  | premises | an inn, guest house or camp: **liminal** · a restaurant, café, food street or bath: **third** · a shop, bakery, grooming parlour, office or workshop: **second** · a market or mall: **fourth** · a hall that changes with the clock: **third-half** · a clinic or hospital: **sanctuary** · a fuel station: **non-place** |
  | site | a field, barn or farm: **second** · a camp site: **liminal** · a historic site, monument, graveyard, forest or wilderness: **heterotopia** · channels, barrages, towers: **works** · a grid station: **non-place** |
  | public-space | a plaza, park, orchard, pond or fountain: **third** · a sports ground: **third-half** · a street, trail, bridge or pass: **liminal** · a municipal hall, court, police station or post office: **civic** |
- **What the format does not do.** It never decides which places can carry a door. d101(e)'s table says which places can carry one, which count only for a kasbah's readiness, which are shown and never made a condition, and which are never a door and never located. None of it is checked here. Indorania's eight host standards say two of its lines in their purposes: which places never carry a door, and that a civic place is never a condition. Applying the rest is for Indusland's listing desk, whose practice rules do not do it yet (PD-2).
  - The spaces are context: the evaluator never reads them, so naming a kind never makes a place a condition. A guide's rule may name the heritage sites and civic places its service happens in.
  - Whether a place may never be found depends on what it holds, and a kind alone cannot settle that: *first* holds a home opened as a stay and a shelter alike; *sanctuary* holds refuges, and the hospitals that stay in Explore. No place record names a kind (ADR-0038).

### 1.2 Complete, or a draft (d85(b) rule 7)

- **A rule without `address` is a 1.0.0 rule.** It validates, signs and is decided under as before, with one warning, `NO_ADDRESS`, which needs no written answer. `kash.rule@1.0.0` stays registered, unchanged.
- **A rule with `address` is held to completeness.** Missing a given, it is **incomplete**: validation warns `INCOMPLETE` with the givens it lacks, and refuses it (`INCOMPLETE_NOT_DRAFT`) unless it says `draft: true`.
- **A draft is readable and testable, never decided under.** `checklist` runs and says `draft: true` (never `ready`); `ruleRequest`, `openRuleRequest`, `route` and an adoption refuse it.

### 1.3 What the decisions are about (1.5.0, TM-29; ADR-0042)

A door's decisions often concern one public record — a reviews desk's yes opens a review **of one listing** — and before 1.5.0 the decision could not say which, so the party the record names (its host) learnt nothing from it, and a verifier could not tie the right to the record. `about` closes that, by **derivation and never by hand**:

- **The rule declares** `{kind, criterion, path}`: the kind of public record (`ABOUT_RECORD_KINDS` — `listing` is the whole list today), the criterion whose verified evidence names it, and the scalar claims path where its id sits (keys and non-negative indexes, 1–16 elements — never `null`, which is DCQL's wildcard: a decision is about one record, not many).
- **The engine derives.** `checkPacket` reads the id at that path from every verified receipt of that criterion and holds it to three tests: it is a public record id of the declared kind (`<publisher DID>/<kind>/<slug>`, the publisher grammar of `kash.listing@1.1.0`); **its signer publishes it** — the issuer of the receipt and the publisher in the id are the same party, two spellings of one self-certifying key counting as one (RW-19 B), a `did:web` by exact name; and the packet as a whole names **exactly one** such record. One record is `resolved`; none is `missing`; more than one, or an id the evidence cannot carry, is a `conflict` — nothing picks one.
- **The route answers `not-yet` when nothing resolved** (Option R2): under a rule that declares `about`, a `missing` or `conflict` derivation reads as that criterion unmet, so the automatic outcome is a not-yet that says what is missing — never a yes, and never a refusal (P3 is untouched; a person may still be asked for, and a person may still say no, naming no record).
- **The decision carries it visibly.** A resolved record rides `RouteResult.about` into the decision body and the copy's **visible head**, beside the rule and the outcome — so no presentation can strip it, and a disclosure under its name is never read over it ([decision.md](decision.md)). `validateDecision` refuses a decision whose `about` is not the packet's own (`ABOUT_MISMATCH`). **Only a yes or a partial carries it, and only in the asking door's copy** (TM-29h, the founder's rulings of 2026-12-12): a no or a not-yet names no record, whatever the packet resolved (d49), and every other door's copy is made without it (d91, d27).

**What the record proves, and what it does not (TM-29f, 2026-12-10).** That a decision's `about` is the record the packet's verified evidence named is **a property of a conforming engine, not of the record**: `checkPacket` derives it, `issueDecision` signs one only beside that derivation (`packetAbout`) and `decidePerson` copies it from there alone, so a conforming engine never signs a typed one. The decision itself proves only that **the deciding organisation signed that this decision is about that record** — the decision's `reliedOn` holds hashes, so no verifier holding the copy can derive the record again from it. A verifier who needs more than the deciding organisation's word reads the evidence the person chooses to show it, never the decision alone; an organisation that signs an `about` its evidence did not name answers for that signature as for any other (d91: the party who signs answers for it).

**Who may stand for the publisher, and when (TM-29f (4) and TM-29g, 2026-12-10 and 12-12; ADR-0042's dated notes).**
- **A key the publisher mandated.** A receipt signed by a host's book or seat key resolves only beside the `kash.mandate` that key holds, presented with the record (`ArtifactPresentation.mandate`): the publisher's, signed by it, to that very key, and the one the record cites if it cites one. **Every bound its scope names is read** (kinds; outcomes — a `kash.attestation`'s `outcome` or a work record's `shape`; tags; profiles; references), and a bound this reader does not know covers nothing. **It is in force at the desk's own time and at the record's time** — a final public witness's where the record carries one (the trust log's inclusion proof and the salt the issuer handed the holder, [trust-log.md](trust-log.md) §5, beside the record as `witness`), else the time the record states. And **its principal's own current status list is carried, with the bit clear**: no list of the principal's at its address, a list past its cache time, or a set bit, and it does not count. Each miss is a `conflict`, so the route answers not-yet.
- **An own word only from an organisation the desk recognises.** An own word is signed and presented by one key, which anyone can mint, so *its signer publishes it* proves nothing alone. An own word names a record only when its signer is listed for own words (`https://kashscript.com/vct/own-word/1`) on a trust list the desk carries and has pinned — the host's book key, under the adopted Choice 1 (the founder's ruling, 2026-12-12). A person's key made for one door is never listed, so a person's own word names no record.
- **Only a publisher the desk recognises** (TM-29h, finding 4: the own-word ruling, for every receipt). A record names a record only when its publisher is listed for that record's type — its tag or `vct` — on a trust list the desk carries and has pinned. The key looked up is the signer when it is the publisher; otherwise it is the publisher, whose mandate is then read. A host minted for the packet names nothing.
- **A mandate's `kinds` hold the record's own kind** (TM-29h, finding 2). Only a `kash.attestation`'s stated kind is read, because attest holds it to its outcome. Any other record is a receipt, and one that states another kind is covered by no mandate. A listing scoped to other rules does not count at this door. **A desk may require a witness** (TM-29h, finding 1: `WitnessReading.required`). A seat's record then counts under a mandate only at a carried witness's time, never at the time it states.
- **The derivation is the engine's own object.** `checkPacket` brands and freezes every derivation it makes (`isPacketDerivation`); `issueDecision` and `decidePerson` refuse any other, so an object with the same fields, built by hand, is never signed beside. They also refuse one checked under another rule than the decision's. A copy made beside it binds a fresh key, never one the packet showed (TM-29h, (5), d62(d)3).

**What `about` never is (the TM-29 block's Never list):**
- **never a field for a person, an account or a booking** — the kinds are a closed list of public, organisation-authored records (d59), and a booking is two parties' private matter;
- **never a copy, a key or a salt in the decision** — the decision names the record's public id, and at 1.5.0 not even a hash (no rule version derives one yet);
- **never a lookup** — nothing lists the decisions that name a record, and nothing fetches the record (d41: presentation, never lookup; the id is read from what the person chose to present);
- **never a machine's no** — an unresolved `about` yields an automatic not-yet, and only a named person refuses (P3);
- **never a change to a frozen id or sample** — 1.0.0 to 1.4.0 keep their shapes and hashes, and every rule without `about` validates, signs and hashes as before.

| Field | Meaning |
|---|---|
| `id`, `label` | a slug, and plain words |
| `subject` | **1.1.0** — `person` · `organisation` · `product` · `place`: what the criterion is about. **Required on an addressed rule** (`SUBJECT`); a criterion without one is read as a person's, the strictest reading (§4.3) |
| `purpose` | **why the door needs it.** Required, at least 12 characters, and more than the label (P4's second rule: *a rule asks only for what its purpose needs*) |
| `answer` | **receipts** — `query`: DCQL credential queries, verbatim; `options`: which of them together answer it (DCQL `credential_sets.options`; default each alone); `names`: display names for the issuers and lists the queries name. **Or own-word** — `statement`, and `fields` (name → DMN type) |
| `predicate` | *a predicate suffices:* `{issuers, freshDays}`. An issuer's predicate credential — attest's `https://kashscript.com/vct/predicate/1`, `kind` = this criterion's id, `rule` = this rule's id, version **and hash** — answers the row instead of the receipts, if its window ended within `freshDays`. The issuer ran this same condition over its own book and signs that it did |
| `condition` | `{feel, types}` — one FEEL expression ([feel-subset.md](feel-subset.md)), and a DMN type for every claim it reads (the itemDefinition's role) |
| `basis` | optional `{title, url, clause, page, quote}` — the clause a criterion comes from (KS-Q3's *Policy to door*) |

### 2.1 The queries

- **Formats this version reads:** `dc+sd-jwt` (SD-JWT VC; `meta.vct_values` required) and `kash-artifact` (the holder contract's OID4VCI profile, §1.3 there; `meta.dst_values` required). Anything else — `mso_mdoc`, `jwt_vc_json` — is refused by name, as *not readable by this version*.
- **`kash-artifact`'s `meta`**, in the spec's own extension point for formats:
  - `dst_values` — the registered types it accepts;
  - `attestation: countersigned` — two independent signatures over the same bytes (d26);
  - `holder_path` — where the signed payload names the holder's key, for the binding (§6);
  - `holder: "countersigner"` — **1.2.0 (KS-Q11)** — the holder is the party who countersigned these bytes, not the one who asked: a guest who accepted a host's delivered-booking receipt, whose payload names only the host. **It is exact.** The key is taken only from attest's own verdict on the bundle (`verifyCountersignBundle`): an acceptance counts only when its report is `ok` — its signature checks under its `countersignerDid`, it binds this request and these bytes, it was signed inside the request's window, that same DID signed the subject, and no earlier withdrawal stands against it. The requester's own acceptance is never a countersigner. **Exactly one** distinct countersigner must remain; none, or more than one, is no holder, and the binding is refused. Nothing unsigned is read. Key claims are not followed: the holder is the DID that signed the acceptance, so a wallet that recovered to a successor key cannot present the old record under the new one. `holder` and `holder_path` are never both named, and `holder: "countersigner"` needs `attestation: countersigned`.
- **Issuers**, in `trusted_authorities` — which OpenID4VP calls an extension point (§6.1.1; it defines `aki`, `etsi_tl` and `openid_federation`):
  - `kash_issuer` — issuer DIDs;
  - `kash_trust_list` — `<publisher DID>#<list id>`: whichever issuers that publisher's **pinned** list admits for this type. *"English at B2 from listed assessors"* is written this way.

  With neither, any issuer of that type will do — any client who countersigns, for example.
- **Claim ids are the condition's names.** Every claim carries an `id`; inside the condition, each receipt is a context of its claims by id, plus `issuer`. Claims path pointers follow §7: a string selects a key, `null` every array element, an integer an index. `values` pins a claim to exact values (§6.4.1).
- **What the person may show.** Every claim the condition reads appears in every `claim_sets` option; the rest are what the person may choose to show. An SD-JWT presentation discloses only the claims of the option sent.
- **Counting SD-JWT receipts.** A query for several SD-JWT receipts (`multiple: true`) must read each one's record id, under the claim id `record`. An SD-JWT's copies are unlinkable by design, so without it one record shown in two copies would count twice; with it, equal record ids count once. **What this costs:** two viewers who each see a record's id can tell it is the same record. An issuer's predicate (`predicate` above) avoids showing it.
- **2026-12-24 (KS-A1e): two queries of one type are held as one query for several is.** Where two SD-JWT queries of one criterion share a type, each reads the record id (`COUNTS_COPIES`), in every `claim_sets` option (`DISCLOSURE_GAP`), whatever the condition says. On an attestation's copy the record id is the claim `["record"]` and no other. For another type, what names a record is its issuer's to say.
  - **Not asked of a rule that needs no such thing:** two criteria that each read one receipt of a type, or one that takes a record or a copy of it. To ask there would have a person show, for nothing, what links their copies. What those count is held where receipts are counted (§7).
- **Holder binding is always on.** `require_cryptographic_holder_binding: false` is refused.

### 2.2 The person's own word

A criterion the rule takes on the person's word is still a DCQL query, so the whole packet is one standard `vp_token`. Its credential is an SD-JWT VC of type `https://kashscript.com/vct/own-word/1`, **issued by the person to themselves** under a fresh key made for that viewer alone. `iss` and `cnf` are the same key. It carries:

```
word: { rule: {id, version, hash}, criterion, fields: {…} }
```

Its claims pin the rule, the version and the criterion, so a statement made for one rule never answers another. The condition reads its fields by name, for example `availableFrom <= date(asOf + startWithin)`.

## 3. The rule's DCQL query

`ruleToDcql(rule, hash)`:
- **`credentials`** — every criterion's own queries, plus:
  - `<criterion>_predicate` — `PREDICATE_VCT`, with claims pinning `predicate.kind`, `answer`, `rule.id`, `rule.version` and `rule.hash`;
  - `<criterion>_word` — `OWN_WORD_VCT`, pinning `word.rule.id`, `word.rule.version` and `word.criterion`.
- **`credential_sets`** — one required set per criterion, whose options are its receipts' options plus `[<criterion>_predicate]`.

Query ids are `<criterion>` or `<criterion>_<suffix>`; the `_predicate` and `_word` suffixes are the evaluator's.

## 4. Validation — `validateRule(body)`

Pure; reads no clock. Returns `{ok, refusals, warnings}`. A rule that does not validate cannot be signed (`signRule` throws) or opened (`readRule`, `openRuleRequest` throw).

### 4.1 Refusals

| Code | The rule it enforces | Caught by |
|---|---|---|
| `ASKS_FOR_A_REFUSAL` | node rule 10 | a query for decision receipts whose `["decision","outcome"]` claim is not pinned to `["yes"]`; refusal words in what a criterion reads or names (refused, rejected, declined, denied, blacklist, banned, debarred…) |
| `PROVES_ABSENCE` | node rule 10; *absence cannot be proven offline* | the condition holds when **no receipt** is shown — `count(receipts) = 0`, `not(some …)`, an empty `every` |
| `SENSITIVE_CATEGORY` | P4.2 · GDPR art. 9 | racial origin; religion and religious or philosophical belief (and religions by name); political opinion; trade-union membership; genetic, biometric and health data (pregnancy and disability included); sex life and sexual orientation |
| `ASCRIBED_IDENTITY` | d85(b) rule 1 · P4.2 · d27 · d36 | caste (*zaat*, *biradari*, *qaum*); sect (and sects by name); ethnicity, tribe, clan; lineage, ancestry, descent; father's and mother's names; place, country or city of birth; gender and sex (women, men, female, male); **nationality, citizenship and origin** (refused for a person since KS-Q1b, when d85(b) rule 1 named them; KS-Q1 warned). A superset of attest's ask pattern, so an ask and a rule agree. Which of these bind depends on the criterion's subject (§4.3) |
| `READS_A_SCORE` | node rule 3 · d43 | score, rank, rating, percentile, percentage, credit score |
| `NO_PURPOSE` | P4.2 | a criterion with no stated purpose |
| `PERSON_IDENTITY` | *a rule carries no person's identity* | an email, phone number or DID (other than the author's and the issuers') in the title, purpose, role, grants, reasons, labels, statements or answers. Contact details belong in `contest.how`, as a role address |
| `AUTOMATIC_YES_ON_BINDING`, `AUTOMATIC_YES_ON_SENSITIVE` | P3 | `automaticYes` with `binds` or `sensitive` |
| `DATES`, `REASONS`, `NO_ANOTHER_WAY`, `SEALING`, `AUTHOR_MISMATCH`, `CRITERIA` | d43 · node rule 11 · P4.1 | §1's checks |
| `CONDITION`, `FEEL_OUTSIDE_SUBSET`, `FEEL_INVALID`, `DISCLOSURE_GAP`, `COUNTS_COPIES` | the language | a receipts criterion without a condition; a construct outside the subset; an unbound name; **a condition that is not a yes or a no — never a number, so never a score**; a read claim missing from a `claim_sets` option; §2.1's record id, for a query for several receipts and for two queries of one type |
| `DCQL_MALFORMED`, `DCQL_FORMAT_UNREADABLE`, `DCQL_UNBOUND` | OpenID4VP §6 | duplicate ids; `meta` for the wrong format (`holder` included); `holder` beside `holder_path`; `holder: "countersigner"` without `attestation: countersigned`; an unknown authorities type; a format this version cannot read; holder binding switched off |
| `UNANSWERED_WARNING` | §4.2 | a warning with no written answer |
| `ADDRESS` | d85(c) · d60 | a sector that is not an ISIC Rev 5 section or division; an area both `anywhere` and named; a duration that does not read |
| `INCOMPLETE_NOT_DRAFT` | d85(b) rule 7 | an addressed rule missing a given, not marked `draft` |
| `SUBJECT` | d85(b) rule 1 | an addressed rule's criterion with no `subject` |
| `BOUNDS` | d85(b) rule 8 | bounds on a list type; a range on a type with no order; a minimum above the maximum; bounds that do not read as the type; the rule's own value outside them |
| `ABOUT_INVALID` | §1.3 (TM-29) | an `about` whose criterion does not exist or takes a predicate (an issuer's yes carries no record id); a receipts query that does not read the about path as a claim, or hides it from a `claim_sets` option; an own-word path that is not `["word","fields",<field>]` over a declared string field; **an own-word `about` on a criterion whose subject is not `organisation` or `place`** (TM-29f: a person's own word would be free text in the decision's visible head — only the host's word naming its own listing carries one) |

### 4.2 Warnings, answered in writing

A known proxy is not refused outright: whether it stands in for an ascribed identity depends on the door. Instead, validation fails until the author answers it in `answers[]` — `{criterion, code, text}`, at least 12 characters — and the answer is signed and published with the rule. Each warning says whether it is `answerable`: `NO_ADDRESS` and `INCOMPLETE` are not — they are answered by completing the rule.

| Code | Raised for |
|---|---|
| `SINGLE_ISSUER` | a criterion that accepts one issuer only — the one school, employer or neighbourhood body |
| `RESIDENCE_PROXY` | address, postcode, district, neighbourhood, street, hometown |
| `NAME_PROXY` | family name, surname, given name, first or full name |
| `LANGUAGE_ORIGIN_PROXY` | mother tongue, native, first or home language |
| `AGE_PROXY` | a birth date or year — ask for an age predicate if age is what the purpose needs |
| `FAMILY_STATUS_PROXY` | marital status, spouse, children, dependants |
| `APPEARANCE_PROXY` | a photo, portrait, face, height or weight |
| `GRADE` | a grade or GPA |
| `NO_ADDRESS` | a 1.0.0 rule, with no address (§1.2) — not answerable |
| `INCOMPLETE` | a draft missing givens (§1.2) — not answerable |

*KS-Q1's `NATIONALITY_PROXY` is gone:* a person's nationality is now refused (§4.1). A door that needs a right to work asks for a right-to-work predicate, which says nothing of where anyone is from.

### 4.3 How the vocabulary reads

By whole tokens, after splitting camelCase, snake_case and kebab-case: `placeOfBirth`, `place_of_birth` and `place-of-birth` all read *place of birth*, while *original*, *insect*, *sextant* and *orientation week* match nothing.
- **Refusals** read what a criterion asks for — its id, claim ids and paths, types, pinned values and own-word field names — and also its label, its own-word statement and the reasons' text: a *caste certificate* label asks for caste.
- **Proxy warnings** read only what a criterion actually reads, never its plain words, so *"a face-to-face review at your address"* asks nothing.
- Neither reads purposes, `anotherWay` or the address's givens, which explain.
- A reason's text is refused if its words would be refused **for any subject the rule's criteria name**: a product rule's reason may speak of the goods' origin, and the same words are refused once a criterion is about a person.
- A phone number is a run of at least ten digits written as one, never a date, a time or an amount.

**It knows its subject (KS-Q1b).** d85(b) rule 1 — *judged by what you can show, never by who you are* — binds when the subject is a person, **or an organisation's people**:

| Refused, or warned | person | organisation | product | place |
|---|---|---|---|---|
| ascribed identity — caste, sect, descent, birth, ethnicity, gender, and nationality | refused | refused, **except jurisdiction** — nationality, citizenship, origin, country of origin: where it is registered | allowed | refused — it would describe the people who live there — except origin |
| art. 9, identity kinds — race, religion, political opinion, trade-union membership, sex life or orientation | refused | refused | allowed — a halal or kosher mark is a product's | refused |
| art. 9, data kinds — health, medical, genetic, biometric, disability | refused | refused **only beside a people word** | allowed — a medical device | allowed — a health facility |
| scores, ranks, ratings | refused (rule 3) | allowed — institutions may be compared (rule 3) | allowed | allowed |
| proxy warnings | warned | **only beside a people word** | none | none — **a place's location is allowed** |

- **An organisation's people.** A jurisdiction word, a data kind or a proxy next to one of the organisation's people — staff, employees, workers, members, owners, founders, directors, board, workforce, personnel, partners, shareholders — is about people again: `ownerGender`, `ownersNationality`, `staffHealth` and `womenOwned` are refused. For a place, its residents, inhabitants, population and households are its people.
- **For every subject:** `ASKS_FOR_A_REFUSAL` and `PROVES_ABSENCE` (node rule 10; d85(b) rule 6), `PERSON_IDENTITY`, and the FEEL and DCQL checks.
- **Tested both ways** (`test/subject.test.ts`): a product's origin is allowed and a person's refused; a place's district is allowed and a person's warned; an organisation's nationality is allowed and its owners' gender refused.

**What this does not do.** A vocabulary catches the named and the obvious. A rule that hides an ascribed identity behind a neutral word, or behind a value no list names, passes it — and a rule that declares a person's criterion `product` passes the person's table. P5's one-page look before a new kind of door, and the trust lists' consequence for breaking the floor (P4.7), are the rest of the defence.

## 5. Private rules

A private rule publishes everything but its thresholds: its queries, conditions, reasons and dates are public, so anyone can see what it reads (d84(c)). Each threshold is published as a commitment:

```
sealed = SHA-256( JCS({name, value, salt}) )
```

The desk holds the openings, `{name: {value, salt}}`. `route` opens them against the commitments; **an opening that is missing or does not match sends the packet to a person**. The thresholds cannot be changed silently: the rule's hash covers the commitments. On the person's side, a row whose condition reads a sealed threshold shows as **sealed** (§7) — the rule reads these receipts, and the desk checks the threshold.

## 6. Signed form, request, packet

- **Signed:** a DSSE envelope, payloadType `application/vnd.kash.rule+json`, payload = JCS of the body, signed by the author's own key (`signRule`). `readRule` verifies it offline from the author's self-certifying DID — the trust lists' shape (d62(d)5), mirrorable by any host. **The rule's hash** is SHA-256 hex of the signed payload bytes; predicates and decisions cite it.
- **The request — signed since v5.4 (TM-29r, ADR-0046)** (`signRuleRequest`): an OpenID4VP 1.0 authorization request by value, `{client_id, request}`, handed over as an object, as JSON, or as a link's query. `request` is a request object (a compact JWS, JAR §5.1) whose header is `typ: oauth-authz-req+jwt`, `alg` from the key (`EdDSA` or `ES256`, never the caller's choice), and `kid` the `did:key`'s one verification method (`did:key:z…#z…`). Its claims:
  - `client_id` — `decentralized_identifier:` and the `did:key` of the rule's author's key, or of **the anchor's whose adoption it carries** ([adoption.md](adoption.md)); the same string outside the request object and inside it (JAR §5 and §6.3; OpenID4VP §5.10.1 says the same of a request fetched by reference). The full identifier is the audience every presentation binds (§14.8);
  - `aud` `https://self-issued.me/v2` (§5.8), `iat`, and `exp` when the door sets one;
  - `response_type` `vp_token`, `response_mode` `direct_post`, and `response_uri`, now covered by the signature;
  - a fresh `nonce` (at least 16 URL-safe characters) and `state`;
  - `dcql_query`, and `client_metadata.vp_formats_supported` naming each format the query names (§5.9.3);
  - `kash_rule` (the envelope, by value) and `kash_rule_sha256` — extension parameters, as `kash_ask` is;
  - at an anchor's door, `kash_adoption` (the adoption's envelope) and `kash_adoption_sha256`.

  No `iss`, no `sub`, and never `request` or `request_uri` inside (JAR §4). Only the rule's author's key, or the anchor's, may sign it (`RULE_SIGNER`). **The unsigned form** (`ruleRequest`) carries the same request fields with the bare DID as `client_id`, and no `aud`, `iat`, `exp` or `client_metadata`. The engine's desk and Indusland's doors send it until their own blocks; wallet `0.2.0-alpha.0` will refuse it.

  The person's side (`openRuleRequest`, the wallet's `doors.open`) reads a signed request only from its request object. Before reading anything in it, it refuses: a `request_uri` (a request by reference is not read; the founder's, ADR-0046 §7); an outer `client_id` not identical to the inner one; a `typ` that is not `oauth-authz-req+jwt`; a header naming a critical extension (`crit`: none is understood, RFC 7515 §4.1.11); a `request` or `request_uri` inside; a client identifier not under `decentralized_identifier:`, or whose DID is not a `did:key` (a `did:web` door is refused with nothing fetched; the founder's, §7); a `kid` that is not the DID's one key; a signature that does not hold under the key the DID itself declares, derived on the device with nothing asked of anyone (d28); an `aud` that is not the self-issued one; a passed `exp`; and an `iat`, or an `nbf` (RFC 7519 §4.1.5), more than five minutes ahead of the clock. Then, for a signed request and for an unsigned one (which may not name its door under the prefix), it refuses a request carrying `transaction_data` (none is supported, so OpenID4VP §5 and §8.4 require it), or a `redirect_uri` beside its `response_uri` (§8.2), and a request whose rule does not verify or validate, whose digest differs, that does not come from the rule's author (or, with an adoption, from its anchor) — for a signed request, whose signing key is not that key — whose adoption does not verify, validate or stand in force, whose query is not exactly `ruleToDcql(rule)`, whose rule is a draft, or whose rule is not in force. It returns `signed`: the request object and the DID, or `null` for an unsigned request.
- **The packet** (`buildPacket`): one `vp_token` keyed by query id (§8.1).
  - **SD-JWT** receipts and predicates: a copy shown to this viewer or to no one, disclosing only the claims of the option sent, with a KB-JWT over this viewer's `aud` and `nonce`.
  - **The own word:** §2.2.
  - **`kash-artifact`:** `{artifact, kb}`, where `kb` is a compact JWS (`typ: kash-artifact-kb+jwt`) over `{aud, nonce, iat, artifact_sha256}` — the record id, attest's `recordIdOf` — signed by the record's holder as the query names it: the one verified countersigner (`holder: "countersigner"`), the key at `holder_path`, or else, for a countersign bundle, its requester. **`artifactHolderOf(query, view, artifact)` is the one reading**: the desk checks the binding with it, the wallet finds its key with it, and a desk issues its decision receipt to it.
  - **Every envelope in a packet or a request is in the bare form** (2026-12-24, KS-A1b; [attestation](attestation/README.md) §2.3): an artifact's, a mandate's, a witness's checkpoint, the rule's and the adoption's. A member DSSE does not define is ignored where one is read, and never reaches a door or leaves one.
  - **A receipt is sent once**, even when several criteria read it; the desk matches every receipt against every criterion's queries.
  - **One copy is never shown twice in a packet** (`COPY_TWICE`).
- **What a `kash-artifact` entry does not protect:** a countersigned record cannot be re-keyed per viewer, so two viewers who see the same one can tell it is the same holder's (d62(d)3, until the tier-two circuit exists). An organisation signs as itself (d62(d)2), so for an agency nothing is lost. For a person, the wallet sends one only on their choice, and only with a key it holds; its guarded send refuses any other relationship's identifier. **With `holder: "countersigner"`,** the key the door sees is the person's key for that one host: the door learns it, can recognise the same host relationship if it is shown again, and issues its decision to it. The wallet lists the row under `links` before the person sends.
- **2026-11-23 (RW-15) — the copy beside the old form.** A countersigned record already in use has a per-verifier copy under the attestation's `vct` ([attestation](attestation/README.md) §2.4a). A door that needs only the issuer's word — a host's book saying a booking was delivered and accepted — reads the copy as any `dc+sd-jwt` query with `vct_values` naming it and its outcome pinned to `accepted` (node rule 10); two doors' copies share nothing to join on, and the guest's key for the host never travels. A door that needs the other side's acceptance reads the record of truth through `kash-artifact`, as before. **A rule that reads a record's own dates reads the old form:** the booking review fixture's writing window is `meta.window.end`, which a copy does not carry — a copy shows the day it was issued and, disclosed, the exact time of acceptance — so the fixture is unchanged (`test/copies.test.ts`).

## 7. The checklist — the person's side first

`checklist(rule, held, {asOf, trustLists, statusLists, ownWord, adoption?})` returns one row per criterion — under an anchor's adoption, against the anchor's values. A row is:

| State | Meaning |
|---|---|
| **answered** | the condition holds over these receipts, or a fresh predicate answers it |
| **missing** | it does not, and the row names the issuers, lists, or *any issuer of that kind* the rule accepts |
| **own-word** | the person states it; `holds` says whether what they stated meets the rule (null until stated) |
| **sealed** | a private rule's row whose threshold only the desk can read; the row lists the receipts the rule reads |

**A row carries no number of any kind** — no count, no share, no progress — and a test walks every output to keep it so.

**What counts.** A receipt counts only if:
- it verifies offline;
- it is unexpired at `asOf` (d27.5);
- it is not revoked or suspended on a status list the caller carries;
- it matches its query: format, type, issuers and `values`.

**One booking is one receipt** (2026-12-24, KS-A1e). A person may hold several copies of one record, made so that nobody can tell they are of one. So a yes never rests on two receipts that may be one record, for the checklist and for the desk alike (one evaluator reads both):
- **Two SD-JWT receipts of one type may be one record,** unless the rule reads both record ids and they differ. An attestation's copy may be the countersigned record beside it, unless the rule reads the copy's record id and it is another's. Two receipts of two types are two, even where an issuer gave one record under both.
- **Where a condition holds only over receipts that may be one,** it is read again over those the rule tells apart, and over each of the others alone. If no such reading holds, the criterion is not met. Nothing that was not met is read again. The readings have a bound, past which the condition is unread and a person decides.
- **What an honest person can meet:** two different bookings under a rule that counts and reads no record id are *not yet*, and the checklist's note says why: *some of these receipts are, or may be, one record shown more than once, so they count as one*. The rule's author mends it by reading the record id.

**Conformance cases:** [`tck/rule@1/cases.json`](tck/rule@1/cases.json), 13 signed rules, of which a reader must take 6 and refuse 7, and 12 sets of receipts with what they answer under those it takes. `make-cases.mjs`, beside them, wrote each once with Node's built-ins and none of our packages, and threw its keys away.

**A stopped work record never counts** (d43 §4.6). Only `true` is met: FEEL's null (`sum([])`, a claim that did not read as its type) is not met. Only a condition the step budget stopped is unread.

**Minimal by default (d27.2).** The receipts a row rests on start as every counting receipt; each is dropped, in record-id order, while the condition still holds without it. The result is irreducible and deterministic, and the person may add the rest.

## 8. The desk's check

`checkPacket({rule, request, vp_token, ctx, asOf, freshness?})` verifies each presentation once:
- the signatures — an SD-JWT's under the key `iss` names, never one a header names (`KID_NOT_ISSUER`; AU-3, A7-01);
- the key binding, audience and nonce — and the binding's age: further than `freshness.maxKbAgeSec` (ten minutes by default) from `asOf`, or with no time, it does not count (AU-3, A7-08; the nonce stays single-use by the desk's own hand);
- the issuers, against the query and the pinned trust lists;
- expiry and status;
- for an own word, that it is self-issued;
- for an artifact, its binding.

**2026-11-18 (KS-Q4):** a receipt whose status is `superseded` or `withdrawn` counts for nothing, as `revoked` and `suspended` already did, and an expired one never counts. `ctx.maxStatusAgeSec` makes a status list older than the desk accepts decide nothing. Issuers are read through attest's listing, so a suspended or removed issuer is not listed. The audience and nonce are required by attest's types as well as by the desk.

**2026-11-19 (RW-14):** node rule 10 reaches the attestation ([attestation](attestation/README.md) §1.5). A query for one — `vct_values` naming `https://kashscript.com/vct/attestation/1`, or `dst_values` naming `application/vnd.kash.attestation+json` — pins its outcome to exactly `["accepted"]`: `["attestation","outcome"]` on a copy, `["outcome"]` on a record of truth. Otherwise the rule is refused (`ASKS_FOR_A_REFUSAL`): a not yet, a finding or a contest is never something a door asks to see against someone (P4.2, d43). No rule changes shape; `test/attestation-rule.test.ts`. predicate `0.3.0-alpha.4`, **not published.**

It then matches each receipt against every criterion's queries. **What does not check is never counted, and never held against anyone:** it is listed in `problems`, and the criterion it would have answered is simply missing. **One record counts once, whatever wraps it** (`ReceiptView.contentId`, attest's `contentIdOf`; AU-3, A7-03): a copy re-wrapped with an extra field or a junk signature entry, or shown bare and countersigned, is the same record. **One token has one text** (2026-12-24, KS-A1e): one written another way is a problem line and no second receipt ([presentation §3.2](presentation.md)), and what may be one record counts once (§7). **One item that does not read never stops the rest** (A7-04): it is a problem line, and every other presentation is judged. Then `route` ([decision.md](decision.md) §2).

**2026-12-10 (TM-29):** under a rule that declares `about` (§1.3), the check also derives what the packet says the decision is about — `PacketCheck.about`: `none` · `resolved` (with the one record) · `missing` · `conflict`. The derivation reads only verified evidence of the rule's criterion, holds every id to the publisher-equals-issuer test, and never picks among candidates. `route` carries it (`about`, `aboutState`) and answers `not-yet` when nothing resolved (Option R2).

## 9. Fixtures — `@kashscript/predicate/fixtures`

Practice rules every door, desk and engine may test against. All are `practice: true`; every threshold not drawn from a cited source is SAMPLE.

| Fixture | Criteria | Outcome |
|---|---|---|
| **Hiring** (`hiringRule`, `privateHiringRule`) | three client-countersigned projects in 24 months, or Oreoasis's predicate · React in one of them · English at B2 or above from a listed assessor · available within four weeks, on the applicant's word | a paid trial project; automatic yes |
| **Internship credit** (`internshipRule`) | the weeks approved by the site supervisor, the hours, and the final review, from the campus's record · the course code, on the student's word. HEC's notice of 2025-09-25 is cited in `basis`; SAMPLE thresholds; never attendance (d74(d)) | the course's credit hours (a SAMPLE code); automatic yes |
| **CPD cycle** (`cpdRule`) | hours over the cycle, from listed providers · structured hours · the member's declaration. **SAMPLE figures** — ICAP's are not in this repository; KS-Q3 writes the real rule | confirmation of the cycle; automatic yes |
| **Income** (`incomeRule`) | at least a SAMPLE amount each month for six months, or Duedale's predicate · from at least two payers | a loan offer — **it binds, so a person decides**; an automatic *not yet* is allowed (d85(e)) |
| **Product origin** (`productOriginRule`, KS-Q1b) | the goods' country of origin, from a listed chamber — subject `product` | the preferential rate; automatic yes. SAMPLE scheme |
| **Booking review** (`bookingReviewRule`, KS-Q11) | a delivered booking the guest accepted — OA-V1's `booking.delivered/1`, a work record any host's book signs — within a writing window; the query names `holder: "countersigner"` | the right to write one review; automatic yes. SAMPLE window; division 55 (I) · movement · institution · leisure |
| **Booking review, of one listing** (`bookingReviewAboutRule`, TM-29) | the same door as `kash.rule@1.5.0` writes it: the query also reads `meta.listing`, and `about` names that path, so the decision says which listing the review right is for | the right to write one review of that listing; automatic yes. Vector: `test/vectors/booking-review-about-rule-1.5.0.json`, byte for byte |

**KS-Q1b's addresses and bounds** (every bound SAMPLE):

| Fixture | Sector | Family · authority · journey | Bounds |
|---|---|---|---|
| hiring | 62 (K) | work · institution · earn-and-spend | `minProjects` 2–5 · `window` P12M–P36M · `startWithin` P7D–P56D |
| internship | 85 (Q) | knowledge · law (HEC) · learn | `minWeeks` 6–12 (the page's) · `minHours` 80–240; `course` fixed |
| CPD | 69 (N) | work · institution · learn | `minHours` 100–150 · `minStructured` 40–80 · `cycle` allowed `P3Y` |
| income | 64 (L) | work · institution · earn-and-spend | `minMonthly` 500–5000 · `minPayers` 1–3 |
| product origin | 13 (C) | work · law · earn-and-spend | `origin` allowed PK, LK, PH |

Each of the four has one adoption, with local values (`hiringAdoption` and the rest; `ADOPTED_VALUES`), and a test shows the local value decides. **The 1.0.0 rules are kept:** `test/vectors/*-rule-1.0.0.json` are KS-Q1's bodies byte for byte, and a test proves each still validates and that each fixture, with what 1.1.0 added taken away, is exactly its vector.

`plantedViolations(parties)` holds one rule for each refusal in §4.1, each naming its code — KS-Q1b adds a person's nationality and country of origin, an incomplete rule that is not a draft, a criterion with no subject, a bad sector and a value outside its bounds. `plantedAdoptions` and `fixedParameterAdoption` hold the adoptions validation refuses ([adoption.md](adoption.md)). `answeredProxyRule` shows a proxy answered in writing. Practice types live under `practice.invalid`; `registerPracticeTypes()` registers them at runtime, so a practice trust list may name them, and never in attest's own registry.

## 10. Changelog

| Version | Date | |
|---|---|---|
| **v1** | 2026-10-28 | KS-Q1. The rule, its validation, the checklist, the packet and the desk's check. `@kashscript/lexicons` `0.2.0-alpha.0`, `@kashscript/predicate` `0.1.0-alpha.0`, attest `0.2.0-alpha.7` (three registry rows), wallet `0.1.0-alpha.4` (`doors`) — **published under `alpha`, 2026-10-28**. |
| **v2** | 2026-10-29 | KS-Q1b (d85(l)). `kash.rule@1.1.0`: the address (ISIC Rev 5, the anchor family, the authority, the journey, the seven givens), drafts, parameter bounds, each criterion's subject; a vocabulary that knows its subject — a person's nationality is now refused; adoption ([adoption.md](adoption.md)). 1.0.0 rules still validate. predicate `0.2.0-alpha.0`, lexicons `0.3.0-alpha.0`, attest `0.2.0-alpha.8` (one registry row), wallet `0.1.0-alpha.5` — **published under `alpha`, 2026-10-28 (21:19 UTC)**. |
| **v5.6** | 2026-12-24 | KS-A1e (ADR-0050's note of that date), no format change and no new code. §2.1: two SD-JWT queries of one type in one criterion each read the record id (`COUNTS_COPIES`), and on an attestation's copy that is the claim `["record"]`. §7: a yes never rests on two receipts that may be one record, which reaches two criteria of one type and a record beside its own copy; `ReceiptView` gains `recordHash` and `CriterionResult` gains `mayBeOne`, both optional. A door's signed request, a record's binding and a seat's signature are read in one spelling (`RULE_REQUEST`, a problem line, `SEAT_SIGNATURE`).<br>• 25 conformance cases, `tck/rule@1`.<br>**A rule signed before this that counts across two queries of one type without the record id no longer reads.** None of ours is one. predicate `0.3.0-alpha.14`, **not published.** |
| **v5.5** | 2026-12-24 | KS-A1b (ADR-0050's note of that date), no format change. §6: a member DSSE does not define is ignored in every envelope here and goes no further. A packet carries its artifact, its mandate and its witness's signed head without one, and binds the artifact without one; `readRule`, `readAdoption` and `openRuleRequest` hand back what they read without one. A packet an earlier predicate made over such an artifact no longer matches its own binding. From KS-A1's fresh read, never published: a credential attest refuses as expired is read as an expired receipt only where its end is read here too and has passed, so one whose fractional `exp` has passed counts for nothing. **KS-A1c, the same day** (ADR-0050's note of that name)**:** an artifact nested past the 64 levels attest reads has no record id, so it is no receipt here, and a packet's line for it is *not a receipt this version reads*. An SD-JWT past them does not count, and says why. **KS-A1d, the same day** (ADR-0050's note of that name)**:** `checkPacket` ends in a check whatever a packet holds. A `vp_token` that is a text and no JSON is *not an object*. A mandate beside a record, in an envelope that does not read, is said to be one that does not read, and the record is still judged. A date moved by a duration too long for any date is null in a condition, as any other date out of range is. predicate `0.3.0-alpha.14`, with attest `0.3.0-alpha.12`, **not published.** |
| **v5.4** | 2026-12-22 | TM-29r (ADR-0046). §6: a door signs its request, as an OpenID4VP 1.0 request object by value under `decentralized_identifier:` with the door's `did:key` (`typ` `oauth-authz-req+jwt`, `aud` self-issued), the rule and its adoption still parameters inside it, signed only by the rule's author's key or the anchor's (`signRuleRequest`). `openRuleRequest` derives the key on the device, checks the signature, reads only the signed claims, holds the signing key to the author's or the anchor's, and returns `signed`. An unsigned request reads as before and may not use the prefix. A request by reference and every DID method but `did:key` are refused (the founder's, ADR-0046 §7). No format change: `kash.rule@1.5.0` as in v5. predicate `0.3.0-alpha.13` (`signRuleRequest`, `SignedRuleRequest`, `RuleRequestClaims`, `RequestSignature`, `REQUEST_OBJECT_TYP`, `SELF_ISSUED_AUDIENCE`, `DID_CLIENT_PREFIX`). **Not published.** **TM-29r's fresh read, the same day, inside the same version:** `openRuleRequest` also refuses a `crit` header, an `nbf` ahead of the clock, `transaction_data` and a `redirect_uri` beside the `response_uri`; the identical `client_id` is cited to JAR §5 and §6.3. |
| **v5.3** | 2026-12-12 | TM-29h (ADR-0042's dated note; the founder's rulings at his delegation). §1.3: only a yes or a partial carries `about`, in the asking door's copy alone; a record names a record only for a publisher listed for its type on a list the desk pinned; a mandate's `kinds` read against the record's own kind; a desk may require a witness; a derivation is signed beside only under its own rule, with a fresh holder key. Built, not published; versions not raised again. |
| **v5.2** | 2026-12-12 | TM-29g (ADR-0042's dated note). §1.3 says who may stand for a record's publisher, and when: a mandated key only in force at the desk's time and the record's (a witness's where it carries one), every scope bound read, the principal's current list carried; an own word only from a signer listed for own words on a list the desk pinned (the founder's ruling); only `checkPacket`'s own derivation signed beside. Built, not published; versions not raised again. |
| **v5.1** | 2026-12-10 | TM-29f (ADR-0042's dated note). §1.3 says what the record proves (the derivation is a conforming engine's property), and the closures of the fresh read's findings 1–4 and 8–10. Built, not published; versions not raised again. |
| **v5** | 2026-12-10 | TM-29 (ADR-0042). `kash.rule@1.5.0`: a rule may declare what its decisions are about — `{kind, criterion, path}`, `listing` the one kind (§1.3). Validation holds it derivable (`ABOUT_INVALID`); `checkPacket` derives the record from verified evidence, publisher equals issuer, one or none (`PacketCheck.about`); `route` answers not-yet when nothing resolved (Option R2) and carries the resolved record; the decision names it in the copy's visible head (`kash.decision@1.3.0`, [decision.md](decision.md)), and `validateDecision` refuses any other (`ABOUT_MISMATCH`). Every rule without `about` validates, signs and hashes as before; 1.0.0 to 1.4.0 keep their frozen shapes, held by test. attest unchanged — zero registry rows. lexicons `0.10.0-alpha.0`, predicate `0.3.0-alpha.12` — **built, not published** (the founder publishes under `alpha`). |
| **v4** | 2026-11-28 | PD-3 (d101(e)). `kash.rule@1.4.0`: the `spaces` given may name INDORANIA.md §14.1's twelve kinds of what a place is for. The eight kinds of setting of 1.1.0 to 1.3.0 are still accepted, and a rule that names them validates as it did: no warning, and the same hash. A rule names one list or the other, never both (the shape refuses a mix), and nothing translates the eight; that a new rule names the twelve is a convention the format does not check (§1.1a). The evaluator is unchanged; validation reads the 1.4.0 shape, so a wrong or mixed list is refused at `spaces.kinds` and no longer at the item. The 1.3.0 between v3.3 and this version is RW-19 B's (the author under a standard DID method; ADR-0035). predicate `0.3.0-alpha.8` and lexicons `0.9.0-alpha.0`, published 2026-11-29 under `alpha` `[v 12-05, registry]`. |
| **v3.3** | 2026-11-23 | RW-15. A door reads a receipt's copy (`dc+sd-jwt`, the attestation's `vct`) beside the old `kash-artifact` form; a rule that reads a record's own dates reads the old form; `issueDecision` pads a decision copy's `_sd` to eight. No rule changes shape. predicate `0.3.0-alpha.5`, published 2026-11-23 under `alpha` `[v 12-05, registry]`. |
| **v3.2** | 2026-11-19 | RW-14. Node rule 10 reaches the attestation: a query for one pins its outcome to `accepted`. No rule changes shape. predicate `0.3.0-alpha.4`, **never published:** its changes went out in `0.3.0-alpha.5` `[v 12-05, registry]`. |
| **v3.1** | 2026-11-18 | KS-Q4. The desk's check counts nothing superseded, withdrawn or expired, takes `maxStatusAgeSec`, and reads standing through attest; no rule changes. predicate `0.3.0-alpha.3`, published 2026-11-18 under `alpha` `[v 12-05, registry]`. 211 tests green. |
| **v3** | 2026-11-08 | KS-Q11. `kash.rule@1.2.0`: `meta.holder: "countersigner"` on a `kash-artifact` query — the one key whose acceptance in the bundle verifies is the holder (§2.1); `ReceiptView.countersigners`; `artifactHolderOf` exported as the one reading for the desk, the wallet and the decision; three new `DCQL_MALFORMED` checks; the booking review fixture. 1.1.0 and 1.0.0 rules still validate and bind as before. predicate `0.3.0-alpha.0`, lexicons `0.4.0-alpha.0`, wallet `0.1.0-alpha.6`; attest unchanged — **built, not published** (the founder publishes under `alpha`). |
