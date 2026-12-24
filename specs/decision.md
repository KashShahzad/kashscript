# The decision receipt, and the routing

**`specs/decision.md` — v4 · 2026-12-10 · TM-29 · `kash.decision@1.3.0` (1.2.0 and 1.1.0 still read) (`@kashscript/predicate/decision`, its home since KS-Q1b), built and checked by `@kashscript/predicate` (Apache-2.0).**
Decisions: ECOSYSTEM d27, d41, d43, d49, d59, d62(d)2–3, d84 (a; f: P3, P4), d85 (d, e, l) · companions: [rule.md](rule.md) · [adoption.md](adoption.md) · schema: [`schemas/decision.schema.json`](schemas/decision.schema.json), generated from predicate · [ADR-0021](../docs/adr/0021-rule-and-decision.md), [ADR-0042](../docs/adr/0042-a-decision-names-the-record-it-is-about.md).

> **What exists, and what does not.** v1 was built with tests and **published under `alpha` on 2026-10-28** (`@kashscript/predicate` `0.1.0-alpha.0`) `[v 10-28, npm view]`. v2 (KS-Q1b) was **published under `alpha` on 2026-10-28 (21:19 UTC)** (`@kashscript/predicate` `0.2.0-alpha.0`) `[v 10-29, npm view]`. No desk has decided anything for a person. IN-Q2 builds the Decision Desk on this; OA-Q3 records the first decision.

## 1. The receipt

**Every decision is itself a receipt the person keeps, naming the rule's version and its reasons** (d84(a); node rule 11). One door's output is the next door's input.

| Field | Meaning |
|---|---|
| `rule` | `{id, version, hash}` — the exact rule it was made under |
| `adoption` | **1.1.0** — `{id, hash}`: the anchor's adoption the door decided under ([adoption.md](adoption.md)). Absent at the rule author's own door; a 1.0.0 decision is a 1.1.0 decision without one |
| `about` | **1.3.0** (TM-29) — `{id, hash?}`: the one public record this decision is about, under a rule that declares `about` ([rule.md](rule.md) §1.3). The id is `<publisher DID>/<kind>/<slug>` (`listing` the one kind; `kash.listing@1.1.0`'s publisher grammar), **derived from the packet's verified evidence and never typed by the desk**; `hash` only under a rule version that derives one, which none does yet. A 1.2.0 decision is a 1.3.0 decision without one |
| `outcome` | `yes` · `not-yet` · `no` · `partial` |
| `reasons[]` | codes from the rule's own list, whose outcome matches. At least one |
| `rows` | `{fired, missing}` — the criteria met, and the criteria not |
| `reliedOn[]` | **SHA-256 hex of each receipt relied on — never its content.** An SD-JWT: its issuer-signed JWT. An artifact: its record id. Anything but 64 hex characters is refused |
| `decidedBy` | `{kind: "standing", standing: "standing:<decider>"}` for an automatic outcome — the decider is the rule's author, or **the anchor** under an adoption (d85(d)) — or `{kind: "person", role, seat, signature}`: the deciding seat's own key and its detached JWS (`typ: kash-decision-seat+jwt`) over the body's JCS, signature left out. The receipt names a role, never the person; the seat's key makes the decision accountable |
| `automatic` | `true` or `false` |
| `refusal` | for `no` and `partial` only: `{unmet: [criteria], receiptsRead: true}` |
| `decidedAt`, `contestUntil` | the contest window: at least the rule's |
| `practice` | — |

**The shape is closed.** It has no field for a score, a receipt's content or a person's identity, and any field it does not name is refused.

**2026-11-19 (RW-14, `kash.decision@1.2.0`):** a **person's** `decidedBy` may carry `mandate: {id, hash}`, the mandate the seat signed under (d91(a): *every signature that is not the principal's own cites its mandate*). `id` is `<principal DID>/mandate/<slug>`; `hash` is the SHA-256 of the mandate envelope's signed bytes (`kash.mandate@1.0.0`, [attestation](attestation/README.md) §1.4). The seat signs the citation with the body; without one, the seat signs exactly 1.1.0's bytes. `validateDecision(body, rule, adoption?, {mandate?})` refuses a citation not under the deciding organisation (`MANDATE_MISMATCH`). **With the mandate envelope presented, it checks it whole** — the organisation's, signed by it, to this seat, a seat's (never an agent's or a desk's, d91(f)), covering this outcome, in force at `decidedAt` — and refuses any miss as `MANDATE_MISMATCH`, one that is none or whose envelope does not read among them (KS-A1d, 2026-12-24); **without it, the result's `notChecked` says the mandate was not read**. `decidePerson` takes `seat.mandate`. **A standing decision cites no mandate:** its copy is signed by the deciding organisation's own key, so nothing signs under one there. Every 1.1.0 body is a 1.2.0 body, and `kash.decision@1.1.0` stays frozen and refuses the field; a reader on predicate `0.3.0-alpha.3` refuses a decision that carries one. The decision is one of the six types of [the attestation algebra](attestation/README.md) §1.6: an attestation against a rule's version.

**2026-12-10 (TM-29, `kash.decision@1.3.0`; ADR-0042):** a decision may name the one public record it is about. The rule declares where the id sits in the evidence (`kash.rule@1.5.0`'s `about`); `checkPacket` derives it — of the declared kind, its signer its publisher, exactly one or none ([rule.md](rule.md) §1.3, §8); `route` carries it, and answers an automatic `not-yet` when nothing resolved (Option R2 — never a yes, and a refusal stays a person's). The decision's `about` is the route's copy: `decisionFromRoute` writes it, `decidePerson` takes it only as the route resolved it, and `validateDecision(body, rule, adoption?, {about?})` refuses any other (`ABOUT_MISMATCH`) — a forged or swapped id, an invented hash, a yes or partial without one, any `about` under a rule that declares none, or any under a packet that resolved none; **without the packet's derivation in hand, the structural checks run and `notChecked` says the rest was not read.** It sits in the copy's **visible head**, beside the rule and the outcome, so no presentation strips it, and `readDecision` never lets a disclosure shadow a head key. What the reviewed party learns is the decision's own face: *a review right was granted for this listing* — never the evidence, the person, or any count. Every 1.1.0 and 1.2.0 body reads as before, byte for byte, held by test; both stay frozen and refuse the field.

**Reading a copy (TM-29f, 2026-12-10).** `readDecision(copy, {nowSec, rule, adoption?, presentedTo?})` reads `ok` only when the signature checks, the head is in its closed shape (`rule`, `adoption`, `about`, `outcome`, `automatic`, `practice` — nothing else, and no selective-disclosure digest anywhere inside it), and the copy is bound to the rule it names: the head names that rule and adoption exactly, and the issuer is the deciding organisation — the anchor, or the rule's author — under any spelling of its key. Without `rule` the copy is read for what it shows and `ok` is false, because a head naming a rule is something any key can sign. A copy's `iat` and `exp` are both days.

**What the record proves, and what it does not (TM-29f, 2026-12-10).** That a decision's `about` is the record the packet's verified evidence named is **a property of a conforming engine, not of the record**: `checkPacket` derives it, `issueDecision` signs one only beside that derivation (`packetAbout`) and `decidePerson` copies it from there alone, so a conforming engine never signs a typed one. The decision itself proves only that **the deciding organisation signed that this decision is about that record** — `reliedOn` holds hashes, so no verifier holding the copy can derive the record again from it. A verifier who needs more than the deciding organisation's word reads the evidence the person chooses to show it, never the decision alone; an organisation that signs an `about` its evidence did not name answers for that signature as for any other (d91: the party who signs answers for it). **Since TM-29g (2026-12-12),** the derivation must be the one `checkPacket` made: it is branded and frozen, and `issueDecision` and `decidePerson` refuse an object with the same fields built by hand ([rule.md](rule.md) §1.3).

**It is never published.** It is the person's record. **Its home is `@kashscript/predicate` (KS-Q1b, d85(l)):** d59 makes `@kashscript/lexicons` the home of public, organisation-authored records, and a decision is a credential its person holds — so its shape lives with the package that issues and checks it, as attest owns the predicate credential's. It is built with the lexicons' schema DSL and never registered for publishing. lexicons `0.3.0-alpha.0` drops `KASH_DECISION_*` and `PERSONAL_LEXICONS`; muffler's guard (KS-N1) needs no exception for it, because no public lexicon names it. `specs/schemas/decision.schema.json` is generated from the newest version's lexicon — `KASH_DECISION_1_2_LEXICON` since RW-14 — and predicate's `test/schemas.test.ts` keeps it in step; the 1.1.0 file it replaced is in git history, and `KASH_DECISION_BODY_SCHEMA` keeps 1.1.0's shape.

## 2. The routing — `route(rule, packetCheck, {asOf, openings?, askedForPerson?, adoption?})`

For desks to reuse (P3). **It never returns a refusal** — its type is exactly three outcomes, and a test proves it.

The `packetCheck` it reads is `checkPacket`'s ([rule.md](rule.md) §8). Since AU-3 (A7-03, A7-08) that check counts one record once whatever wraps it (`ReceiptView.contentId`), and refuses a key binding further than `freshness.maxKbAgeSec` — ten minutes by default — from `asOf`, or with no time at all. The window bounds how long a captured packet stays valid; it is not the replay defence, which is the desk's own: each nonce issued once and accepted once.

| Situation | Route |
|---|---|
| every criterion met · the rule's author signed a standing yes (`automaticYes`) · the outcome only grants · it touches no sensitive data | **automatic-yes**, citing the rows that fired and the rule's first `yes` reason — the author's standing yes, or the adopting anchor's |
| a criterion not met, every row read | **not-yet**, with what is missing and who the rule accepts to supply it, and the rule's first `not-yet` reason — **on every rule, binding or not** (d85(e)) |
| the rule declares `about`, and the packet resolved no one record — missing, or a conflict (TM-29) | **not-yet** (Option R2): the about criterion reads as unmet — never an automatic yes, and never a refusal. The result carries `about` and `aboutState` |
| every criterion met, but the outcome binds, is sensitive, or the author kept the yes for a person | **to-a-person** |
| a row the step budget stopped; a private rule's openings missing or wrong; the person asked for a person | **to-a-person** |

**Every result carries the safeguards (P3):**
- `told` — `automatic` or `a person decides`;
- `mayAskForPerson: true`;
- the contest window;
- `reliedOn` — hashes only.

**Only fixed rules people wrote decide.** No model is anywhere in this path: a test reads every source file of the evaluator for a clock, randomness, a network or any import outside the kernel.

**An automatic *not yet* is allowed on every rule** (d85(e), settling KS-Q1's flag): a *not yet* refuses nothing. It always says what is missing and that the person may ask for a person. On the income rule, which binds, a month missing routes to an automatic not yet whose receipt validates, while an automatic yes on the same rule is still refused (`test/doors.test.ts`).

**Under an adoption** the thresholds are the rule's, with the anchor's adopted values over them. The adoption must be of this rule's exact version and hash, and in force at `asOf`. An issuer's predicate says a criterion is met under the rule's *own* values, so it does not answer a criterion whose threshold the anchor set; there the receipts are read.

## 3. Making the receipt

- **`decisionFromRoute(route, rule, {decidedAt})`** drafts the receipt for an automatic outcome — `standing:<author>`, or `standing:<anchor>` with `adoption` when the route ran under one — and throws for a route to a person.
- **`decidePerson({rule, adoption?, outcome, reasons, fired, missing, reliedOn, refusal?, seat, decidedAt})`** is a named person's decision, signed by their seat's key. **A refusal or a partial grant names the unmet criterion the decider chose and their confirmation that they read the receipts** (SCHUFA, CJEU 2023; P3: the desk never pre-fills a refusal).
- **`validateDecision(body, rule, adoption?)`** refuses:

| Code | When |
|---|---|
| `AUTOMATIC_REFUSAL` | an automatic `no` or `partial` — only a person refuses |
| `AUTOMATIC_YES_ON_BINDING` · `AUTOMATIC_YES_ON_SENSITIVE` · `AUTOMATIC_YES_NOT_STANDING` | an automatic yes the rule does not allow |
| `STANDING_MISMATCH` | automatic without `standing:<author>` (or `standing:<anchor>` under an adoption), or a standing that is not automatic |
| `ADOPTION_MISMATCH` | a decision naming an adoption it is not checked against, or one at an anchor's door that does not name that adoption exactly |
| `SEAT_SIGNATURE` | a person's decision whose seat signature does not check — any change to the body breaks it |
| `REFUSAL_UNEXPLAINED` | a refusal or partial grant naming no unmet criterion |
| `REASON_NOT_IN_RULE` | a reason the rule does not list, or one for another outcome |
| `RULE_MISMATCH` · `ROWS` · `NOT_YET_NAMES_NOTHING` · `CONTEST_WINDOW` | the wrong rule, version or hash; rows that are not the rule's; a not yet with nothing missing; a window shorter than the rule's |
| `ABOUT_MISMATCH` | **1.3.0 (TM-29):** an `about` that is not the packet's own — under a rule with none, over a packet that resolved none, other than the one resolved, with an invented hash, or a yes or partial without one. **TM-29h (7): any `about` on a no or a not-yet** — a refusal names no record (d49), whatever the packet resolved |
| `SHAPE` | anything outside the closed shape — content in `reliedOn`, a score, `receiptsRead: false`, an `about` id that is not a public record id of an allowed kind |

- **`issueDecision({body, rule, adoption?, issuer, holderPublicKey, iatUnix, expUnix, packetAbout?, forAskingDoor?})`** validates, then issues an SD-JWT VC, `vct https://kashscript.com/vct/decision/1`:
  - signed by the deciding organisation (d62(d)2) — the rule's author, or the anchor whose adoption the door ran;
  - `cnf` = the person's key for this desk, one copy per call; the wallet receives decisions in copies, like any receipt a door may read (d62(d)3). **TM-29h (5):** beside a packet's derivation, a fresh key made for the door the copy is shown at — a key the packet showed (any record's issuer, holder or countersigner) is refused, and so is a derivation checked under another rule;
  - **visible:** `decision.rule`, `decision.adoption` (when there is one), `decision.about` (when there is one, 1.3.0 — **TM-29h (6): in the copy for the door that asked, `forAskingDoor`, and in no other**; in another door's copy a person's `decidedBy` names the seat's role and key and withholds its signature, which covers the record), `decision.outcome`, `decision.automatic`;
  - **selectively disclosable:** `reasons`, `rows`, `reliedOn`, `decidedBy`, `decidedAt`, `contestUntil`, `refusal`.

  So the next door can read *"yes, under rule X version 3"* and nothing more.

  **2026-11-23 (RW-15):** the copy's `_sd` is padded to eight digests (`DECISION_SD_SLOTS`) whatever the outcome, so a refusal's one hidden claim more (`refusal`) does not show in the array's length ([attestation](attestation/README.md) §3 G1). A caller's own `decoys` still overrides it. predicate `0.3.0-alpha.5`, **not published.**
- **`readDecision(sdJwt, {nowSec, presentedTo?, rule?, adoption?})`** reads one offline: held, or as presented to a viewer. Bound to its rule, a head naming a record on a no or a not-yet reads not ok (TM-29h (7)).

## 4. What it does not do

- **It does not deliver the receipt.** The desk hands it over the holder contract's OID4VCI handoff (the wallet's practice desk does exactly this). IN-Q2 builds the delivery and the contest inbox.
- **It does not keep packets.** Retention is the desk's (IN-Q2: packets and run state deleted at the rule's term). The receipt's hashes let a regulator's export hold decisions and no receipt content.
- **A decision is not a predicate.** It says what one door decided, under one version of its rule. A later door that reads it reads exactly that — and may ask for it only as a yes (node rule 10).

## 5. Changelog

| Version | Date | |
|---|---|---|
| **v1** | 2026-10-28 | KS-Q1. The receipt, its validation, the routing, the seat's signature, SD-JWT VC issuance. **Published under `alpha`, 2026-10-28.** |
| **v4.3** | 2026-12-12 | TM-29h (ADR-0042's dated note; the founder's rulings at his delegation). A refusal names no record; only the asking door's copy names it (`forAskingDoor`); a copy beside a derivation binds a key the packet did not show, under the derivation's own rule. Built, not published; versions not raised again. |
| **v4.2** | 2026-12-12 | TM-29g (ADR-0042's dated note). `issueDecision` and `decidePerson` sign beside no derivation but one `checkPacket` made (branded, frozen). Built, not published; versions not raised again. |
| **v4.1** | 2026-12-10 | TM-29f (ADR-0042's dated note). What the record proves: the derivation is a conforming engine's property, the decision the deciding organisation's signed word; `issueDecision` takes the packet's derivation (`packetAbout`) and `decidePerson` takes nothing else. Built, not published; versions not raised again. |
| **v4** | 2026-12-10 | TM-29 (ADR-0042). `kash.decision@1.3.0`: a decision may name the one public record it is about — derived from the packet's verified evidence (`kash.rule@1.5.0`'s `about`, [rule.md](rule.md) §1.3), never typed; visible in the copy's head; `ABOUT_MISMATCH` refuses any other, and `readDecision` never lets a disclosure shadow a head key. 1.1.0 and 1.2.0 stay frozen, held to their hashes by test. predicate `0.3.0-alpha.12`, lexicons `0.10.0-alpha.0` — **built, not published.** |
| **v3.1** | 2026-11-23 | RW-15. `issueDecision` pads a copy's `_sd` to eight (`DECISION_SD_SLOTS`); the receipt's shape is unchanged. predicate `0.3.0-alpha.5`, **not published.** |
| **v3** | 2026-11-19 | RW-14. `kash.decision@1.2.0`: a person's `decidedBy` may cite the mandate its seat signed under, and the seat signs the citation; `validateDecision` checks a presented mandate whole and says when none was presented (`MANDATE_MISMATCH`, `notChecked`). `specs/schemas/decision.schema.json` now follows 1.2.0. predicate `0.3.0-alpha.4`, **not published.** |
| **v2** | 2026-10-29 | KS-Q1b. `kash.decision@1.1.0`: the optional `adoption`; an automatic outcome under an adoption is the anchor's standing decision, issued by the anchor (d85(d)); the shape moves from lexicons to predicate (d59); an automatic not yet on every rule (d85(e)). **Published under `alpha`, 2026-10-28 (21:19 UTC).** |
