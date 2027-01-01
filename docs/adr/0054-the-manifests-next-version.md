# ADR-0054: The manifest's next version is `module-manifest/3`, read beside `module-manifest/2`, and adds a month, a sum, two at once, a second reference and three smaller things

- **Status:** Accepted (the plan; adopted as recommended, by the block's own rule)
- **Date:** 2027-01-01 (OS-M1 (2/2), the kernel's half; `OREOASIS-SESSIONS-2026-11-22.md`; Claude Opus 5.6)
- **Decision drivers:**
  - **What an owner asks and no page can answer.** Oreoasis's page of an owner's forty questions says of four that the format cannot declare the answer (2, 21, 22, 36), and of three that the reader has to add up days (9, 13, 34).
  - **The floor.** No total by a person, and none by a counterparty that is a person. A total that can add and can narrow could say more of one seat than a count by day did.
  - **Signed manifests stand.** Ten manifests are in force in Oreoasis on today's format. Each must read, lint and sign as before, byte for byte.
  - **Few additions, each of them general.** A line that no question and no page needs is left out.

## Context

`specs/module-manifest.md` says in its opening that a new shape of the document takes a new format id, and that `module-manifest/2` is never given to another shape. A new member of a total is a new shape.

Oreoasis pins `@kashscript/module-manifest` 0.1.0-alpha.6. Its ten manifests were read for this plan, and so were the page of forty questions and its decision records 0055 to 0065, which hold what each run wished the format could say.

## Decision

### 1. The format's id moves

- **`module-manifest/3` is a second format, read beside the first.** A document says which it is in `format`, as today. The payload type, `words/1`, the hash and the signature do not change.
- **A `/2` document is read and linted exactly as before.** A new member in it is refused in the words used today: `"sum" is not in the format`. Nothing in this record changes a verdict on a `/2` document, and a test holds it over every manifest in force.
- **An older reader meets a `/3` document by refusing it whole:** `manifest: the format is module-manifest/2`. It never reads part of it. So a host takes the package's new version before it takes its first `/3` manifest.
- **A `/3` document may stand on `/2` ones, and a `/2` on `/3`.** Each is held to the rules of its own format.
- **One row joins the registry of format ids in `@kashscript/attest`.** Nothing looks that list up when it runs, so the row goes out with attest's next release and needs none of its own, as `book/1` did.

### 2. What is built

| What | How it is declared, in a `/3` document only | What needs it |
|---|---|---|
| **A month** | `month` in a total's `by`: the calendar month of the total's `time`, where the business is | 2, 9, 13, 21, 34, 36 |
| **A kind whose name has a hyphen** | a total's `by` and `keys` take any kind's name (`stock-item`) | 21 |
| **A sum** | `sum: { of }` for a quantity, `sum: { of, in }` for an amount and the field that holds its currency | 2, 21 |
| **Two groupings at once** | `together: [["room", "month"]]`: the pairs that may be read at once, one of the two always the month | 21, 36 |
| **A look-up by two references** | `also: [{ by, on }]` on a look-up: further references that must match as well | 22 |
| **A role's usual groups** | `usually: [<role>, …]` on a role | the page where a seat is invited, which today has them only as a sentence of words |
| **A choice from a list another service brings in** | `choose: { exchange, list }` on an input that is a label, and the shape `foreign-uuid` to hold what is chosen | a room's listing, which is typed today: 36 characters (Oreoasis's ADR-0064, line 1) |
| **A shape for a host's name** | the shape `host` | the studio's form *keep a system*, which today takes a telephone number as a host's name |

And one refusal with no new member: **in a `/3` cartridge, an offer made `to` a seat is by an act on the row's own kind.** A host hides whom a row waits on only where it can tell that the row is addressed, and it tells by exactly that (Oreoasis's `addressed.ts`). An offer by an act on another kind is not seen, and the page would show who has not signed. The core and its modules have such offers today, and a host holds them by code; a cartridge has no code.

### 3. What a total may not say

Each rule is a lint on every total of a `/3` document. A `/2` total keeps today's rules.

The question asked of each is: **in a house of two seats, does the answer say something of one of them?** Two things are held. Put each seat in the other's place in every row, and the answer does not change. And no line stands for what one seat owes, or for one seat's own time.

1. **Nothing it reads is a seat's.** Its `time`, `when`, `keys` and `sum` read no seat field, not even whether one is there, and no yes-or-no field whose name says whose it is or whether somebody signed (`samePerson`, `stoppedByYou`, `allSigned`).
2. **It never counts people's time.** A kind that is a shift, a swap, hours, leave or attendance, one that says who holds it, or one that an act about a person acts on, is not counted or summed.
3. **It never counts what waits on one seat.** A state from which the next act is a named seat's own (*given*, before *taken*) is not counted: in a house of two it names the other.
4. **No grouping is a person.** Not a kind whose name is a person's (`guest`, `customer`, `patient`, `tenant`), and not a kind with a seat field that is more than a signature (`holder`, `to`). **`client` is refused too.** A client may be one person, and the format has no way to say that it is not. No question needs it.
5. **Two at once are a month and one other, which is not a procedure and not a day.** A day at one place is usually one act, and so one seat's. A procedure is often one role's, and in a house of two one seat holds that role.
6. **A sum is of whole units of an item, or of an amount in its own currency.** Never of anything else, and never an average, a share or a rate: there is no member for one.

The words in rules 1, 2 and 4 are lists in English, as the floor's other lists are. They catch a plain name and not a disguised one.

### 4. What a host owes a sum

It is in the specification, because a declaration cannot hold it. A line is given for each unit and each currency, and two are never added or converted. An amount that is not decimal words, or a currency that is not three letters, leaves that total unanswered and said so: a sum that skipped a row would be wrong with nothing showing it. Every line carries its count beside its sum.

**And what it owes a choice another service brings in** (the specification, §13.6). It asks when the form is opened, for a seat that may do the act, as its own ask and with nothing of the seat. It says that the titles are the other side's words. An answer it cannot read whole is no list, said in a line, and the id is typed.

### 5. What is left out

| The list's line | Why |
|---|---|
| A look-up by a label (5) | Question 5 no longer needs it: since Oreoasis's RW-34 a project's bill names its delivery by a reference. A label is words, and two things may share one |
| A total narrowed to the page's own object (36) | The pair gives it: a room's page takes that room's lines |
| A period a person gives to a view (the client's page) | No question needs it. Since RW-36 that page has what was billed, for each currency |
| A row that opens the page of what it only names | No question needs it. It saves a press |
| A live view that reads only its own client's engagements | No question needs it. It changes what a read costs, which is the host's to mend |
| A field shown only to the seats it names | **Oreoasis's core already does it for every manifest,** declared or not (OS-P1). As a declaration it could be forgotten, and then a page would name who has not signed |
| The moment of a state that one signature makes | For a state made by an act on the kind, `madeBy` and `madeAt` say it already, with one act. Two kinds are left, work done and an exception signed, where the act is on another kind. There the row's own time field carries the moment. To let `madeBy` name an act on another kind would let a green state rest on a signature over something else, and the seat's device would have to check that |
| *Replaced by*, on an act | Oreoasis works out the earlier forms of an act from their shape (its ADR-0060) |
| *No other client's*, beside *no other* | No page and no question asks it |
| Which act takes in an exchange | The page tells by the shape of the act's inputs, and one act in force does it |
| The word on a form's button | It is a word and not a member. A manifest may already write a word no lint asks for, as `role.<role>.usually` is today. Whether a page reads `act.<act>.button` is the renderer's |
| A cartridge's group that gives a core act | A cartridge would be widening who may do an act of the core's. `usually` says which groups go together, and the person who invites gives them |
| A look-up that asks something of the row it finds; a choice that gives a field of the row chosen | ADR-0064 of Oreoasis wished for both. No question needs either |
| A replay under a draft rule (40) | A reader, and not a declaration. The block says so |

### 6. What `usually` does not do

It gives nothing. It names roles in force that are usually given with this one, so that a page can show them and a program can read them. The person who invites still ticks each, and signs the mandate that results. A host never adds one by itself.

## How it is built and checked

Failing tests first, then the code: the registry's row · the reader · the lints · the specification and its conformance cases (`specs/tck/module-manifest@3/`, beside the cases of `/2`, which do not change) · the version, `0.1.0-alpha.7`, packed and not published. Then the packed file is tried against Oreoasis's own code in a copy, with its ten manifests, and with the declarations that questions 2, 21, 22 and 36 would need.

## Consequences

### Positive

- Seven of the forty questions can be declared, once Oreoasis's half counts and draws them.
- No signed manifest moves for this. Oreoasis raises only the manifests that use a new member.

### Negative / accepted trade-offs

- Two formats are read from now on, and a lint has to ask which one it is in.
- `grouping.month` is a word that somebody must write. The core is the place for it, or two cartridges that both use the month would each write it, and a word is one manifest's.
- Rule 4 refuses a total by client, which an agency may one day ask for. Lifting it needs a way to say that a kind's rows are organisations.
- **A month says no less than its days do.** In a house where one person does all of one kind of work, a count of that work is a count of theirs, by month as it is by day today. No lint can see that, because no declaration says how many seats a house has.

## Alternatives considered

- **Keep `module-manifest/2` and add optional members.** An older reader would still refuse them, since it is closed. But the specification says an id is never given to another shape, and a `/2` document would mean one thing to one reader and another to the next.
- **A total in FEEL** (`sum(rows.amount)`). It could say anything, a rate for each person among it, and no lint could hold it.
- **Any pair of groupings.** A day at one thing is one act. The member has the general shape, and a lint holds it to the month, so a later need is a lint's change and not a new format.
- **Totals over an amount that the format adds itself, as a number.** The format has no number type, and money in binary floating point would be wrong by a little.

## As built (2027-01-01)

Built as planned, in 0.1.0-alpha.7. Six things are not as the plan said.

- **A caller says that it takes the second format.** `readManifest` and `checkSignedManifest` take `module-manifest/2` alone unless `formats` names both. A host works out a manifest by its own code. One that took the new package before it had that code would have read a look-up by two references as a look-up by one, and nothing would have shown it. So a host that only re-pins refuses a `/3` manifest in the words it used before, and no verdict of any caller moves until it says so.
- **Rule 1 also refuses words that hold somebody's name** (a label `doerName`), and **rule 4 also refuses a mandate, an invitation and a kind of people's time** as a grouping. A mandate has no seat field to find it by, and each is one seat's.
- **What waits on one seat is found where it is said elsewhere too** (rule 3). Every kind at every state was tried over the eight manifests, and two ways round the rule were open. A row worked out from others said it: a guesthouse's supply line *waits for the receiver*, and the handover it is drawn from is refused. And so did a state that only another kind's signatures begin and end: a task *in review*. Both are now refused by how the manifest is built, never by a word. Work that is *open* stays countable, because its own act opens it, and core counts it today.
- **A choice whose rows come from another service is in.** The plan left it out until that service named the listings. Since the same day it does: Indusland's `host.read_day` answers `listings`, an id and a title for each (its `10efe0a9`). The governance session asked for it in this version, because the format is published once. Four things were decided in building it.
  - **The list is named by its exchange,** which is already where a manifest says what comes in. An exchange that has a file in `exports` gives out, and brings no list.
  - **Only a label, held to an id's shape.** What this house holds is chosen from a view, as before. A listing's id is a UUID and no shape was one, so `foreign-uuid` joins the list: without it the lint would refuse the one case that asked.
  - **The title cannot be written.** `fills: { from: "choice" }` reads a field of what was chosen, and would have copied the other side's word into the ledger. It is refused for such a choice.
  - **Bookings and arrivals are refused beside guests and clients.** Each stands for somebody's visit.
- **attest has a version of its own after all,** `0.3.0-alpha.15`: the same day it took a mend of its own (KS-B3, ADR-0053's note), and one version carries the row and the mend. The package needs neither to read a manifest.
- **A plural is matched as its singular** in the new lists (`guests`, `shifts`).

All ten manifests in force in Oreoasis would pass every rule of the second format as they stand, with only the `format` changed. So no total it has today is lost by moving.

**What this costs a page that carries the checker.** The reader and the lints together are about 2 kB larger, compressed, with the developer sentences folded out.

**The same day, once Oreoasis's half was in (its ADR-0067):** the cartridge kit names both formats, and the foundry's guesthouse is in the second (ADR-0045, its note of 2027-01-01). Nothing in the package moved for it.
