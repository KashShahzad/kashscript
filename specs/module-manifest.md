# The module manifest — module-manifest/2, and module-manifest/3 beside it

**`specs/module-manifest.md` — module-manifest/2, text v2.3 (2026-12-27), and module-manifest/3, text v1.1 (2027-01-02; §13) · BUILT 2026-12-06 · `@kashscript/module-manifest` (Apache-2.0; this text CC BY 4.0). Decision records: [ADR-0041](../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md), [ADR-0043](../docs/adr/0043-one-implementation-of-the-manifest-and-the-seat.md).**
Code: [`packages/module-manifest/`](../packages/module-manifest/) · conditions in the [FEEL subset](feel-subset.md) · keys named as in [did-kash.md](did-kash.md) · registered names in attest ([attest.md](attest.md)) · conformance cases in `specs/tck/module-manifest@2/` and `specs/tck/module-manifest@3/`.

> **Its reference is `@kashscript/module-manifest`, from 0.1.0-alpha.4 on** (alpha.3 refuses the shape `foreign-ulid`, §1.9; alpha.2, packed and never published, took a table of the wrong shape quietly, §7.3). What §4.6 and §6.2 say of a runtime that has no memory or no algorithm is so from 0.1.0-alpha.6. **`module-manifest/3` is read from 0.1.0-alpha.7 on, and its type `measure` (§13.2) from 0.1.0-alpha.8 on.** npm has 0.1.0-alpha.7 `[v 2027-01-02, npm view]`; the package's own changelog says what each version changed, and the founder publishes. **0.1.0-alpha.0 must not be used.** 0.1.0-alpha.1 reads text v1: it accepts a total without `time` and refuses `does` (§12).

A module manifest is one strict JSON document. In it, a module or a cartridge declares its objects, acts, roles, views and totals, its settings and set-up steps, and the hashes of its words in three languages. Its publisher signs it. A part that draws or runs a module reads the manifest, checks it, and refuses it whole if one rule fails.

**There are two formats.** Sections 0 to 12 are `module-manifest/2`, and not a word of a rule in them changed when the second came. `module-manifest/3` is all of it, and what §13 adds.

This text is written so that a stranger can build a reader and a checker from it alone. **The source is the authority.** Where the package does something this text does not expect, the text says what the code does, and §11 lists those places.

In this text, **the host** or **a part** is whoever runs the checker, and **the engine** is the service that keeps engagements and issues receipts, which a host reaches through its port. **The reference** is `@kashscript/module-manifest`.

## Who writes the rules

**Oreoasis writes the manifest's rules** (ECOSYSTEM decision 102). This repository publishes the code, this text and the conformance cases. It changes them only after a rule has changed there. A change arrives by one route:

1. Oreoasis writes the rule in its own decision record.
2. A kernel prompt here changes the conformance cases first, then the code. It bumps the version and mirrors the public repository.
3. The founder publishes.
4. Oreoasis re-pins, and so does every other part that pins the package.

A host's own data changes with no release. That data is the acts in force for it (§7) and the publishers it trusts (§6.3).

A new shape of the document takes a new format id, appended to attest's registry. `module-manifest/2` is never edited and never given to another shape. **A value added to a closed list of a member the format already has is not a new shape of the document** (text v2 added the closed lists' members, text v2.2 adds the check shape `foreign-ulid`, and `module-manifest/3`'s text v1.1 adds the type `measure`, each with the id unchanged); a reader of an earlier text refuses a document that uses it, so a host pins the version that names it before it publishes one.

---

## 0. Names and bytes

### 0.1 The registered names

| Name | Registered in attest as | What it names | Exported as |
|---|---|---|---|
| `module-manifest/2` | `FORMAT_REGISTRY` | the manifest's `format` | `MANIFEST_FORMAT` |
| `module-manifest/3` | `FORMAT_REGISTRY` | the `format` of a manifest that may use what §13 adds | `MANIFEST_FORMAT_3`, and both in `MANIFEST_FORMATS` |
| `application/vnd.kash.module-manifest+json` | `DST_REGISTRY`, family `dsse-type` | the DSSE payload type of a signed manifest | `MANIFEST_PAYLOAD_TYPE` |
| `words/1` | `FORMAT_REGISTRY` | a words document's `v` | `WORDS_FORMAT` |
| `procedure-steps/1` | `FORMAT_REGISTRY` | the compiler id a `compiler` input carries | not exported since 0.1.0-alpha.2: the compiler is the host's (§8) |

Each row's owner reads `oreoasis → @kashscript/module-manifest`. No reader compares the owner field.

### 0.2 JSON

A manifest, a words document and an acts-in-force table are JSON texts (RFC 8259). They should also be I-JSON (RFC 7493): no duplicate member names, no lone surrogates, numbers that fit an IEEE 754 double.

The reference parses with ECMAScript's `JSON.parse`. On a duplicate member name, that keeps the last value and refuses nothing (§11).

### 0.3 Canonical bytes: JCS

Every hash and the signed payload are taken over the JSON Canonicalization Scheme, **JCS (RFC 8785)**:

- no whitespace between tokens;
- the members of an object sorted by their names, compared as arrays of **UTF-16 code units** (not code points);
- strings written as ECMAScript's `JSON.stringify` writes them:
  - `"` becomes `\"` and `\` becomes `\\`;
  - U+0008, U+0009, U+000A, U+000C and U+000D become `\b`, `\t`, `\n`, `\f` and `\r`;
  - every other code point below U+0020 becomes `\u` followed by four lower-case hex digits;
  - everything else is written as itself, in UTF-8: `/`, U+2028, U+2029 and every non-ASCII character;
- numbers written as ECMAScript writes a Number, with `-0` written `0`; a manifest holds only integers;
- `true`, `false` and `null` written as themselves.

The reference has two canonicalisers: attest's `canonicalJson`, which the hashes use, and identity-core's `canonicalizeBytes`, which the signature uses. They give the same bytes for every JSON value. They differ only on values JSON cannot hold, such as `undefined`.

**An example that catches the usual mistakes.** This words document (§5.1) is the conformance case `words-doc-jcs`:

```json
{"v":"words/1","lang":"en","words":{"a":"plain","B":"capital","\u00e9":"e acute","\ud83d\ude00":"astral","\uff21":"fullwidth","esc":"quote \" backslash \\ bell \u0007 line\nend","sep":"line\u2028separator","slash":"a/b"}}
```

Its JCS bytes are 203 bytes long, and their SHA-256 is `d4ec0802e3ab344b5f6aecc922f6918e9d757e17fae0e6f5a1f0fa75409312db`. In those bytes:

- the members of `words` come in this order: `B`, `a`, `esc`, `sep`, `slash`, `é` (U+00E9), `😀` (U+1F600, the UTF-16 pair D83D DE00), `Ａ` (U+FF21). Sorting by code point instead puts U+FF21 before U+1F600, and the hash differs;
- the bell is written `\u0007` and the line feed `\n`;
- U+2028, the `/` and the non-ASCII characters are written raw.

### 0.4 Hashes and base64

- **A hash** is SHA-256, written as 64 lower-case hex digits.
- **The words hash** of a words document is the SHA-256 of the UTF-8 bytes of its JCS form (`wordsHash`).
- **The manifest hash** is the SHA-256 of the UTF-8 bytes of the manifest's JCS form (`manifestHash`). It is the hash every citation of a manifest uses. For a manifest signed by `signManifest` it equals the SHA-256 of the signed payload.
- **base64** is written in the standard alphabet with padding (RFC 4648 §4).
- **Reading base64:** the reference reads with the WHATWG forgiving decoder (`atob`). It ignores ASCII whitespace and accepts missing padding. It refuses `-` and `_`, any other character outside the alphabet, and a length of 1 more than a multiple of 4.

### 0.5 Keys: did:key and did:kash

A publisher is named by a self-certifying key: the identifier holds the public key itself. Both spellings in [did-kash.md](did-kash.md) are read. The conformance cases use Ed25519 keys:

- **base58btc:** the alphabet `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. The bytes are read as one big-endian integer, which is written in base 58, and each leading zero byte adds a leading `1`.
- **did:key:** `did:key:z` followed by base58btc of `0xED 0x01` and then the 32-byte public key. Such an identifier begins `did:key:z6Mk`. **Write this spelling** wherever a stranger reads (did-kash.md §2).
- **did:kash:** `did:kash:` followed by base58btc of the 32-byte key alone. This is the same key's house spelling.

A keyid names a key (attest's `resolveVerificationKey`) when all of these hold:

- Anything from the first `#` on is ignored.
- What is left is at most 128 characters.
- It is one of:
  - a did:key matching `^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$` whose body decodes to 34 bytes beginning `0xED 0x01` (Ed25519), or to 35 bytes beginning `0x80 0x24` (P-256);
  - a did:kash matching `^did:kash:[1-9A-HJ-NP-Za-km-z]+$` whose body decodes to 32 bytes (Ed25519), or to 35 bytes beginning `0x80 0x24` (P-256).

In a P-256 identifier, the 33 bytes after `0x80 0x24` are a compressed point. The reference accepts a P-256 publisher because attest does (§6.2). Nothing in this format asks for one, and no case uses one.

**The checker compares these strings exactly.** It compares the publisher with the keyid, and the keyid with the trusted list. The two spellings of one key are therefore two publishers here (§6.3, §11).

### 0.6 The envelope: DSSE

A signed manifest is a DSSE envelope:

```json
{ "payloadType": "application/vnd.kash.module-manifest+json",
  "payload": "<base64 of the payload bytes>",
  "signatures": [ { "keyid": "<the publisher's DID>", "sig": "<base64 of the signature>" } ] }
```

- **The payload bytes** are the UTF-8 JCS form of the manifest.
- **The signature** is made over the pre-authentication encoding, `PAE(type, body)`, built as the ASCII text `DSSEv1 <len(type)> <type> <len(body)> ` followed by the body bytes. Each length is the byte length written in decimal ASCII, and each space is one byte 0x20. The type `application/vnd.kash.module-manifest+json` is 41 bytes long.

### 0.7 Signatures: Ed25519

The signature is Ed25519 (RFC 8032, pure, with no context): 64 bytes, `R ‖ S`. The private key is the 32-byte seed of RFC 8032 §5.1.5. The checker accepts a signature only when all of these hold. This is identity-core's pinned acceptance rule, applied before the platform's verifier:

- `S < L`, where `L = 2^252 + 27742317777372353535851937790883648493`. A larger `S` is refused, never reduced.
- The public key `A` and the point `R` decode canonically: `y < p`, the point is on the curve, and `x = 0` only with the sign bit clear.
- Neither `A` nor `R` has small order.
- The cofactorless equation `[S]B = R + [k]A` holds, where `k = SHA-512(R ‖ A ‖ PAE) mod L`.

---

## 1. The document

### 1.1 Conventions

| Term | Means |
|---|---|
| object | a JSON object (never an array, never null) |
| string | a non-empty JSON string, of length 1 or more, untrimmed |
| list | a JSON array of strings; it may be empty unless it says *non-empty* |
| integer | a JSON number with no fractional part |
| flag | `true`, or absent. `false` is refused |
| NAME | `^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$`, lower-case words joined by `.` or `-` (`tool.add`, `tools-lent`) |
| WORD | `^[a-z][a-zA-Z]*$`, one word in lower camel case (`dueBack`) |
| condition | a string whose trimmed form is not empty, at most 2,048 UTF-16 code units, written in FEEL (§4) |
| readers | `"every-seat"`, or an object with exactly one member `holding`, a string naming an act |
| path | `^[a-z][a-zA-Z]*(?:\.[a-z][a-zA-Z]*)*$`: WORDs joined by `.`, read from an act's inputs through the refs they name (`tool.home`) |
| code | `^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`: a refusal's code (`REPAIR_REFUSED`) |
| sentence | a string of 1 to 240 UTF-16 code units, equal to its trimmed form, with no character from U+0000 to U+001F and no U+007F. It is for developers, never shown to a person |

**Every level is closed.** A member the tables below do not name is refused. A required member must be present. `version`, `starts` and the flags are the only places a non-string scalar appears, apart from `rule: null` and a `null` value in `sets` (§1.4).

### 1.2 The top level

| Member | | Value |
|---|---|---|
| `format` | required | exactly `"module-manifest/2"` |
| `id` | required | a NAME |
| `version` | required | an integer, 1 or more |
| `kind` | required | `"module"` or `"cartridge"` |
| `publisher` | required | a string. To pass the signature check (§6) it is a DID that names the signing key |
| `requires` | required | a list of `id@version`: the manifests it stands on |
| `objects` | required | an object of objects, by NAME (§1.3) |
| `acts` | required | an object of acts, by NAME (§1.4) |
| `roles` | required | an object of roles, by NAME (§1.5) |
| `views` | required | an object of views, by NAME (§1.6) |
| `totals` | required | an object of totals, by NAME (§1.7) |
| `words` | required | an object with exactly `en`, `ur` and `ur-Latn`, each the words hash (§0.4) of that language's document, matching `^[0-9a-f]{64}$` |
| `settings` | optional | an object of settings, by NAME (§1.8) |
| `setup` | optional | an object of set-up steps, by NAME (§1.8) |
| `devices` | optional | a list: what a cartridge reads from |
| `exchanges` | optional | a list: the formats a cartridge takes in and gives out |
| `exports` | optional | an object of exchanges' files, by the exchange's name (§1.8) |
| `refusals` | optional | an object: refusal code → words key (§1.8) |

### 1.3 Objects and fields

**An object:**

| Member | | Value |
|---|---|---|
| `about` | required | one of `thing`, `place`, `work`, `organisation`, `seat`. Never a person |
| `fields` | required | an object of fields, by WORD |
| `states` | required | a list of state names |
| `moves` | required | a list of moves, each `from -> to` or `-> to` (checked by `refs`, §3.4) |
| `term` | required | a string: how long a row is kept, in words |
| `id` | optional | the prefix of the object's ids, `^[a-z]{2,8}$`. An id is `<prefix>_` followed by 24 lower-case hex digits |
| `subject` | optional | a string: the field that says what a row is (lint 11) |
| `over` | optional | a list of the states that are over |
| `madeBy` | optional | an object: state → a non-empty list of the acts whose signatures make it |
| `madeAt` | optional | an object: act → a string, the time field that carries when that act was signed |
| `readers` | optional | readers |
| `follows` | optional | a non-empty list of follows, below |
| `engine` | optional | what the object stands for at the engine, below |

**A follow** says what the object does when another manifest's act is done on the object its ref names. It has required `act` (a NAME), `at` (a WORD: a `ref` field of this object) and `sets` (values, as in `does`, §1.4), and an optional `in`, a non-empty list of states: the follow applies only while the object stands in one of them. The values read the followed act's inputs, and the act's words `now` and `by`.

**`engine`** is one of two closed forms, in the engine's own words:
- `{ "engagement": <WORD> }`: the object's rows are the engine's engagements, each named by this `label` field, which holds the engagement's id. A row carries the engagement's live status where a page reads it; it is never stored;
- `{ "milestones": <WORD>, "of": <WORD> }`: the object's rows are milestones of an engagement. `milestones` is the `label` field holding a milestone's id, and `of` is the `ref` field naming the engagement.

**A field:**

| Member | | Value |
|---|---|---|
| `type` | required | one of the 24 field types (§1.9) |
| `kind` | optional | for `ref` and `rows`, a string naming an object, unless `kinds` is present. For other types the reader does not look at it, but `refs` (§3.4) still requires it to name an object |
| `kinds` | optional | the reader only tests that it is present. Write it as a list of two or more object names (§11) |
| `readers` | optional | readers |

### 1.4 Acts and inputs

**An act:**

| Member | | Value |
|---|---|---|
| `version` | required | an integer, 1 or more |
| `on` | required | a string: the object it changes |
| `inputs` | required | an object of inputs, by WORD |
| `effect` | required | a string: the move it makes, `from -> to`, or `-> to` when it makes the object (checked by `refs`) |
| `consequence` | required | one of `read`, `prepare`, `routine`, `reaches-out`, `binds`, `about-a-person` |
| `boundary` | required | `"inside"`, or a receipt: an object with exactly `receipt` (a string, the receipt profile) and `side` (`"issuer"` or `"counterparty"`) |
| `who` | required | a non-empty list of roles, or one of `anyone`, `named`, `person`, `host` |
| `helper` | required | one of `does`, `prepares`, `no` |
| `signs` | required | a non-empty list of signers (§1.9), each named once: the parties whose signatures the act needs |
| `rule` | required | `"procedure"` or `null` |
| `entry` | required | a string: the ledger entry it writes |
| `bodyText`, `samePerson`, `counter`, `frame` | optional | flags |
| `ruleFrom` | optional | a string: the `ref` input whose object carries the rule |
| `exactlyOne` | optional | a list of exactly two different strings: two inputs, exactly one of which is given |
| `joint` | optional | `^[a-z][a-z0-9_]*$`: the engine's joint asked first. The lints allow only the joints of §1.9 |
| `does` | optional | what the act does, declared (below). **Required on every act of a cartridge** (§3.4) |

**An input:**

| Member | | Value |
|---|---|---|
| `type` | required | one of the input types (§1.9) |
| `kind` | optional | a string naming an object. **Required** for `new-id` and `id`. For `ref`, required unless `kinds` is present |
| `kinds` | optional | a list of two or more object names |
| `optional`, `nullable` | optional | flags |
| `choose` | optional | an object with optional `view` (a string), `at` (a string, a rows field) and `when` (a condition). It must have `view` or `at` |
| `oneOf` | optional | a list of two or more, only on a `label` or a `role` input |
| `starts` | optional | an integer from 0 to 3660, so many days from today, only on a `time` or a `day` input |
| `fills` | optional | an object: required `from` (`"row"`, `"parent"` or `"choice"`), optional `field` (a WORD), `input` (a WORD) and `next` (`true`). `input` is present exactly when `from` is `"choice"`. `next` is allowed only on a `version` input |

**What an act does** (`does`) is declared, so that a host carries it out with no code of the manifest's. It is an object whose members are all optional:

| Member | Value |
|---|---|
| `work` | `{ "opens": { "id", "procedure", "title", "thing"? } }`: the ruled work the act opens. `id`, `procedure` and `title` are WORDs naming inputs, and `thing` is a path. Or `{ "on": <path>, "closes"?: true }`: the work the act acts on, which `closes` marks done |
| `checks` | a non-empty list of checks, in order. The first that fails refuses the act |
| `sets` | values: the fields the act writes on its own object |
| `also` | a non-empty list: what the act does to another object, or the one thing it makes |
| `alone` | a NAME: with `samePerson`, the named act that answers this one at once when one seat is both giver and receiver |

**A check** is one of these closed forms. A check that refuses carries `refuse`, a code, and `says`, a sentence (§1.1):

| Check | Members | It holds when |
|---|---|---|
| state | `state` (a path), `in` (a non-empty list of states), `refuse`, `says` | the object at the path stands in one of `in` |
| same | `same` and `as` (paths), `refuse`, `says` | the two paths name the same object, or the same seat |
| named | `named` (a WORD, a `seat` field of the act's object), `refuse`, `says` | that field names the seat that signs |
| shape | `input` (a WORD), `shape` (§1.9), `prefix` (`^[a-z]{2,8}$`, present exactly when the shape is `foreign-id`, and never with `foreign-ulid`), `refuse`, `says` | the input, when given, has the shape |
| unique | `unique` (a WORD), `refuse`, `says` | no object of the act's kind already holds this input's value in the field of that name |
| work | `work`: `"moving"` or `"unstopped"` | the work's own checks pass: its rule in force and it neither done nor stopped, or only not stopped |
| same person | `samePerson` (a WORD, a `seat` input) and `says`: an object with exactly the members `HANDOFF_TO_SELF`, `CHECK_SAME_PERSON` and `ENTRY_SHAPE`, each a sentence | one seat named as its own receiver, which only one seat may be, says so |
| accepted | `accepted` (a WORD, a `label` input), `of` (a WORD, a `ref` input), `refuse`, `says` | the engine reports the milestone the input names as accepted or approved, in the engagement `of` names. The host asks when it admits the act, never on replay |

A check is told apart by the first of `state`, `same`, `named`, `shape`, `unique`, `work`, `samePerson` and `accepted` it holds, in that order.

**Values** (`sets`, and the `sets` of `also` and of a follow) are an object: field (a WORD) → value. A value is one of:
- `null`: the field is cleared;
- `{ "input": <WORD>, "keep"?: true, "else"?: <path> }`: an input's value. When the input is not given, the field is cleared; with `keep`, nothing is written; with `else`, the path's value is written. `keep` and `else` never come together;
- `{ "path": <path> }`: what the path reads, through the act's inputs and the refs they name;
- `{ "act": <word> }`: one of the act's own words (§1.9).

**An `also`** is one of:
- `{ "at": <path>, "in"?: [states], "state"?: <state>, "sets"?: values }`: the object at the path, while it stands in one of `in`, moves to `state` and takes the values. It has `state` or `sets`, or both;
- `{ "makes": "thing", "id": <WORD>, "sets": values }`: the act makes a thing, the one object of the core another manifest may make. `id` names its `new-id` input.

### 1.5 Roles

A role is an object with exactly one member, `acts`: a non-empty list of acts. Roles are bundles of acts, and a mandate names them.

### 1.6 Views and their rows

**A view:**

| Member | | Value |
|---|---|---|
| `kind` | required | `list`, `detail` or `queue` |
| `object` | required | a string: the object whose rows it shows |
| `fields` | required | a list: the object's fields it shows, in order |
| `groupBy` | required | a string: one of the groupings (§1.9), or a WORD naming an object's kind (lint 3) |
| `acts` | required | a list: the acts offered on each row |
| `params` | required | a list: what the view may be asked for, each an object's name (lint 3) |
| `readers` | required | readers |
| `frame` | optional | a flag |
| `opens` | optional | an object with required `view` and `with` (strings) and optional `from` (a string, a ref field) |
| `whenEmpty` | optional | a list of acts, a subset of `acts` |
| `exchanges` | optional | a list, a subset of the manifest's `exchanges` |
| `slots` | optional | an object with required `what` and optional `who`, `since`, `by` and `waitsOn`, each a string naming a field. **Required on a `queue` view** |
| `rows` | optional to the reader | rows, below. **Every view declares its rows** (`[rows]`, §3.4): no code computes one. `{}` is the object's rows as they are |
| `offer` | optional | a list of acts offered from the view itself, not tied to a row (adding a tool) |
| `live` | optional | a flag: the view reads the engine's live status on each request |

**Rows** say which rows a view shows, in what order and state, what each row sends and what it offers. Every member is optional:

| Member | Value |
|---|---|
| `from` | a NAME: the kind the rows are drawn from, when it is not the view's object |
| `of` | a union: a list of two parts or more (below) |
| `self` | a flag: only the viewer's own seat. Rows of seats alone |
| `id` | a condition: the id each row is given, when it is not the source's own |
| `look` | an object: name (a WORD) → a look-up (below) |
| `days` | an object: name (a WORD) → a day (below) |
| `when` | a condition: which rows are shown |
| `order` | a list of fields, or `id`, or names the rows give |
| `state` | a list of state rules. Each rule is an object with exactly `is` (a string, a state) and `when` (a condition). The first rule that matches wins, and a row keeps its own state when none does |
| `compute` | an object: field (a WORD) → a value. A value is a condition, or a non-empty list of cases, each an object with exactly `when` and `value`, both conditions: the first case whose `when` holds gives its `value`, and when none holds the value is null |
| `fields` | a list of WORDs, each once: the keys each row sends, in order. Absent, the view's `fields` at the top, and in a nest the nested object's fields the source gives |
| `present` | an object: field (a WORD) → a condition. The field is sent only while the condition holds |
| `nest` | an object: rows field (a WORD) → a nest |
| `offers` | a list of offers (below), in the order they are made |

**A nest** has a required `kind` (a string) and any member of rows except `self`. It is checked as rows over its kind, with `parent` in scope (§4.4), and may hold nests of its own.

**A union** (`of`) is its parts and their `order`; nothing else stands at its level. Each part is an object with a required `from` and any of `id`, `look`, `days`, `when`, `order`, `state`, `compute`, `fields`, `present`, `nest` and `offers`. Each part is drawn from its own kind and ordered by its own `order`; the parts are then put one after another, and ordered together by the union's `order` when it is given.

**A look-up** has exactly `in` (a non-empty list of NAMEs: the kinds looked in, in order), `by`, `on` and `take` (WORDs), and an optional flag `sum`. Its value is the field `take` of the first row, among the kinds in `in` in that order and then the ledger's, whose `ref` field `by` names the same object as this row's field `on`. `on` may be `id`, the row itself. With `sum`, the value is every such row's `take` added up: only a `quantity` is summed.

**A day** has exactly `of` (a WORD: a `time` or `day` field of the row, or `asOf`) and `zone`: `"at"` (the zone in force at that instant, for an event's day) or `"now"` (the zone in force now, for a time to come). Its value is the calendar day the instant falls on where the business is, as `YYYY-MM-DD`, computed by the host and never by a FEEL function.

**An offer** says when a row offers an act. It has a required `act` (a NAME) and these optional tests, all of which must hold:

| Member | Value | It holds when |
|---|---|---|
| `when` | a condition | the condition holds over the row, with `state` the row's own once derived |
| `to` | a WORD: a `seat` field of the row | the seat in that field is the viewer |
| `role` | a path of at most three WORDs that reads a `role` | the viewer holds that role, or is the owner |
| `row` | `"own-seat"` or `"other-seat"` | the row is the viewer's own seat, or another's that is not the owner's. Rows of seats alone |
| `viewer` | a non-empty list of `"owner"` and `"not-owner"`, each once | the viewer is the owner, or is not |
| `by` | a non-empty list, each once, of `"mandate"`, `"owner"` and `"role:<role>"` (`^role:[a-z][a-z0-9-]*$`) | any of them: a live mandate naming the act, the owner, or a holder of the role. Absent, the mandate |

The tests on the viewer are this closed few, so a condition never needs to read who the viewer is.

### 1.7 Totals

A total is counted from its declaration alone. It is an object with:

| Member | | Value |
|---|---|---|
| `counts` | required | a string: the object counted |
| `at` | required | a string: the state at which a row is counted |
| `time` | required | a string: the `time` field that says when the row entered `at`. A row whose time is not set is not counted. `period` counts by the day this time falls on where the business is, in the zone in force then |
| `by` | required | a non-empty list of WORDs: the groupings it may be counted by, each one of the groupings (§1.9) or an object's kind |
| `when` | optional | a non-empty string, a condition: which rows are counted |
| `keys` | optional | an object: grouping → a non-empty string, the path through refs to what a row is counted at, where that is not the counted object's own field of the grouping's name (`tool.home`) |

### 1.8 Settings, set-up steps, refusals and exchanges' files

- **A setting** is an object with exactly `topic`, `act` and `view`, all required. `topic` is one of `your-business`, `people-and-seats`, `places-and-things`, `procedures`, `sign-offs`, `bookings`, `notices`, `colours`, `connections`, `leaving`. `act` and `view` are strings.
- **A set-up step** is an object with a required `done` and optional `act`, `view` and `after`, each a string. It must have `act` or `view`. `done` is an object with exactly `view` (a string) and `when` (a condition).
- **`refusals`** maps each code a part of this manifest raises to the key of its words. A code matches `^[A-Z][A-Z0-9_]{2,63}$`. A key matches `^refusal\.[a-z0-9]+(-[a-z0-9]+)*$`. Several codes may share one key.
- **An exchange's file** (`exports.<x>`, by the name of one of the manifest's `exchanges`) is the file that exchange writes. Its rows are declared as a view's are and computed for no act and no offer; a host's frame writes them, and never draws them.

  | Member | | Value |
  |---|---|---|
  | `as` | required | `csv` or `ics` |
  | `file` | required | `^[a-z0-9]+(?:-[a-z0-9]+)*\.(csv\|ics)$`, whose extension is `as`. The file is named after the business, `<name>-<file>` |
  | `object` | required | a NAME: the object whose rows it writes |
  | `fields` | required | a list: the fields the rows send |
  | `rows` | required | rows, as a view's (§1.6) |
  | `live` | optional | a flag: it reads the engine's live status, as a live view does |
  | `columns` | `csv` only, required | a non-empty list of columns, each an object with exactly `column` (a WORD, the header) and `is` (`^[a-z][a-zA-Z]*(\.(id\|title))?$`: `id`, `state`, a field the rows send, or a sent ref's `id` or `title`) |
  | `calendar` | `ics` only, required | 1 to 120 characters from U+0020 to U+007E: the feed's name (its PRODID) |

  A `csv` file is RFC 4180: a header line, then one line a row, its columns in order. A value that is not set is written empty, and a cell a spreadsheet would read as a formula is written as words. An `ics` file is an RFC 5545 feed of all-day events: its rows send `uid`, `date`, `summary` and `description`, in that order, and the frame makes each UID the business's own.

### 1.9 The closed lists

| List | Members |
|---|---|
| consequences (`CONSEQUENCES`), ranked 0 to 5 (`CLASS_RANK`) | `read` 0, `prepare` 1, `routine` 2, `reaches-out` 3, `binds` 4, `about-a-person` 5 |
| helper modes (`HELPER_MODES`) | `does`, `prepares`, `no` |
| who words (`WHO_WORDS`) | `anyone`, `named`, `person`, `host` |
| signers (`SIGNERS`) | `actor`, `doer`, `giver`, `receiver`, `host`, `person`, `counterparty` |
| about (`ABOUT`) | `thing`, `place`, `work`, `organisation`, `seat` |
| groupings (`GROUPINGS`) | `nothing`, `procedure`, `place`, `thing`, `period`. A view or a total may also group by an object's kind (lint 3) |
| shapes (`SHAPES`) | `foreign-id` (an id from another part, with its `prefix`), `foreign-ulid` (an id the engine minted, exactly a ULID, no `prefix`: 26 characters of Crockford's base32, `0-9A-HJKMNP-TV-Z`, upper case, the first `0` to `7`; `^[0-7][0-9A-HJKMNP-TV-Z]{25}$`), `fingerprint` (a git commit's), `currency` (three letters), `amount` (a positive amount in decimal words), `no-contact` (words with no contact or link in them), `no-link` (words with no link in them), `one-of` (one of the input's own `oneOf`) |
| the act's words (`ACT_WORDS`) | `now` (when it was done), `by` (the seat that did it), `rule` (the rule it was done under: an act with `does.work` alone), `samePerson` (whether one seat did both halves: an act with `samePerson` alone) |
| the engine's joints (`ENGINE_JOINTS`) | `draft_milestone`: the act asks the engine to draft a milestone, sends the ref to the engagement, and signs only the id the engine returns. The engine asks a person three things for it, in its own words, and these three are closed too (`JOINT_ASKS`): `title` (a label), `doneMeans` (text) and `dueOn` (a date, optional, offered 14 days ahead). No check in this package reads them; a host's offers ask them (§8) |
| the engine's words | `engagement` and `milestones`, the two forms of an object's `engine` (§1.3) |
| exchanges' formats (`EXPORT_FORMATS`) | `csv`, `ics` |
| an iCalendar feed's fields (`ICS_FIELDS`) | `uid`, `date`, `summary`, `description` |
| view kinds (`VIEW_KINDS`) | `list`, `detail`, `queue` |
| languages (`LANGUAGES`) | `en`, `ur`, `ur-Latn` |
| deviation classes (`DEVIATION_CLASSES`) | `error`, `at-risk`, `reckless`, `improvement`. They are used only as words keys (§5.3) |
| setting topics (`SETTING_TOPICS`) | the ten in §1.8 |
| field types (`FIELD_TYPES`), 24 | `label`, `text`, `source`, `role`, `time`, `day`, `bool`, `class`, `consequence`, `helper`, `ref`, `seat`, `state`, `rule`, `mandate`, `entry`, `sticker`, `link`, `version`, `step`, `rows`, `acts`, `standards`, `quantity` |
| input types (`INPUT_TYPES`), 27 distinct | `label`, `text`, `source`, `role`, `time`, `day`, `bool`, `class`, `new-id`, `id`, `ref`, `seat`, `step`, `rule`, `mandate`, `entry`, `version`, `standards`, `quantity`, `compiler`, `invitation`, `mandate-citation`, `passkey`, `basis`, `engine`, `helper-key`, `allowance`. The exported array has 28 entries, because `mandate` appears twice |
| kept input types (`KEPT_INPUT_TYPES`) | `invitation`, `mandate`, `mandate-citation`, `passkey`, `basis`, `engine`, `helper-key`, `allowance`. These are the ledger's own shapes, checked by the host's code |
| quantity units (`QUANTITY_UNITS`) | `piece`, `box`, `pack`, `kg`, `g`, `litre`, `ml`, `metre`. Exported, and read by no check in this package |

There is no number field. A manifest declares numbers only in its totals, which are counts, and in a `quantity`, which is whole units of an item. A `day` is a calendar day where the business is, recorded as the instant that day ends.

### 1.10 What the format leaves to the host

The reader and the lints do not check the following:

- that `requires` names the manifests passed as `others`;
- what `entry`, `term`, `devices`, a state name or a receipt profile mean, beyond their shapes;
- whether a `quantity`'s unit is one of the units;
- what a check, a value or an `also` does when the host runs it, beyond what §3.4 checks of its shape: the host carries them out.

A cartridge and a module are linted alike, except that every act of a cartridge declares `does` (§3.4). A manifest whose `id` is `core` is the core: its acts never declare `does`, and its objects neither follow nor stand for the engine's (§11).

---

## 2. The reader's strictness

`readManifest(value)` checks the shape alone. It never resolves a name (that is `refs`, §3.4), never parses a condition (lint 14) and never reads a word. It returns `{ ok: true, manifest }` or `{ ok: false, problems }`.

- **Closed at every level.** A member the format does not name is a problem: `"<key>" is not in the format`. A missing required member is a problem: `"<key>" is required`.
- **No coercion.** `1` is not `"1"`, `false` is not absent, and an empty string is not a string.
- **Every problem is collected.** The reader does not stop at the first. The order of problems is not part of the format.
- **A problem is written `<path>: <text>`.** The path is part of the format. **The text is not: never compare it.** The one problem without a path is the whole value not being an object (`a manifest is an object`).

**Where a problem is reported.** A problem with a member is reported at the path of the object that holds the member. These are the paths:

| Path | What is reported there |
|---|---|
| `manifest` | top-level members (closed set, `format`, `id`, `version`, `kind`, `publisher`, `requires`, `devices`, `exchanges`) |
| `objects` · `acts` · `roles` · `views` · `totals` · `settings` · `setup` · `refusals` · `exports` · `words` | the member is not an object. For `words`, also its closed set |
| `objects.<o>` | the name, not an object, its closed set, `about`, `id`, `states`, `moves`, `term`, `subject`, `over`, and `madeBy`, `madeAt` or `fields` not being an object |
| `objects.<o>.madeBy.<state>` · `objects.<o>.madeAt.<act>` | one entry |
| `objects.<o>.readers` · `objects.<o>.fields.<f>.readers` | readers |
| `objects.<o>.fields.<f>` | the field's name, not an object, its closed set, `type`, and a `ref` or `rows` field without a kind |
| `objects.<o>.follows` · `objects.<o>.follows[<i>]` | not a non-empty list · a follow: not an object, its closed set, `act`, `at`, `in` |
| `objects.<o>.engine` | not an object, the closed set of its form (`engagement`, or `milestones` and `of`), and each member |
| `acts.<a>` | the name, not an object, its closed set, `version`, `on`, `effect`, `consequence`, `helper`, `boundary` that is neither `"inside"` nor an object, `who`, `signs`, `rule`, `entry`, the flags, `ruleFrom`, `exactlyOne`, `joint`, and `inputs` not being an object |
| `acts.<a>.boundary` | the receipt's closed set, `receipt` and `side` |
| `acts.<a>.inputs.<i>` | the input's name, not an object, its closed set, `type`, `kind`, `kinds`, an id or a ref without a kind, the flags, `oneOf` and `starts` |
| `acts.<a>.inputs.<i>.choose` | not an object, its closed set, `view`, `at`, and having neither |
| `acts.<a>.inputs.<i>.choose.when` | the condition |
| `acts.<a>.inputs.<i>.fills` | not an object, its closed set, `from`, `input`, `field` and `next` |
| `acts.<a>.does` | not an object, its closed set |
| `acts.<a>.does.work` · `acts.<a>.does.work.opens` | not an object, the closed set of its form, `on`, `closes` · not an object, its closed set, `id`, `procedure`, `title`, `thing` |
| `acts.<a>.does.checks` · `acts.<a>.does.checks[<i>]` | not a non-empty list · a check: not an object, none of the forms, the closed set of its form, each member, `refuse` not a code, `says` not a sentence |
| `acts.<a>.does.checks[<i>].says` | a same-person check's sentences: the closed set of three, each a sentence |
| `acts.<a>.does.also` · `acts.<a>.does.also[<i>]` | not a non-empty list · an `also`: not an object, the closed set of its form, `makes`, `id`, `at`, `in`, `state`, and having neither `state` nor `sets` |
| `acts.<a>.does.alone` | not a NAME |
| `<values>` · `<values>.<f>` | not an object · the field's name, a value of none of the four forms, the closed set of its form, `input`, `keep`, `else` (not a path), both `keep` and `else`, `path`, `act`. Here `<values>` is `acts.<a>.does.sets`, `acts.<a>.does.also[<i>].sets` or `objects.<o>.follows[<i>].sets` |
| `roles.<r>` | the name, not an object, its closed set, `acts` |
| `views.<v>` | the name, not an object, its closed set, `kind`, `object`, `fields`, `groupBy` (a string, then one of the groupings or a WORD), `acts`, `params`, `frame`, `live`, `whenEmpty`, `exchanges`, `offer`, and a queue without slots |
| `views.<v>.readers` · `views.<v>.opens` · `views.<v>.slots` | readers; `opens` (not an object, closed set, `view`/`with`, `from`); `slots` (not an object, closed set) |
| `views.<v>.slots.<slot>` | the slot's value |
| `<rows>` | not an object, its closed set, `from`, `self`, `order`, `fields`, and in a union each member beside `of` and `order`. Here `<rows>` is `views.<v>.rows`, `exports.<x>.rows`, a nest's path or a part's path |
| `<rows>.id` · `<rows>.when` | the condition |
| `<rows>.state` · `<rows>.state[<i>]` · `<rows>.state[<i>].when` | not a list · not an object, its closed set, `is` · the condition |
| `<rows>.compute` · `<rows>.compute.<f>` | not an object · the field's name, its condition, or an empty list of cases |
| `<rows>.compute.<f>[<i>]` · `….when` · `….value` | a case: not an object, its closed set · the conditions |
| `<rows>.look` · `<rows>.look.<n>` | not an object · a look-up: its name, not an object, its closed set, `in`, `by`, `on`, `take`, `sum` |
| `<rows>.days` · `<rows>.days.<n>` | not an object · a day: its name, not an object, its closed set, `of`, `zone` |
| `<rows>.present` · `<rows>.present.<f>` | not an object · the field's name and its condition |
| `<rows>.nest` · `<rows>.nest.<f>` | not an object · a nest: not an object, its closed set, `kind`, then as rows |
| `<rows>.offers` · `<rows>.offers[<i>]` · `….when` | not a list · an offer: not an object, its closed set, `act`, `to`, `role`, `row`, `viewer`, `by` · the condition |
| `<rows>.of` · `<rows>.of[<i>]` | not a list of two parts or more · a part: not an object, its closed set, then as rows |
| `totals.<t>` · `settings.<s>` | the name, not an object, the closed set (a missing `time` among it), `counts`, `at`, and `by` not a non-empty list; every member of a setting |
| `totals.<t>.time` · `.when` · `.keys` · `.keys.<g>` · `.by` | `time` not a non-empty string · `when` not a non-empty string · not an object · a key not a non-empty string · an entry not a WORD |
| `exports.<x>` | the name, not an object, its closed set, `as`, `file`, `object`, `fields`, `live`, and `columns` or `calendar`: on the wrong format, missing, or not of its shape |
| `exports.<x>.columns[<i>]` | not an object, its closed set, `column`, `is` |
| `setup.<s>` · `setup.<s>.done` · `setup.<s>.done.when` | the step (name, not an object, closed set, `act`, `view`, `after`, neither `act` nor `view`, `done` not an object) · `done` (closed set, `view`) · the condition |
| `refusals.<code>` | the code, and its key |
| `words.<lang>` | the hash |

---

## 3. The lints

`lintManifest(manifest, { others?, words, othersWords?, inForce })` runs on a manifest that has passed the reader. It returns every problem, each written `<path>: <text>`, and an empty list when the manifest holds. It throws a `TypeError` when `inForce` is missing (§7).

### 3.1 Inputs and lookups

- **`others`:** the manifests this one stands on. The host has already checked them.
- **`words`:** the manifest's own merged words (`wordsTableOf`, §5.2): key → `{ en, ur, "ur-Latn" }`.
- **`othersWords`:** the others' merged words, for keys they already wrote.
- **`inForce`:** the acts in force for whoever checks (§7). It is required, with no default.

**Lookups.** An object, act, role or view named in the manifest is looked up in the manifest first, then in each of the others in order. The first one that declares the name wins. **The combined words** are `othersWords` with the manifest's own `words` laid over them.

**Made by a declared act.** A kind is *made* when some act of the manifest or the others declares `does` and its effect is `-> to` on that kind. It is the manifest's *own made* kind when that act is the manifest's. Only a made kind is moved by a declared act, follows another's act, or stands for the engine's (§3.4).

**The core.** A manifest whose `id` is `core` is the core. Its acts are carried out by the host's own code, so none of them declares `does`, and none of its objects follows or stands for the engine's.

**Labels.** Each lint below carries a label in brackets, used by the conformance cases (§10.2). The label is not in the problem: the reference writes no label. Where one walk raises problems of more than one label, each problem names its own.

### 3.2 Matching words in a name

- **The words of an identifier:** put a space between a lower-case letter or a digit and a capital that follows it, so `lateCount` becomes `late Count`. Split on runs of whitespace, `_`, `.`, `-` and `/`. Lower-case every piece, and drop the empty ones.
- **The joined form:** lower-case the identifier and remove every character outside `a`–`z`.
- **The names a manifest gives**, each with the path a problem about it is reported at:

  | Name | Path |
  |---|---|
  | an object | `objects.<o>` |
  | a field | `objects.<o>.fields.<f>` |
  | a state (every state of an object shares one path) | `objects.<o>.states` |
  | an act | `acts.<a>` |
  | an input | `acts.<a>.inputs.<i>` |
  | a choice in an input's `oneOf` | `acts.<a>.inputs.<i>.oneOf` |
  | a role, a view, a total, a setting, a set-up step | `roles.<r>`, `views.<v>`, `totals.<t>`, `settings.<s>`, `setup.<s>` |
  | a device, an exchange | `devices`, `exchanges` |

  Only the manifest's own names are matched. The others' names are not.

The word lists are in §5.5.

### 3.3 The fifteen lints

**Lint 1. No object is about a person, and a seat's fields are a closed list.** `[lint-1]`
- `objects.<o>`: `about` is `seat` and the object is not named `seat`. Only the seat itself is about a seat. (The `person` and `people` checks in this lint cannot fire once the reader has passed.)
- `objects.seat.fields.<f>`: the object named `seat` has a field other than `role`, `name`, `key` and `mandate`.
- `objects.<o>.fields.<f>`: a field's name has a word in PERSONAL_WORDS, whatever the object says it is about.
- `acts.<a>.inputs.<i>`: an input's name has a word in PERSONAL_WORDS.
- `acts.<a>.inputs.<i>.oneOf`, `devices`, `exchanges`: an entry has a word in PERSONAL_WORDS.

**Lint 2. No name is a score, a rank, a rate or a count of mistakes.** `[lint-2]` At the name's path (§3.2), a name is refused when any of these holds:
- one of its words is in SCORE_WORDS;
- two adjacent words are a COUNTED word then a COUNT word, or a COUNT word then a COUNTED word (`lateCount`, `numErrors`);
- its joined form contains an entry of SCORE_JOINED (`errorcount`).

**Lint 3. No name is a position, and nothing groups or filters by a seat.** `[lint-3]`
- At the name's path: one of its words is in POSITION_WORDS, or its joined form contains an entry of POSITION_JOINED.
- `views.<v>.params`: a param whose lower-cased form is in PERSON_WORDS, or that names no object (looked up), or that names an object about `seat`. A view is asked for by an object's id, never by a seat, an actor or a person.
- `views.<v>`: its `groupBy` cannot be grouped by.
- `totals.<t>`: a `by` entry is `nothing`, or cannot be grouped by.

A grouping can be grouped by when it is one of the groupings (§1.9), or when its lower-cased form is not in PERSON_WORDS and it names an object (looked up) that is not about `seat`.

**Lint 4. No helper does an act that binds, and none touches one about a person, one that reaches out, or the frame's.** `[lint-4]` At `acts.<a>`, on the declared consequence, an act is refused when:
- its consequence is `binds` and its helper is `does`. A helper may lay out the exact bytes, and a person signs them;
- its consequence is `about-a-person` and its helper is not `no`;
- its consequence is `reaches-out` and its helper is not `no`, until the standing rules are built;
- it is a frame act (it is `frame`, or the frame is required for it, §7.2) and its helper is `does`;
- it is a frame act, its consequence is `binds` or its floor (§7.1, with the object known) ranks `binds` or above, and its helper is not `no`. Such an act grants, ends or opens authority;
- its `who` is `named`, `person` or `host`, and its helper is not `no`;
- its boundary is a receipt and its consequence is neither `binds` nor `reaches-out`.

**Lint 5. No name is money held, routed or cut.** `[lint-5]` At the name's path: one of its words is in MONEY_WORDS, or its joined form contains an entry of MONEY_JOINED.

**Lint 6. Every act under a rule names its rule.** `[lint-6]` At `acts.<a>`: the act's `rule` is `null`, and the act is on work. An act is on work when any of these holds:
- its `on` object (looked up) is about `work`;
- an input has type `step`;
- an input names an object about `work`, by `kinds`, or else by `kind`.

**Lint 7. A stop is offered wherever work is.** `[lint-7]`
- `views.<v>`: the view shows work and its `acts` lack `stop`. A view shows work when its object is about `work`, or its object has a `rows` field whose `kind` is an object about `work` with a `stopped` state.
- `views.<v>`: a `list` or `queue` view whose object is about `work`, where that object has no `stopped` state.
- `acts`: some view of this manifest has an object about `work`, and no act named `stop` is found in the manifest or the others.
- `<rows>.offers`, row by row: rows whose object is about `work` and has a `stopped` state, and none of whose `offers` is for the act `stop`. Here `<rows>` is the path of the rows, the part or the nest (§3.3, lint 14), and the object is the one the rows send.

**Lint 8. Every name says what a thing does, never who powers it.** `[lint-8]` A text says who powers it when its lower-cased form (`toLowerCase`) contains an entry of POWERED_BY, or the text matches `/\bgpt\b/i`. A problem is reported at:
- `manifest.id`, for the manifest's id;
- the name's path, for every name (§3.2);
- `words.<key>.<lang>`, for every word in the manifest's own `words`. The others' words are not checked.
- `objects.<o>.term`, `acts.<a>.entry`, `acts.<a>.joint` and `acts.<a>.boundary.receipt`;
- `<rows>.compute.<f>`, for each `when` and `value` of a value by cases too, in a view's rows and in every part and nest within them, at any depth (`views.<v>.rows.of[<i>].nest.<n>.compute.<f>`).

**Lint 9. No act declares a consequence below its floor, or below an act in force's class.** `[lint-9]` At `acts.<a>`, one problem at most:
- the declared consequence ranks below the act's floor (§7.1);
- otherwise, the declared consequence ranks below its held class (§7.4). That happens exactly when `inForce.classes` pins this act's name at a class ranked above the declared one.

And at `acts.<a>`: its `who` is `anyone` and its held class ranks `reaches-out` or above. An act with no mandate never reaches out, binds, or is about a person.

**Lint 10. The frame's own stay the frame's.** `[lint-10]`
- `views.<v>`: the view is not `frame`, and one of the kinds it draws (below) is an object (looked up) about `seat`, or is named `helper` or `model`. The kinds a view draws are its object, each `from` in its rows, each kind a look-up looks `in`, and each nest's `kind`, through every part and nest.
- `acts.<a>`: the frame is required for the act (§7.2), and the act is not `frame`.
- `views.<v>.acts`: a view that is not `frame` offers an act (looked up) that is `frame`.

**Lint 11. A seat is shown only beside its row's subject.** `[lint-11]`
- `objects.<o>`: an object with at least one `seat` field has no `subject`, or its subject is not one of its fields, or that field is neither `label` nor `text`.
- `views.<v>`: the view's `fields` include a `seat` field of its object (looked up; skipped if not found), the object has a `subject`, and the view's `fields` lack it.

A seat that orders rows is refused by lint 14.

**Lint 12. No heading's word is a state's word, in any language.** `[lint-12]` The headings are the manifest's own words whose key begins `field.`, `object.`, `view.`, `total.` or `grouping.`, except keys ending in `.empty`. For each heading and each language, a problem is reported at `words.<key>.<lang>` when:
- the word contains a character of Unicode category So or Sk (a tick, a star, a symbol modifier);
- or its read form equals the read form of some `state.*` word, in the same language, in the combined words.

The read form is the word after NFKC normalisation, then lower-casing, then removing every character that is not a letter (L), a number (N) or a mark (M). The reference lower-cases with `toLocaleLowerCase()`, which depends on the host's locale (§11).

**Lint 13. Every confirmed act says its sentence, and the sentence covers what a tap records.** `[lint-13]` This applies to every act that is held confirmed (§7.4).
- `acts.<a>`: the combined words have no `act.<a>.confirm`.
- `words.act.<a>.confirm.<lang>`: the sentence in that language lacks `{<input>}` for one of the act's slots. The slots are the act's inputs whose type is not `new-id`, not `compiler` and not a kept type, in the order the inputs are written (`confirmSlotsOf`). There is one problem per missing slot per language.

**Lint 14. Conditions are in the FEEL subset, read no seat, and always answer; and what rows give has its type.** `[lint-14]` §4 gives the rules for a condition. A problem is reported at the paths below. A condition's own problems are reported at its path, and must answer yes or no unless it says *any type*.

**The rows' walk.** The rows are walked for each view whose object is found, at `views.<v>.rows` (a view whose object is not found is skipped; one with no `rows` is refused by `[rows]`), and for each exchange's file whose object is found, at `exports.<x>.rows`, as a `list` view with the file's `object`, `fields` and `live`, no acts, no params and readers `every-seat`. The walk raises problems of three labels, `lint-14` unless marked `[rows]` or `[offers]`.

*A level* of rows has an *out kind*: the view's object at the top, a nest's `kind` in a nest.
- `<rows>`: the out kind is not found.
- When the level is a union, each part is walked at `<rows>.of[<i>]`. Then, at `<rows>.order`: an entry that some part does not give; or one that some part gives as an id of a kind about `seat`, or as a type that does not order (below). Otherwise the level is its one part.

*A part* draws from its *source*: its `from`, or else the out kind.
- `<part>`: the source is not found `[rows]` (and nothing more of the part is checked). `self` on a source not about `seat` `[rows]`.
- *What a part gives*, by name: `id` (an id of the source's kind); each field of the source but `rows` fields, with its type; each look-up, with its `take` field's type; each day, as a `label`; each computed field (below).
- `<part>.look.<n>` `[rows]`: `<n>` is a name already in scope (§4.4: `asOf`, `origin`, a param, `parent`, the source's fields with `id` and `state`); `on` is neither `id` nor a `ref` field of the source; a kind in `in` is not found; `by` is not a `ref` field of a kind looked in, or names another kind than `on` names; `take` is not a field of a kind looked in, is a `rows` field, or differs in type or kind between the kinds looked in; `sum` with a `take` that is not a `quantity`.
- `<part>.days.<n>` `[rows]`: `<n>` is a name already in scope or a look-up's name; `of` is neither `asOf` nor a `time` or `day` field of the source.
- `<part>.id`: the condition (any type). `<part>.when`: the condition.
- `<part>.state[<i>]`: `is` is not a state of the out kind. `<part>.state[<i>].when`: the condition.
- `<part>.compute.<f>` `[rows]`: `<f>` is neither sent (below) nor in the part's `order` nor in the union's `order`.
- Each computed value, at `<part>.compute.<f>` for a plain value and at `<part>.compute.<f>[<i>].value` for a case (whose `when` is a condition at `….when`). A value that is a bare path (`^[a-z][a-zA-Z]*(\.[a-z][a-zA-Z]*)*$`, and not `true`, `false` or `null`) naming a look-up, a day, or what reads through the source (`id`; `state`; a field; through a `ref` to its kind's fields, or through a `rule` to the rule's fields and its `hash`, to any depth; never into `rows`) is read as the row holds it. Every other value is a condition (any type). Then, when `<f>` is sent and is a field of the out kind:
  - a condition gives words, so a field whose type is not plain (below) is refused;
  - a path's value must fit the field (below).

  Otherwise the value only orders, and a path's value must order.
- `<part>.fields` `[rows]`, for each key sent: it is not a field of the out kind, or at the top not one of the view's `fields`; it is a `rows` field with no nest; it is not computed and the part does not give it; or what the part gives does not fit it.
- `<part>.present.<f>`: `<f>` is not sent `[rows]`; the condition.
- `<part>.order`: an entry the part does not give, or one it gives as a type that does not order. An id orders here.
- `<part>.nest.<f>`: `<f>` is not a `rows` field of the out kind (and nothing more of the nest is checked); its `kind` differs from the nest's; `<f>` is not sent `[rows]`. The nest is then walked as a level at `<part>.nest.<f>`, its out kind the nest's `kind`, with `parent` in scope (§4.4).
- `<part>.offers[<i>]` `[offers]`: the act is not one of the view's `acts`; `to` is not a `seat` field of the source; the act (looked up) is `named` and `to` is absent; the act is `host`'s; `role` does not read a `role` through the source; `row` on a source not about `seat`; a `role:<r>` in `by` names no role. `<part>.offers[<i>].when`: the condition, with `state` in scope.

*Sent* are the part's `fields`; when absent, the view's `fields` at the top, and in a nest every field of the out kind that the part gives or computes, with each `rows` field that has a nest. *Plain* types are `label`, `text`, `sticker`, `link`, `bool`, `version`, `role`, `step`, `class`, `consequence`, `helper`, `entry` and `source`. *A value fits* a field when: for a `ref` field, the value is a ref or an id whose kinds (non-empty) are all among the field's; for a plain field, the value is plain or an id; otherwise the value has the field's own type. *Types that order* are `label`, `text`, `role`, `time`, `day`, `version`, `state`, `entry`, `step`, `sticker`, `link`, `class`, `consequence`, `helper` and `bool`; a computed path's id orders too, unless it is a seat's outside a `frame` view.

After the walk, for each view: `views.<v>.offer` `[offers]`, an act that is not one of the view's `acts`; `views.<v>.whenEmpty` `[offers]`, an act of the view's `acts` that `offer` lacks: what an empty page draws is offered from the view itself.

For each total whose counted object is found:
- `totals.<t>.when`: the condition, over the counted object's fields read through refs (§4.4), its own `seat` fields refused by name.

For each input with `choose`:
- `acts.<a>.inputs.<i>.choose`, when any of these holds:
  - `view` names no view (looked up);
  - with `view`, `at` is not a `rows` field with a kind on the view's object;
  - without `view`, `at` is not a `rows` field of exactly one kind across every object of the manifest and the others;
  - the chosen object cannot be found.
- `acts.<a>.inputs.<i>.choose.when`: the condition's problems (yes or no), over the chosen object.

**Lint 15. Settings are changed by declared acts, and set-up steps are a list of what is left.** `[lint-15]`
- `settings.<s>`: its `act` is not found, or its `view` is not found.
- `setup.<s>`: `act` is given and not found; `view` is given and not found; or `after` is given and is the step itself, or is not another step of this manifest's `setup`.
- `setup.<s>.done`: `done.view` is not found.
- `setup.<s>.done.when`: the condition's problems (yes or no), with the scope of §4.4.

### 3.4 The format's own checks

**Every reference resolves.** `[refs]`
- `objects.<o>.fields.<f>`: a kind (from `kinds`, or else `kind`) names no object.
- `objects.<o>.moves`: a move is not `from -> to` (the grammar in §7.1), or its `from` or `to` is not one of the object's states.
- `objects.<o>.over`: an entry is not one of its states.
- `objects.<o>.madeBy`: a key is not one of its states.
- `objects.<o>.madeBy.<s>`: an act there is not found, or acts on another object (its `on` is not `<o>`).
- `objects.<o>.madeAt.<a>`: `<a>` is in no list of the object's `madeBy`, or the field it names is not a `time` or `day` field of the object.
- `objects.<o>.readers` · `objects.<o>.fields.<f>.readers`: `holding` names no act.
- `objects.<o>`: its id prefix is also another object's. Every object of the manifest and the others is compared, by name, so the problem can name an object of one of the others (§11).
- `acts.<a>`, when any of these holds:
  - `on` names no object;
  - the effect is not `from -> to`, or its `from` or `to` is not a state of that object;
  - `who` is a list and one of its roles is not found, or that role's `acts` lack this act;
  - `ruleFrom` does not name a `ref` input with a single `kind`, or that kind's object has no field of type `rule`;
  - an `exactlyOne` entry is not an input, or is not `optional`;
  - `samePerson` is set and no input has type `seat`.
- `acts.<a>.inputs.<i>`: a kind names no object.
- `acts.<a>.inputs.<i>.fills`: with `from: "choice"`, `input` names no input of this act, or names this input, or names one that declares no `choose`; or `field` is absent.
- `acts.<a>.inputs.<i>.fills`: with `from: "row"` or `"parent"` and a `field`, read from where the act is offered. *A site* is a part (or plain rows, or a nest) of a view of the manifest or the others whose `offers` name the act. It sends its `fields`; when absent, the view's `fields` at the top, and in a nest every field of its kind. The problem is reported when there are sites and none sends `field` (for `"row"`, the site's own; for `"parent"`, the rows it is nested in), or when there is no site and no object of the manifest or the others declares a field of that name.
- `roles.<r>`: an act is not found, or its `who` is not a list naming this role.
- `views.<v>`: its object is not found.
- `views.<v>.fields`: a field that is not one of the object's fields.
- `views.<v>.acts`: an act that is not found.
- `views.<v>.readers`: `holding` names no act.
- `views.<v>.opens`, when any of these holds:
  - the target view is not found;
  - the target's `params` lack `with`;
  - `from` is given and the object's field `from` is not a `ref` whose `kind` is `with`;
  - `from` is absent, the object is found, and it is not `with`.
- `views.<v>.whenEmpty`: an act that is not in the view's `acts`.
- `views.<v>.exchanges`: an entry that is not in the manifest's own `exchanges`.
- `views.<v>.slots.<slot>`: the field it names is not one of the object's fields.

**What a view's rows are computed from is read by at least the view's readers.** `[readers]` This applies to each view with `rows` whose object is found. One set of readers is *stricter* than the view's when it is set, is not `every-seat`, and either the view's readers are `every-seat` or the two `holding` values differ. The rows are walked as lint 14 walks them: each part of a union at `<rows>.of[<i>]`, each nest at `<part>.nest.<f>` over its kind. For each part whose source is found, at the part's path:
- the source's readers are stricter;
- a field of the source whose readers are stricter *appears* in one of the part's expressions: `id`, `when`, the `order` entries, the state rules' `when`, the computed values (and each case's `when` and `value`), the `present` conditions, the days' `of`, the look-ups' `on`, and the offers' `when`, `role` and `to`;
- a `ref` field of the source (or a `rule` field, read as the object named `rule`) is *read through* in an expression (its name, then `.`), and the object it names has stricter readers;
- a field of any object of the manifest or the others whose readers are stricter occurs just after a `.` in an expression, with no letter, digit or `_` after it.

And for each look-up, at `<part>.look.<n>`, the same test over each kind in `in` that is found, with `by` and `take` as the expressions.

A field *appears* when its name occurs with no letter, digit, `_` or `.` just before it and no letter, digit or `_` just after it. This is a textual test (§11).

**For a total**, at `totals.<t>`, when the counted object is found: the same test, where readers are stricter than the counted object's own (set, not `every-seat`, and the counted object's readers are absent, `every-seat`, or hold another act), and the expressions are `time`, `when` and the values of `keys`. Its three parts are a field of the counted object that appears; a `ref` field of the counted object read through to an object with stricter readers; and any object's field with stricter readers just after a `.`.

**Totals are counts, never of people, never of stops, and say when and where.** `[totals]` A total is refused:
- at `totals.<t>`: `counts` names no object, or `at` is not one of its states;
- at `totals.<t>`: `counts` is one of `deviation`, `exception`, `account`, `seat`, `mandate`, `invitation`;
- at `totals.<t>`: `at` is `stopped`, or contains `stop`.

When the counted object is found:
- `totals.<t>.time`: `time` is not a `time` field of the counted object. A `day` field is refused: a period is the day the time falls on where the business is;
- `totals.<t>.keys.period`: a key for `period`, which has no path of its own;
- `totals.<t>.keys.<g>`: `<g>` is not one of the total's `by`;
- `totals.<t>.by`, for each grouping in `by` other than `period` and `nothing`: its path (its key, or else the grouping's own name) does not read, through the counted object's fields and refs, a `ref` to the grouping's kind (`place` to an object named `place`, `tool` to `tool`). Without it nothing says at which row of the grouping a row is counted.

**Every view declares its rows.** `[rows]` At `views.<v>`: a view whose object is found has no `rows`. No code computes a view's rows. The other `[rows]` problems are marked in lint 14's walk.

**What a row offers, the view declares.** `[offers]` The `[offers]` problems are marked in lint 14's walk: an offer on a row, and the view's own `offer` and `whenEmpty`.

**Who signs is who the act says.** `[signs]` At `acts.<a>.signs`, a problem for each of these:
- `counterparty` signs an act whose boundary is `inside`;
- `host` is among the signers and `who` is not `host`, or `who` is `host` and `host` is not among them;
- likewise `person` and `who` `person`.

**An act that crosses the boundary is the engine's.** `[boundary]` At `acts.<a>`: an act whose boundary is a receipt, in a manifest of any kind. Such an act runs only through the engine's port, never as a manifest's own act. Lint 4's receipt rule is checked as well.

**What an act does is declared, and stays on its manifest's objects.** `[does]` These hold for every act of the manifest.

- `acts.<a>`: an act of a cartridge has no `does`.

Every check below applies to an act with `does`. In the core, `does` itself is refused at `acts.<a>.does`, and nothing more of it is checked.

*A path* is resolved through the act's inputs: its first WORD names an input. A `ref` or `new-id` input of one `kind` reads as a ref to that kind; one of several `kinds` reads as a ref of several, which goes no further. Each next WORD is a field (not a `rows` field) of the object the ref names, and a `ref` field reads on. A path that leaves this road names nothing.

At `acts.<a>.does`:
- the object the act makes (its effect is `-> to`) is not named by exactly one `new-id` input of kind `on`; or the object it moves is not named by exactly one `ref` input of kind `on`;
- it moves (`from -> to`) a kind that is not made (§3.1); or else its object is not one of this manifest's own objects;
- `does.work` is present and `rule` is not `"procedure"`; or `does.work` is absent and `rule` is `"procedure"`;
- `does.work` acts `on` work, and its checks have not exactly one `work` check; or it does not, and its checks have one;
- the act has `samePerson` and its checks have not exactly one same-person check; or it has one or more without `samePerson`;
- the act's `who` is `named` and its checks have not exactly one named check; or they have one or more and `who` is not `named`.

At `acts.<a>.does.work`:
- `opens`: `id` is not a `new-id` input of kind `work`; `procedure` is not a `ref` input of kind `procedure`; the act's `ruleFrom` is not `procedure`'s input; `title` is not a `label` input; `thing` is given and does not resolve to a ref of kind `thing`;
- `on`: the path does not resolve to a ref of kind `work`.

At `acts.<a>.does.checks[<i>]`:
- its `refuse` code is not declared in the `refusals` of the manifest or the others;
- state: the path does not resolve to a ref of a made kind, or a state in `in` is not that kind's;
- same: either path names nothing, or the two differ in type or kind, or they are neither refs nor seats;
- named: the field is not a `seat` field of the act's object;
- shape: the input is not a `label` or `text` input; or the shape is `one-of` and the input has no `oneOf`;
- unique: the name is not a field (not `rows`) of the act's object, or is no input of the act;
- same person: the input is not a `seat` input;
- accepted: `accepted` is not a `label` input; `of` is not a `ref` input of one kind that stands for the engine's engagements (§1.3).

*Values* are checked at `<values>.<f>`, each with the fields it may write, the inputs it reads and the act's words it may use:
- the field is not one it may write;
- an `input` names no input; its `else` names nothing;
- a `path` names nothing;
- an `act` word is not one the act gives: `now` and `by` always, `rule` with `does.work`, `samePerson` with the act's `samePerson`.

| Values | Fields it may write | Inputs it reads | Words |
|---|---|---|---|
| `acts.<a>.does.sets` | the act's object's fields, not `rows` | the act's | the act's |
| `acts.<a>.does.also[<i>].sets`, making a thing | `name`, `place`, `dueBy` | the act's | the act's |
| `acts.<a>.does.also[<i>].sets`, at a thing | `dueBy` | the act's | the act's |
| `acts.<a>.does.also[<i>].sets`, at a made kind | that kind's fields, not `rows` | the act's | the act's |
| `objects.<o>.follows[<i>].sets` | `<o>`'s fields, not `rows` (`[follows]`) | the followed act's | `now`, `by` |

At `acts.<a>.does.also[<i>]`:
- `makes`: `id` is not a `new-id` input of kind `thing`;
- `at`: the path does not resolve to a ref of one kind (nothing more is checked). Then:
  - a `thing`: `in` or `state` is given. A thing's state is the core's; another manifest only says when it falls due;
  - a made kind: it is not the manifest's own made kind; a state in `in`, or `state`, is not the kind's;
  - any other kind: it is the core's, and a cartridge's act does nothing to it.

At `acts.<a>.does.alone`:
- the act has no `samePerson`;
- otherwise, the named act is not this manifest's act on the same object, with `who` `named`, with `does`, and whose effect starts from this act's `to`;
- otherwise: this act's declared consequence ranks below the named act's held class (§7.4); the named act is held confirmed and this one is not; the named act's boundary is a receipt; the named act's helper is `no` and this one's is not; the named act has an accepted check.

**No act below a state's guard changes an object in that state.** `[state-guard]` *The guard* of a state of a kind is the highest held class (§7.4) among the acts, of the manifest and the others, that reach it: by their effect's `to`; by an `also` with `at` and `state` (the resolved kind); or by being listed under that state in the kind's `madeBy` (acts looked up). An act changes an object *from* the states it may stand in and *to* a state; for each of them whose guard ranks above the class it acts with, a problem is reported:

| Where | Class | From | To |
|---|---|---|---|
| `acts.<a>.does`, its own object, when the effect is `from -> to` or `-> to` | the declared consequence | none when it makes; else the states allowed by every state check whose path is exactly the input naming the act's own object, or every state when there is none | the effect's `to` |
| `acts.<a>.does.also[<i>]`, at a made kind, with `state` or non-empty `sets` | the declared consequence | `in`, or every state of the kind | `state`, if given |
| `objects.<o>.follows[<i>]`, with non-empty `sets` and the followed act found | the followed act's held class | `in`, or every state of `<o>` | none |

The effect's `from` does not stop a host running an act from another state, so only a state check narrows the states an act may change an object from.

**An object follows another's act only when a declared act makes it.** `[follows]` At `objects.<o>.follows[<i>]`:
- the manifest is the core, or `<o>` is not made;
- `act` is not found; or `at` is not a `ref` field of `<o>` to the followed act's `on`;
- a state in `in` is not one of `<o>`'s.

Its `sets` are checked as values (above).

**What stands for the engine's is declared, and asked of it only so.** `[engine]`
- `objects.<o>.engine`: the manifest is the core, or `<o>` is not made; with `engagement`, the field is not a `label` field of `<o>`; with `milestones`, that field is not a `label` field, or `of` is not a `ref` field of `<o>` to a kind that stands for the engine's engagements.
- `views.<v>` or `exports.<x>`: it is `live`, and none of the kinds it draws (its object, each `from` and each nest's `kind`, through every part and nest) has an `engine`.
- `acts.<a>`, for an act with a `joint`: the joint is not one of the engine's joints (§1.9), and nothing more is checked; the act's `on` (looked up) does not stand for milestones, and nothing more is checked; the act's input named as the object's `milestones` field is not a `label` input (the engine's answer fills it); the act's input named as the object's `of` field is not a `ref` input of the same kind as that field; the act has no `new-id` input of its own `on` kind.

**An exchange's file writes no seat.** `[exports]`
- `exports.<x>`: `<x>` is not one of the manifest's `exchanges`; the object is not found (nothing more is checked); a kind it draws (its object, each `from`, each kind a look-up looks `in`, each nest's `kind`) is about `seat`.
- `exports.<x>.fields`: a field that is not a field of the object, or is a `rows` field; a `seat` field.
- Its rows are walked as lint 14 says.
- `csv`, at `exports.<x>.columns`: a header written twice; an `is` that is not `id`, not `state`, not a field the file sends, and not `<f>.id` or `<f>.title` of a sent `ref` field `<f>`.
- `ics`, at `exports.<x>.fields`: the fields are not exactly `uid`, `date`, `summary`, `description`, in that order.

**A name is one manifest's.** `[names]` A host loads a manifest beside others. A name two of them declare would be read as whichever came first, and a word written again would change another manifest's sentence on every page that draws it. So:
- `<part>.<name>`, for `objects`, `acts`, `roles`, `views`, `totals`, `settings`, `setup` and `exports`: one of the others declares the same name;
- `exchanges.<x>`: one of the others lists the same exchange;
- `words`: a key of the manifest's own words is also in `othersWords`. There is one problem per key, and every problem is reported at `words`.

**A refusal code is one manifest's.** `[refusals]` At `refusals.<code>`: one of the others declares the same code.

**Every word is written.** `[words-written]` At `words`, one problem for each key of `wordKeysOf` (§5.3) that is in neither the manifest's words nor `othersWords`.

### 3.5 Problems that come together

One change often breaks more than one rule. The conformance cases list every label they raise. These pairs were checked against the reference:

- A receipt boundary on an act declared `routine` raises lint 4, lint 9 and `boundary`.
- An input of type `class` on a confirmed act raises lint 9 (the floor becomes `about-a-person`), lint 13 (a new slot) and `words-written` (the new `field.<input>`).
- A table that pins an act above its declared class raises lint 9. When the pin reaches out and the act has no sentence, it also raises lint 13 and `words-written`.
- An act listed as confirmed in force, or given two signers, with no sentence raises lint 13 and `words-written`.
- An object made about `work` raises lint 6 (every act with a `null` rule) and lint 7.
- An act the frame is required for (§7.2), not declared `frame`, that a helper does or prepares raises lint 4 and lint 10.
- A view or a total that groups by a WORD naming no kind raises lint 3 and `words-written` (the new `grouping.<g>`).
- A view added with no `rows` raises `rows`, beside whatever else it breaks.
- A key added to a view's `fields` that its object lacks raises `refs` and `rows` (the rows send it from nowhere).
- A cartridge linted without the module it stands on raises lint 3 (its total groups by the module's kind), lint 14, `refs` and `words-written`.
- Every new name needs its word, so `words-written` comes with it unless the words are added. A new input of a declared act needs its `field.<input>` word the same way.

---

## 4. Conditions

### 4.1 Where they are

A manifest writes conditions in these places:
- in rows (a view's, or an exchange's file's): `id`, `when`, a state rule's `when`, a `compute` value and each case's `when` and `value`, a `present` condition, and an offer's `when`;
- each of these again inside every part of a union and every nest;
- a total's `when`;
- an input's `choose.when`;
- a set-up step's `done.when`.

A condition decides which rows a seat is shown, in what order and in what state, and which rows a total counts. **A condition never narrows by who somebody is.** A condition on a person (who opened a row, who holds it) would be a filter by a person. §4.5 says how this is held.

### 4.2 The language, and how it differs from the FEEL subset

A condition is one expression in the FEEL subset of [feel-subset.md](feel-subset.md). It is checked by `@kashscript/predicate`'s `checkFeel`. The parser holds 2,048 UTF-8 bytes and a nesting depth of 32. There is no second language. These are the differences:

1. **The names in scope are the manifest's** (§4.4), not a rule's claims and parameters.
2. **A computed value may answer any type.** It is checked with `yesNo: false`. Every other condition must answer yes or no.
3. **Seats** follow §4.5.
4. **`you` is refused.** It is in scope only when choosing among seats, so that it can be refused by name.
5. **Size is checked twice.** The reader allows 2,048 UTF-16 code units, then the parser allows 2,048 UTF-8 bytes. A condition passes only when both hold, so a long Urdu condition can pass the reader and fail lint 14.

Everything else follows feel-subset.md: the refused forms (`now()`, `today()`, `for`, `if`, functions outside the list, and so on), the static type check, and three-valued logic.

### 4.3 Types

The static type each field type has inside a condition (`staticTypeOf`):

| Field type | Static type |
|---|---|
| `time`, `day` | date and time |
| `version` | number |
| `bool` | boolean |
| `ref` | context `{ id: string, title: any }` |
| `seat` | **a seat**: an empty context, opaque. Nothing can be read through it |
| `rule` | context `{ id: string, hash: string }` |
| `mandate` | context `{ id: string, hash: string, acts: list of string, until: string }` |
| `quantity` | context `{ value: number, unit: string }` |
| `acts` | list of string |
| `standards` | list of context `{ title: string, sha256: string }` |
| `rows` | a list of contexts of the nested kind's fields (with `id` and `state`), typed two levels down. A `rows` field whose kind is not found, or that is more than two levels down, is a list of `{ id: string, state: string }` |
| every other type | string |

An object's fields as a condition reads them (`fieldTypesOf`) are `id` (string), `state` (string) and each field by its static type, except that for an object with `about: "seat"`, `id`, `name` and `key` are omitted from both `fieldTypesOf` and runtime `rowsAsFeel` so no condition over a seat view can filter by a person's chosen name, passkey or seat id.

**Refs followed** (`followedTypesOf`). Rows and totals read an object's fields further, two hops through refs:
- `id`, `state` and each field by its static type, with the same omissions for an object about `seat`;
- a `rows` field is not read at all. What is nested is declared, and drawn by the host;
- a `ref` of one `kind` that is found reads as a context of that kind's fields, read the same way one hop less, with `id`. When that kind is about `seat`, the field is a seat;
- a `ref` of several kinds, or whose kind is not found, reads as `{ id, state }`; past the second hop, a `ref` reads as `{ id }`;
- a `rule` field reads as the fields of the object named `rule`, one hop less, with `id` and `hash`, or as `{ id, hash }` when there is no such object or no hop is left.

### 4.4 Scopes

| Condition | Names in scope | Seat fields refused by name |
|---|---|---|
| in a part of rows: `id`, `when`, state rules, `compute` and its cases, `present` | `asOf` (date and time), `origin` (string), each of the view's `params` (string), `parent` in a nest, then the source's fields with refs followed (§4.3). A field shadows an earlier name of the same spelling. Then each look-up's name, as its `take` field's static type (a `ref` to a kind that is found reads as that kind's fields one hop less, with `id`), and each day's name, a string. A look-up or a day never takes a name already in scope (`[rows]`) | the source's `seat` fields |
| an offer's `when` | as above, with `state` the row's own once derived | the source's `seat` fields |
| inside `nest.<f>` | as above over the nest's source, and `parent`: a context of the outer part's source fields, refs followed, with `id` and `state` | the nest's source's `seat` fields |
| a total's `when` | the counted object's fields with refs followed, with `id` and `state`. No `asOf` and no `origin` | the counted object's `seat` fields |
| `choose.when` | `asOf`, `origin`, then the chosen object's fields with `id` and `state` (`fieldTypesOf`); plus `you` (boolean) when the chosen object is about `seat` | the chosen object's `seat` fields, and `you` |
| `done.when` | `rows`: a list of contexts of the done view's object's fields with `id` and `state` (`fieldTypesOf`). On an object about `seat`, only `{ state }`: a set-up step counts seats or checks their state, never reads a seat's role, name, key or id. When the view or its object is not found, `{ id, state }`. And `asOf` | none |

### 4.5 Seats

- **Refused by name.** In the scopes above that refuse seat fields, a condition that reads one of them at the top level is refused, even as `lentBy != null`.
- **Elsewhere, a seat is there or not.** A seat can also be reached through a ref, through `parent`, through nested rows, or through a set-up step's `rows`. There it may be used only in these ways:
  - compared with `null` by `=` or `!=`;
  - as the target of a path, a filter or an index;
  - as the list a quantifier walks;
  - inside `count(…)`.

  Anything else that uses a value carrying a seat is refused. That covers comparing two seats, `in`, `between`, arithmetic, a list literal, and any other function (`distinct values(rows.openedBy)` counts people).
- **Where conditions run**, a seat is an empty context, so two seats are always alike. A condition that slipped past the lint still reads no person and no relation between people.

### 4.6 Evaluation

A page or a host that evaluates conditions uses:
- `evaluateCondition(src, vars)`: null on any error of the condition's own, or when the step budget ends. Only `true` is met;
- `rowsAsFeel(rows, object)`: each declared field read by its type; a seat is an empty context, and an undeclared field is not read;
- `toFeel(decl, value)` and `fromFeel(value)`: one value each way;
- `feelOfJson(json)`: plain JSON, where an instant stays a string.

A checker does not evaluate. It only checks.

**What the runtime could not do is no answer** (0.1.0-alpha.6). Where it has no memory for a step, its own error is thrown, by these and by a condition's check: a condition there was no room to answer is not one that is not met, and one there was no room to read has no problem of its own. A page asks again.

A number written in a condition has the bound every rule's has ([feel-subset.md](feel-subset.md) v1.1): at most 34 significant digits, in at most 64 characters. A longer one is a problem of the condition's (lint 14).

---

## 5. Words

### 5.1 Languages and documents

Every word a person reads is written in three languages: `en` (English), `ur` (Urdu) and `ur-Latn` (Urdu in Latin letters). Each language has one **words document**:

| Member | Value |
|---|---|
| `v` | exactly `"words/1"` |
| `lang` | `en`, `ur` or `ur-Latn` |
| `words` | an object: key → word. Each word is a string whose trimmed form is not empty. Keys are not checked |

The document is closed, and all three members are required (`readWordsDoc`). Its problems are `"<key>" is not in the format`, `the format is words/1`, `lang is one of en, ur, ur-Latn`, `words is an object of strings by key`, `words.<key>: empty` (also for a word that is not a string), and `a words document is an object`.

### 5.2 Hashes and the merged table

The manifest's `words` holds each document's words hash (§0.4). The publisher's one signature therefore covers every word in every language, and a renderer fetches only the language it draws. A checker is given the three documents and checks two things in turn:

1. **The hashes** (`checkWordsHashes`). For each language, the document must be present and must read (§5.1), and its words hash must equal the manifest's value. Every language is checked, and the problems are collected:
   - `no <lang> words document`;
   - `<lang>: <the reading problem>`;
   - `the <lang> words are not the ones the manifest names`.
2. **The table** (`wordsTableOf`). The en keys are the reference. Each document's `lang` must be its own slot's, and each must have exactly the en keys. The problems are `no <lang> words document`, `the <lang> document says it is <x>` and `the <lang> words differ from the en keys (missing: …)(extra: …)`.

   The result is the merged table: key → `{ en, ur, "ur-Latn" }`.

A document with the wrong `lang` passes the hash check only when the publisher signed its hash in that slot. The table check then refuses it.

### 5.3 The keys a manifest writes

Words are looked up by convention, so the manifest never repeats a key. `wordKeysOf(manifest, others, inForce)` returns the sorted, de-duplicated keys a manifest must write. Each must be in the combined words (`[words-written]`).

| Key | For |
|---|---|
| `object.<o>` | each object, except one only an exchange's file writes (below) |
| `field.<f>` | each field of each such object, and each input of each act. One key serves every field and input of that name |
| `state.<o>.<s>` | each state of each such object |
| `act.<a>` | each act |
| `act.<a>.confirm` | each act held confirmed (§7.4), so the acts in force change this list |
| `role.<r>` | each role |
| `view.<v>` and `view.<v>.empty` | each view |
| `total.<t>`, `setting.<s>`, `setup.<s>` | each total, setting and set-up step |
| `exchange.<x>` | each entry of the manifest's `exchanges` |
| the refusal's key | each value of `refusals` |
| `class.<c>` | the four deviation classes |
| `consequence.<c>` | the six consequences |
| `helper.<h>` | the three helper modes |
| `grouping.<g>` | the five groupings, and each `groupBy` of a view and each entry of a total's `by` |

The last four rows hold 18 keys that every manifest needs (4 classes, 6 consequences, 3 modes, 5 groupings), and a `grouping.<g>` for each kind a view or a total groups by. A cartridge may take them, and any key it shares with a module, from the module's words through `othersWords`. A key written in both is refused by `[names]` (§3.4), so a cartridge writes only keys no manifest it stands on writes.

**An object only an exchange's file writes** is an object of the manifest that some `exports` entry names as its `object`, and that nothing else of the manifest names: no view's object, `from` or nest `kind`, no act's `on` or input `kind`, no total's `counts`, and no field's `kind` or `kinds`. Such an object is never drawn, so it carries no words.

The comment at the head of `format.ts` lists `input.<act>.<input>`. The code requires `field.<input>`, and also `exchange.<x>`, which the comment does not list (§11).

### 5.4 A confirmed act's sentence

`act.<a>.confirm` is the sentence shown when a person confirms the act. It holds a slot `{<input>}` for each input a tap records (lint 13): every input except `new-id`, `compiler` and the kept types. Example: `Lend {tool}, back by {dueBack}.`

### 5.5 The word lists

These lists are part of the format. Each is matched as §3.2 says.

- **PERSONAL_WORDS** (lint 1): phone, telephone, mobile, email, whatsapp, cnic, passport, birthday, birth, dob, gender, religion, sect, caste, tribe, ethnicity, nationality, health, diagnosis, salary, residence, home, father, mother, husband, wife, spouse, parent, family.
- **SEAT_FIELDS** (lint 1): role, name, key, mandate.
- **SCORE_WORDS** (lint 2): score, scores, scoring, rank, ranks, ranking, rankings, rating, ratings, stars, percentile, percentiles, percent, percentage, ratio, rate, conformance, compliance, productivity, speed, velocity, utilisation, utilization, point, points, leaderboard, streak, streaks, karma, performance, accuracy, efficiency, grade, grades, duration, elapsed, throughput, kpi, kpis, metric, metrics.
- **SCORE_JOINED** (lint 2): conformance, productivity, leaderboard, percentage, percentile, utilisation, utilization, deviationcount, errorcount, mistakecount, stopcount, errorrate, completionrate, stepsperhour, minutestaken, secondstaken, timetaken, tardiness, lateness.
- **COUNT** (lint 2): count, counts, total, totals, tally, number, num.
- **COUNTED** (lint 2): error, errors, deviation, deviations, mistake, mistakes, miss, misses, late, lateness, stop, stops, exception, exceptions.
- **POSITION_WORDS** (lint 3): position, positions, location, locations, latitude, longitude, lat, lng, lon, coord, coords, coordinate, coordinates, geo, geolocation, gps, altitude, heading, whereabouts, geohash, latlng, latlon, lnglat.
- **POSITION_JOINED** (lint 3): latitude, longitude, geohash, coordinate, geolocation, latlng, latlon, lnglat, pluscode, what3words.
- **PERSON_WORDS** (lint 3, params and groupings): seat, actor, person, by, people, user, member, doer, worker.
- **MONEY_WORDS** (lint 5): balance, balances, payout, payouts, split, splits, fee, fees, escrow, escrowed, commission, commissions, wallet, custody, cost, costs, costing, price, prices, pricing, valuation, valuations, till, tills, tax, taxes, taxation, deduction, deductions, salary, salaries, payroll, wage, wages.
- **MONEY_JOINED** (lint 5): payout, escrow, balance, commission, heldamount, platformcut, servicecharge, takerate, unitcost, costprice, totalcost, unitprice, saleprice, valuation, stockvalue, cashdrawer, generalledger, taxfiling, deduction, salary, payroll.

  These two are closed values of the format. A manifest keeps quantities, counts and requests, never money held, routed or cut, and never a valuation, a price, a cost, a till, a ledger of accounts, a tax filing, a deduction or a wage. `salary` is also a personal word (lint 1).
- **POWERED_BY** (lint 8): oreoasis, duedale, kashscript, indusland, indorania, chakor, hudhud, neuron, claude, anthropic, openai, chatgpt, gpt-, gemini, mistral, llama, deepseek, qwen, kimi, ہدہد. A text also says who powers it when it matches `/\bgpt\b/i`, reported as `gpt`.

  **POWERED_BY holds product names on purpose.** It is a list of words a manifest may not use to say who powers it: the ecosystem's parts and products, and the providers of models. None of its entries is an identifier, and nothing in this format is named by them.

The exported names are `SEAT_FIELDS`, `POWERED_BY` and `PERSON_WORDS`. The other lists are internal to `lints.ts`, and the functions that read them are exported: `scoreWordIn`, `positionWordIn`, `moneyWordIn`, `personalWordIn`, `poweredByIn`, `wordsOf` and `namesOf`.

---

## 6. The signature and the trusted list

### 6.1 Signing

`signManifest(manifest, { keyid, privateKey, publicKey })` refuses when `manifest.publisher` is not exactly `keyid`. It then signs the JCS bytes of the manifest under `application/vnd.kash.module-manifest+json`, as §0.6 says, and returns the envelope with one signature.

### 6.2 Checking a manifest that arrived from outside

`checkSignedManifest(envelope, { words, trusted, inForce, others?, othersWords? })` runs these stages in order. **The first stage that fails stops the check**, and only its problems are returned.

| # | Stage | It fails when | The reference's problem |
|---|---|---|---|
| 1 | envelope | `payloadType` is not exactly `application/vnd.kash.module-manifest+json`, or there is not exactly one signature | `a manifest is one envelope of its own type, signed once` |
| 2 | payload | the payload is not base64 (§0.4), or its bytes are not UTF-8 (decoded strictly; a leading byte-order mark is dropped), or the text is not JSON | `the envelope does not hold JSON` |
| 3 | reader | `readManifest` (§2) finds problems | the reader's problems |
| 4 | key | the manifest's `publisher` is not exactly the signature's `keyid`, or the keyid names no key (§0.5) | `a manifest is signed by the self-certifying key its publisher names` |
| 5 | trusted | the keyid is not on `trusted`, compared as exact strings | `its publisher is not one this release trusts: …` |
| 6 | signature | the signature does not verify over `PAE(payloadType, payload bytes)` under the key the keyid names (§0.7) | `the publisher's signature does not verify` |
| 7 | words | `checkWordsHashes` (§5.2) finds problems | its problems |
| 8 | words table | `wordsTableOf` (§5.2) finds problems | its problems |
| 9 | lints | `lintManifest` (§3), with `others`, the table from stage 8, `othersWords` and `inForce` | the lints' problems |

On success it returns `{ ok: true, manifest, words }`, where `words` is the merged table. It throws a `TypeError` when `inForce` is missing (§7).

**It names no problem of the envelope's for what the runtime could not do** (0.1.0-alpha.6). Where the runtime has no memory for a step, its own error is thrown; where it has not the algorithm of the publisher's key, an error whose code is `ALG_UNAVAILABLE`. Nothing was judged then, so a caller neither refuses the manifest nor takes it.

At stage 6 the reference verifies with attest's `verifyEnvelope`, which also verifies a P-256 key's ES256 signature: DER-encoded, low-S. The one signature must be the publisher's.

### 6.3 The trusted list

"Signed by the publisher it names" is true of any stranger's manifest, so by itself it proves nothing. **The publishers a host trusts are its own list, carried in its release.** The list is never read from a manifest. A validly signed manifest whose publisher is off the list is refused at stage 5.

A host may keep a practice publisher whose key is public on purpose. Such a key stands behind nothing real, and a production host leaves it off its list. This package ships no publisher and no key.

The list is compared as exact strings, so a host lists each publisher in the spelling its manifests use. did-kash.md §2(4) says that two spellings of one key are one party. This check does not follow that (§11).

### 6.4 What the check does not hold

- **The payload need not be canonical.** The checker parses whatever was signed. A payload that is not the JCS form of its own value, or that repeats a member name, passes if it reads (§11).
- **Other members of the envelope or of a signature are ignored.**
- **A malformed envelope can make the reference throw instead of answer.** This happens when `signatures` is missing or is not an array, or when the one signature is `null` (§11).

---

## 7. The acts in force

The rules of lint 9 and lint 13 do not change from one checker to the next. What changes is the table of acts already in force for whoever checks. **The package holds no such table. Every check that reads one takes it as an input, with no default.**

### 7.1 The floor of what an act does

An act's class is the publisher's word, but **what an act does gives it a floor no declaration can lower.** The floor is read from types and shapes, never from an act's name, because a hostile manifest chooses its names. Start at `read` and raise the floor (`classFloor`):

- to `binds`, for an input whose type is one of `passkey`, `mandate`, `mandate-citation`, `basis`, `engine`, `helper-key`, `allowance`;
- to `about-a-person`, for an input of type `class`;
- to `about-a-person`, for a `ref` input whose `kinds` (or else `kind`) include `deviation` or `exception`;
- to `reaches-out`, when the boundary is a receipt;
- to `binds`, when the act is on `rule`, `model` or `helper`.

With the object known (`classFloorOn`), an act on an object about `seat` has a floor of at least `binds`.

The **effective class** (`effectiveClass`) is the higher of the declared class and the floor.

**The effect grammar** (`statesOfEffect`), used for an act's `effect` and an object's `moves`: the trimmed text matches `^(?:([a-z][a-z-]*)\s+)?->\s+([a-z][a-z-]*)$`. The first group is `from` (absent when the act makes the object), and the second is `to`.

### 7.2 The frame

The frame is the renderer's own part of the screen. **The frame is required** for an act (`frameRequired`) when any of these holds:
- its object is about `seat`;
- it is on `helper`, `model` or `invitation`;
- an input's type is one of the seven binding types above, or `invitation`.

The frame is required for a view (`frameViewRequired`) whose object is about `seat` or is `helper` or `model`. Lint 10 holds both, and for a view it reads every kind the view draws, not only its object (§3.3).

### 7.3 The table

```json
{ "classes": { "<act name>": "<consequence>" }, "confirmed": [ "<act name>" ] }
```

- **`classes`:** the class each act in force is pinned at.
- **`confirmed`:** the acts in force that are confirmed today.

`readInForce(value)` reads a table from JSON strictly, and throws on anything else:
- the value is a plain object (its prototype `Object.prototype` or none) with exactly the two members `classes` and `confirmed`;
- `classes` is a plain object too (so a `Map` is refused, never read as empty), and each of its names is a non-empty string pinned at one of the six consequences. The class is tested as an own member of the rank table, so `"toString"` is refused;
- `confirmed` is an array of non-empty strings, each named once.

Act names in the table are not tested against NAME. **`NONE_IN_FORCE`** is the frozen `{ classes: {}, confirmed: [] }`, for a reader with no acts in force.

The table is the host's data. Its renderer keeps its own copy of the manifests in force for it, as a literal, so no later manifest, however validly signed, can lower an act's class or drop its confirmation. The table is never read from a manifest under check. **Every check that takes it holds it to `readInForce`'s shape** (`lintManifest`, `checkSignedManifest`, `wordKeysOf`, `heldClass` and `heldConfirm`): a missing table, and any table `readInForce` would refuse (a `Map` or a `Set`, a class outside the six, an act that is not a string), throws the same `TypeError`, *The acts in force are the checker's own input: pass NONE_IN_FORCE when there are none.*, before anything is read. A table of the right shape is read as `readInForce` reads it. No verdict on a table read from JSON moves (2026-12-14, OS-11t).

### 7.4 Held class and held confirmation

- **The held class** (`heldClass`) is the highest of the effective class and the class `inForce.classes` pins for the act's name, when the table has that name as an own member. A manifest that reshapes an act in force, for example by making it act on another object, leaves its shape no floor, and the pin still holds.
- **Confirmed by shape** (`confirmOf`) means any of these:
  - the effective class ranks `reaches-out` or above;
  - the act has two or more `signs`;
  - the state its effect makes (`to`) has a `madeBy` list of two or more acts, looked up across the manifest and the others: the second signature of a hand-off.

  The stop is `anyone`'s, routine, signed once and completes nothing, so it is never confirmed. That holds by its shape, not its name.
- **Held confirmed** (`heldConfirm`) means any of these:
  - the act's name is in `inForce.confirmed`;
  - its held class ranks `reaches-out` or above;
  - it is confirmed by shape.

### 7.5 What the table changes

- **Lint 9** refuses an act declared below a pinned class (§3.3), and an `anyone` act whose held class reaches out.
- **`[state-guard]`** takes each act's held class as the guard of the states it reaches (§3.4), so a pin can raise a guard.
- **Lint 13** demands a sentence for every act held confirmed. A table can make an act held confirmed in two ways: by listing it in `confirmed`, or by pinning it at `reaches-out` or above.
- **`wordKeysOf`** adds `act.<a>.confirm` for every act held confirmed, so `words-written` refuses a manifest that lacks it.

**The same manifest can pass with `NONE_IN_FORCE` and fail with a table.** The worked example (§9.4) shows it. A pin below the declared class changes nothing.

---

## 8. What a host keeps

Up to 0.1.0-alpha.1 the package also held a host's own rules: how rows are computed from a ledger, how readers hide rows and fields from a seat, how an offer is built and checked before it leaves a host, which objects an act's data names, and the compiler of a procedure's steps (`procedure-steps/1`). **Since 0.1.0-alpha.2 it ships none of them.** They are the host's, and this format states no rule for them.

So the package holds what a checker needs and a page reads: the format, the reader, the lints, the conditions and their evaluation (§4.6), the floor of an act's class with the acts in force as input (§7), the words, the hash and the signature. A host keeps, in its own code:
- the rows it computes for a view or an exchange's file, from the declaration and its ledger;
- the readers: which rows, fields and totals a seat may read, and which acts it may be offered;
- the offers it sends with a row, including what the engine asks a person for its joints (§1.9);
- the objects an act's data names, and the kinds their ids name;
- the compiler of a procedure's steps;
- the classes and confirmations of its own core acts, and its trusted list (§6.3).

A host's rows and offers are drawn by a page as the host sends them. Nothing in this text tells a page how to compute them, and no conformance case tests them.

---

## 9. Worked example

Every value below was printed by the reference's source on 2026-12-14 and recomputed by a separate script that uses only Node's built-ins. **No private key bytes are printed here.**

### 9.1 The key

- **The seed** is `SHA-256(UTF-8("module-manifest/2 worked example"))`, the 32-byte Ed25519 seed (RFC 8032 §5.1.5). It is not printed. Anyone can derive it, so this key stands behind nothing.
- **Public key (hex):** `c5d7a2ef311546950a9f8923744eea91414d79a8220fdcf060dbd1d5000a19d9`
- **did:key:** `did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ`
- **did:kash:** `did:kash:EKJ2XwdkkEiiutUCuzrVEn48B4jPvmnqS7rQG3FtVxX2`, the same key's other spelling

### 9.2 The words

Here are the three documents in their JCS form, which are the hashed bytes. There are 36 keys, the ones `wordKeysOf` requires (§5.3).

```json
{"lang":"en","v":"words/1","words":{"act.tool.add":"Add a tool","act.tool.lend":"Lend","act.tool.lend.confirm":"Lend {tool}, back by {dueBack}.","act.tool.return":"Take back","class.at-risk":"At risk","class.error":"Error","class.improvement":"Improvement","class.reckless":"Reckless","consequence.about-a-person":"About a person","consequence.binds":"Binds","consequence.prepare":"Prepares","consequence.reaches-out":"Reaches out","consequence.read":"Reads","consequence.routine":"Routine","field.dueBack":"Due back","field.lentAt":"Lent on","field.lentBy":"Lent by","field.name":"Name","field.tool":"Tool","grouping.nothing":"No grouping","grouping.period":"By period","grouping.place":"By place","grouping.procedure":"By procedure","grouping.thing":"By thing","helper.does":"A helper does it","helper.no":"No helper","helper.prepares":"A helper prepares it","object.tool":"Tool","role.keeper":"Keeper","state.tool.in":"In the room","state.tool.lent":"Lent out","total.tools-lent":"Tools lent","view.tools":"All tools","view.tools.due":"Tools due back","view.tools.due.empty":"Nothing is due back.","view.tools.empty":"No tools yet."}}
```

```json
{"lang":"ur","v":"words/1","words":{"act.tool.add":"اوزار شامل کریں","act.tool.lend":"ادھار دیں","act.tool.lend.confirm":"{tool} ادھار دیں، واپسی {dueBack} تک۔","act.tool.return":"واپس لیں","class.at-risk":"خطرے میں","class.error":"غلطی","class.improvement":"بہتری","class.reckless":"بے احتیاطی","consequence.about-a-person":"کسی شخص کے بارے میں","consequence.binds":"پابند کرنا","consequence.prepare":"تیاری","consequence.reaches-out":"باہر رابطہ","consequence.read":"پڑھنا","consequence.routine":"معمول کا کام","field.dueBack":"واپسی کی تاریخ","field.lentAt":"ادھار کی تاریخ","field.lentBy":"ادھار دینے والا","field.name":"نام","field.tool":"اوزار","grouping.nothing":"کوئی گروہ نہیں","grouping.period":"مدت","grouping.place":"جگہ","grouping.procedure":"طریقہ کار","grouping.thing":"چیز","helper.does":"مددگار کرتا ہے","helper.no":"مددگار نہیں","helper.prepares":"مددگار تیار کرتا ہے","object.tool":"اوزار","role.keeper":"نگران","state.tool.in":"کمرے میں","state.tool.lent":"ادھار پر","total.tools-lent":"ادھار دیے گئے اوزار","view.tools":"سب اوزار","view.tools.due":"واپسی کے منتظر اوزار","view.tools.due.empty":"کوئی اوزار واپسی کا منتظر نہیں۔","view.tools.empty":"ابھی کوئی اوزار نہیں۔"}}
```

```json
{"lang":"ur-Latn","v":"words/1","words":{"act.tool.add":"Auzaar shaamil karein","act.tool.lend":"Udhaar dein","act.tool.lend.confirm":"{tool} udhaar dein, wapsi {dueBack} tak.","act.tool.return":"Wapas lein","class.at-risk":"Khatre mein","class.error":"Ghalti","class.improvement":"Behtari","class.reckless":"Be-ehtiyaati","consequence.about-a-person":"Kisi shakhs ke baare mein","consequence.binds":"Paaband karna","consequence.prepare":"Tayyari","consequence.reaches-out":"Bahar raabta","consequence.read":"Parhna","consequence.routine":"Mamool ka kaam","field.dueBack":"Wapsi ki tareekh","field.lentAt":"Udhaar ki tareekh","field.lentBy":"Udhaar dene wala","field.name":"Naam","field.tool":"Auzaar","grouping.nothing":"Koi giroh nahin","grouping.period":"Muddat","grouping.place":"Jagah","grouping.procedure":"Tareeqa-e-kaar","grouping.thing":"Cheez","helper.does":"Madadgaar karta hai","helper.no":"Madadgaar nahin","helper.prepares":"Madadgaar tayyar karta hai","object.tool":"Auzaar","role.keeper":"Nigraan","state.tool.in":"Kamre mein","state.tool.lent":"Udhaar par","total.tools-lent":"Udhaar diye gaye auzaar","view.tools":"Sab auzaar","view.tools.due":"Wapsi ke muntazir auzaar","view.tools.due.empty":"Koi auzaar wapsi ka muntazir nahin.","view.tools.empty":"Abhi koi auzaar nahin."}}
```

| Language | Bytes | Words hash |
|---|---|---|
| en | 1,137 | `feef833b7f841d6684340ac1ee2420df8055824ea2c301e77d52f21cfcbf15a1` |
| ur | 1,536 | `568811f58acd78866b0de5f44912616990c4e96503d2c1e47d6d0c909a48924d` |
| ur-Latn | 1,295 | `e3d69d689e10aeb1bbbca613d6a7aef51df6949ca7f1f05753e46d777a78f490` |

### 9.3 The manifest and its envelope

The module `tool-room` keeps tools that are lent and given back:

```json
{
  "format": "module-manifest/2",
  "id": "tool-room",
  "version": 1,
  "kind": "module",
  "publisher": "did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ",
  "requires": [],
  "objects": {
    "tool": {
      "about": "thing",
      "id": "tool",
      "fields": { "name": { "type": "label" }, "dueBack": { "type": "day" }, "lentBy": { "type": "seat" }, "lentAt": { "type": "time" } },
      "states": ["in", "lent"],
      "moves": ["-> in", "in -> lent", "lent -> in"],
      "term": "Kept while the tool room keeps the tool.",
      "subject": "name"
    }
  },
  "acts": {
    "tool.add": {
      "version": 1, "on": "tool",
      "inputs": { "tool": { "type": "new-id", "kind": "tool" }, "name": { "type": "label" } },
      "effect": "-> in", "consequence": "routine", "boundary": "inside", "who": ["keeper"],
      "helper": "prepares", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2"
    },
    "tool.lend": {
      "version": 1, "on": "tool",
      "inputs": { "tool": { "type": "ref", "kind": "tool", "fills": { "from": "row" } }, "dueBack": { "type": "day", "starts": 7 } },
      "effect": "in -> lent", "consequence": "routine", "boundary": "inside", "who": ["keeper"],
      "helper": "no", "signs": ["giver", "receiver"], "rule": null, "entry": "ledger-entry/2"
    },
    "tool.return": {
      "version": 1, "on": "tool",
      "inputs": { "tool": { "type": "ref", "kind": "tool", "fills": { "from": "row" } } },
      "effect": "lent -> in", "consequence": "routine", "boundary": "inside", "who": ["keeper"],
      "helper": "no", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2"
    }
  },
  "roles": { "keeper": { "acts": ["tool.add", "tool.lend", "tool.return"] } },
  "views": {
    "tools": {
      "kind": "list", "object": "tool", "fields": ["name", "dueBack", "lentBy"], "groupBy": "nothing",
      "acts": ["tool.add", "tool.lend", "tool.return"], "params": [], "readers": "every-seat",
      "whenEmpty": ["tool.add"], "offer": ["tool.add"], "rows": { "order": ["dueBack", "id"] }
    },
    "tools.due": {
      "kind": "list", "object": "tool", "fields": ["name", "dueBack", "lentBy"], "groupBy": "nothing",
      "acts": ["tool.return"], "params": [], "readers": "every-seat",
      "rows": { "when": "state = \"lent\" and dueBack != null and dueBack <= asOf", "order": ["dueBack", "id"] }
    }
  },
  "totals": { "tools-lent": { "counts": "tool", "at": "lent", "time": "lentAt", "by": ["period"] } },
  "words": {
    "en": "feef833b7f841d6684340ac1ee2420df8055824ea2c301e77d52f21cfcbf15a1",
    "ur": "568811f58acd78866b0de5f44912616990c4e96503d2c1e47d6d0c909a48924d",
    "ur-Latn": "e3d69d689e10aeb1bbbca613d6a7aef51df6949ca7f1f05753e46d777a78f490"
  }
}
```

It passes the reader and every lint with `NONE_IN_FORCE`. Its points of interest:
- `tool.lend` has two signers, so it is confirmed by shape and writes its sentence `act.tool.lend.confirm`. The sentence covers the act's two slots, `{tool}` and `{dueBack}`. `tool.add`'s `tool` input is a `new-id`, which is not a slot.
- `lentBy` is a seat, so the object names its subject, `name`, and every view that shows `lentBy` shows `name`.
- `tools.due` reads `dueBack` and `asOf`, never `lentBy`.
- Both views declare their `rows`. `tools` offers `tool.add` from the view itself (`offer`), so its empty page can draw it (`whenEmpty`).
- The total says when a tool entered `lent` by its `time` field `lentAt`, and counts by `period`, the day that time falls on.
- It is a module, so its acts need not declare `does`. The cartridge of §10.5 declares it on each of its acts.

**The canonical payload** is 2,206 bytes, one line. These are the bytes that are signed and hashed:

```json
{"acts":{"tool.add":{"boundary":"inside","consequence":"routine","effect":"-> in","entry":"ledger-entry/2","helper":"prepares","inputs":{"name":{"type":"label"},"tool":{"kind":"tool","type":"new-id"}},"on":"tool","rule":null,"signs":["actor"],"version":1,"who":["keeper"]},"tool.lend":{"boundary":"inside","consequence":"routine","effect":"in -> lent","entry":"ledger-entry/2","helper":"no","inputs":{"dueBack":{"starts":7,"type":"day"},"tool":{"fills":{"from":"row"},"kind":"tool","type":"ref"}},"on":"tool","rule":null,"signs":["giver","receiver"],"version":1,"who":["keeper"]},"tool.return":{"boundary":"inside","consequence":"routine","effect":"lent -> in","entry":"ledger-entry/2","helper":"no","inputs":{"tool":{"fills":{"from":"row"},"kind":"tool","type":"ref"}},"on":"tool","rule":null,"signs":["actor"],"version":1,"who":["keeper"]}},"format":"module-manifest/2","id":"tool-room","kind":"module","objects":{"tool":{"about":"thing","fields":{"dueBack":{"type":"day"},"lentAt":{"type":"time"},"lentBy":{"type":"seat"},"name":{"type":"label"}},"id":"tool","moves":["-> in","in -> lent","lent -> in"],"states":["in","lent"],"subject":"name","term":"Kept while the tool room keeps the tool."}},"publisher":"did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ","requires":[],"roles":{"keeper":{"acts":["tool.add","tool.lend","tool.return"]}},"totals":{"tools-lent":{"at":"lent","by":["period"],"counts":"tool","time":"lentAt"}},"version":1,"views":{"tools":{"acts":["tool.add","tool.lend","tool.return"],"fields":["name","dueBack","lentBy"],"groupBy":"nothing","kind":"list","object":"tool","offer":["tool.add"],"params":[],"readers":"every-seat","rows":{"order":["dueBack","id"]},"whenEmpty":["tool.add"]},"tools.due":{"acts":["tool.return"],"fields":["name","dueBack","lentBy"],"groupBy":"nothing","kind":"list","object":"tool","params":[],"readers":"every-seat","rows":{"order":["dueBack","id"],"when":"state = \"lent\" and dueBack != null and dueBack <= asOf"}}},"words":{"en":"feef833b7f841d6684340ac1ee2420df8055824ea2c301e77d52f21cfcbf15a1","ur":"568811f58acd78866b0de5f44912616990c4e96503d2c1e47d6d0c909a48924d","ur-Latn":"e3d69d689e10aeb1bbbca613d6a7aef51df6949ca7f1f05753e46d777a78f490"}}
```

- **The manifest hash:** `ebdb6aba8ce7e2efe62bec0d31b7a6148e2264b6133eea4650f5d55cb9d6d3a0`
- **The PAE prefix:** `DSSEv1 41 application/vnd.kash.module-manifest+json 2206 ` (it ends with one space), followed by the payload. The SHA-256 of the whole PAE is `f67100b13fad64652031f2c927a0da31ea11caef2fe20b54af1f615264d002db`.
- **The envelope:**

```json
{
  "payload": "eyJhY3RzIjp7InRvb2wuYWRkIjp7ImJvdW5kYXJ5IjoiaW5zaWRlIiwiY29uc2VxdWVuY2UiOiJyb3V0aW5lIiwiZWZmZWN0IjoiLT4gaW4iLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoicHJlcGFyZXMiLCJpbnB1dHMiOnsibmFtZSI6eyJ0eXBlIjoibGFiZWwifSwidG9vbCI6eyJraW5kIjoidG9vbCIsInR5cGUiOiJuZXctaWQifX0sIm9uIjoidG9vbCIsInJ1bGUiOm51bGwsInNpZ25zIjpbImFjdG9yIl0sInZlcnNpb24iOjEsIndobyI6WyJrZWVwZXIiXX0sInRvb2wubGVuZCI6eyJib3VuZGFyeSI6Imluc2lkZSIsImNvbnNlcXVlbmNlIjoicm91dGluZSIsImVmZmVjdCI6ImluIC0+IGxlbnQiLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoibm8iLCJpbnB1dHMiOnsiZHVlQmFjayI6eyJzdGFydHMiOjcsInR5cGUiOiJkYXkifSwidG9vbCI6eyJmaWxscyI6eyJmcm9tIjoicm93In0sImtpbmQiOiJ0b29sIiwidHlwZSI6InJlZiJ9fSwib24iOiJ0b29sIiwicnVsZSI6bnVsbCwic2lnbnMiOlsiZ2l2ZXIiLCJyZWNlaXZlciJdLCJ2ZXJzaW9uIjoxLCJ3aG8iOlsia2VlcGVyIl19LCJ0b29sLnJldHVybiI6eyJib3VuZGFyeSI6Imluc2lkZSIsImNvbnNlcXVlbmNlIjoicm91dGluZSIsImVmZmVjdCI6ImxlbnQgLT4gaW4iLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoibm8iLCJpbnB1dHMiOnsidG9vbCI6eyJmaWxscyI6eyJmcm9tIjoicm93In0sImtpbmQiOiJ0b29sIiwidHlwZSI6InJlZiJ9fSwib24iOiJ0b29sIiwicnVsZSI6bnVsbCwic2lnbnMiOlsiYWN0b3IiXSwidmVyc2lvbiI6MSwid2hvIjpbImtlZXBlciJdfX0sImZvcm1hdCI6Im1vZHVsZS1tYW5pZmVzdC8yIiwiaWQiOiJ0b29sLXJvb20iLCJraW5kIjoibW9kdWxlIiwib2JqZWN0cyI6eyJ0b29sIjp7ImFib3V0IjoidGhpbmciLCJmaWVsZHMiOnsiZHVlQmFjayI6eyJ0eXBlIjoiZGF5In0sImxlbnRBdCI6eyJ0eXBlIjoidGltZSJ9LCJsZW50QnkiOnsidHlwZSI6InNlYXQifSwibmFtZSI6eyJ0eXBlIjoibGFiZWwifX0sImlkIjoidG9vbCIsIm1vdmVzIjpbIi0+IGluIiwiaW4gLT4gbGVudCIsImxlbnQgLT4gaW4iXSwic3RhdGVzIjpbImluIiwibGVudCJdLCJzdWJqZWN0IjoibmFtZSIsInRlcm0iOiJLZXB0IHdoaWxlIHRoZSB0b29sIHJvb20ga2VlcHMgdGhlIHRvb2wuIn19LCJwdWJsaXNoZXIiOiJkaWQ6a2V5Ono2TWtzbVo1OEJ0QzVuREMyUEp1YlpwTDVzYzd6ZTFGTGYzQzg4bUw2S0R1UkJKUSIsInJlcXVpcmVzIjpbXSwicm9sZXMiOnsia2VlcGVyIjp7ImFjdHMiOlsidG9vbC5hZGQiLCJ0b29sLmxlbmQiLCJ0b29sLnJldHVybiJdfX0sInRvdGFscyI6eyJ0b29scy1sZW50Ijp7ImF0IjoibGVudCIsImJ5IjpbInBlcmlvZCJdLCJjb3VudHMiOiJ0b29sIiwidGltZSI6ImxlbnRBdCJ9fSwidmVyc2lvbiI6MSwidmlld3MiOnsidG9vbHMiOnsiYWN0cyI6WyJ0b29sLmFkZCIsInRvb2wubGVuZCIsInRvb2wucmV0dXJuIl0sImZpZWxkcyI6WyJuYW1lIiwiZHVlQmFjayIsImxlbnRCeSJdLCJncm91cEJ5Ijoibm90aGluZyIsImtpbmQiOiJsaXN0Iiwib2JqZWN0IjoidG9vbCIsIm9mZmVyIjpbInRvb2wuYWRkIl0sInBhcmFtcyI6W10sInJlYWRlcnMiOiJldmVyeS1zZWF0Iiwicm93cyI6eyJvcmRlciI6WyJkdWVCYWNrIiwiaWQiXX0sIndoZW5FbXB0eSI6WyJ0b29sLmFkZCJdfSwidG9vbHMuZHVlIjp7ImFjdHMiOlsidG9vbC5yZXR1cm4iXSwiZmllbGRzIjpbIm5hbWUiLCJkdWVCYWNrIiwibGVudEJ5Il0sImdyb3VwQnkiOiJub3RoaW5nIiwia2luZCI6Imxpc3QiLCJvYmplY3QiOiJ0b29sIiwicGFyYW1zIjpbXSwicmVhZGVycyI6ImV2ZXJ5LXNlYXQiLCJyb3dzIjp7Im9yZGVyIjpbImR1ZUJhY2siLCJpZCJdLCJ3aGVuIjoic3RhdGUgPSBcImxlbnRcIiBhbmQgZHVlQmFjayAhPSBudWxsIGFuZCBkdWVCYWNrIDw9IGFzT2YifX19LCJ3b3JkcyI6eyJlbiI6ImZlZWY4MzNiN2Y4NDFkNjY4NDM0MGFjMWVlMjQyMGRmODA1NTgyNGVhMmMzMDFlNzdkNTJmMjFjZmNiZjE1YTEiLCJ1ciI6IjU2ODgxMWY1OGFjZDc4ODY2YjBkZTVmNDQ5MTI2MTY5OTBjNGU5NjUwM2QyYzFlNDdkNmQwYzkwOWE0ODkyNGQiLCJ1ci1MYXRuIjoiZTNkNjlkNjg5ZTEwYWViMWJiYmNhNjEzZDZhN2FlZjUxZGY2OTQ5Y2E3ZjFmMDU3NTNlNDZkNzc3YTc4ZjQ5MCJ9fQ==",
  "payloadType": "application/vnd.kash.module-manifest+json",
  "signatures": [
    {
      "keyid": "did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ",
      "sig": "jQfCEVonnkkX+FT9F4aJhLo3MiZU0eN+ue1dr4HQ2MaVcB0H+xE/uAq6IvUFbq4zZ31gFldIVOcVpIT8I6VaAQ=="
    }
  ]
}
```

Ed25519 signatures are deterministic, so anyone who derives the key and signs the same payload writes the same `sig`. Signed with the did:kash spelling as both `publisher` and `keyid`, the payload changes, and so does the signature: it becomes `x34EZERu7GJuSSK7v0u6V8p3xa0a4bDyz2Z1OpwYb29Tz9iZ39t+0tuQC83ZnQhRoPVkY0pYODF3On5WMYyaBw==`.

### 9.4 Checked

Each row is `checkSignedManifest(envelope, { words: the three documents, trusted, inForce })`:

| `trusted` | `inForce` | Result |
|---|---|---|
| [the did:key] | `NONE_IN_FORCE` | `ok: true` |
| [the did:key] | `{"classes":{"tool.lend":"binds"},"confirmed":[]}` | lint 9: `acts.tool.lend: an act in force is pinned at "binds": no manifest may declare it "routine", whatever shape it gives it` |
| [the did:key] | `{"classes":{},"confirmed":["tool.return"]}` | lint 13: `acts.tool.return: a confirmed act says its sentence: write act.tool.return.confirm in every language`, and words-written: `words: "act.tool.return.confirm" is not written` |
| [the did:key] | `{"classes":{"tool.add":"prepare"},"confirmed":[]}` | `ok: true`. A pin below the declared class changes nothing |
| [] | `NONE_IN_FORCE` | stage 5: `its publisher is not one this release trusts: …` |
| [the did:kash spelling] | `NONE_IN_FORCE` | stage 5 as well. Spellings are compared exactly (§6.3) |

The script, run with Bun:

```ts
import { createHash } from "node:crypto";
import { checkSignedManifest, manifestHash, NONE_IN_FORCE, signManifest, wordsDocsOf, wordsHashesOf } from "@kashscript/module-manifest";
import { deriveDid, toDidKey } from "@kashscript/identity-core";

const seed = createHash("sha256").update("module-manifest/2 worked example", "utf8").digest();
const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]); // RFC 8410's Ed25519 PrivateKeyInfo
const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
const publicKey = new Uint8Array(Buffer.from((await crypto.subtle.exportKey("jwk", key)).x!, "base64url"));
const publisher = toDidKey(deriveDid(publicKey));

const docs = wordsDocsOf(TABLE); // TABLE: §9.2's 36 keys, each { en, ur, "ur-Latn" }
const manifest = { ...TOOL_ROOM, publisher, words: await wordsHashesOf(docs) }; // TOOL_ROOM: §9.3 without publisher and words
const envelope = await signManifest(manifest, { keyid: publisher, privateKey: new Uint8Array(seed), publicKey });
const payload = new TextDecoder().decode(Uint8Array.from(atob(envelope.payload), (c) => c.charCodeAt(0))); // §9.3's canonical payload
console.log(publisher, manifest.words, payload, await manifestHash(manifest), JSON.stringify(envelope, null, 2));
console.log(await checkSignedManifest(envelope, { words: docs, trusted: [publisher], inForce: NONE_IN_FORCE }));
```

The public key is taken from WebCrypto because Bun 1.2.5's `node:crypto` exports a wrong public key for Ed25519. Node's `createPublicKey(…).export(…)` is correct, and so is signing under either runtime.

---

## 10. Conformance cases

### 10.1 The files

- **`specs/tck/module-manifest@2/cases.json`:** the cases.
- **`specs/tck/module-manifest@2/make-cases.mjs`:** the generator that writes them. It runs under Node 20 or later, uses only Node's built-ins, imports none of this repository's code, and holds no private key: its keys come from SHA-256 of fixed public labels.

`cases.json` holds no private key material.

```json
{ "format": "module-manifest/2",
  "cases": [ { "name": "…", "kind": "…", "input": { }, "valid": true, "faults": [], "at": "…" } ] }
```

The sample shows every member. A case writes `at` only when it gives one (§10.5).

| Member | Meaning |
|---|---|
| `name` | unique, from the table in §10.6 |
| `kind` | `signed`, `manifest`, `in-force` or `words-doc` (§10.3) |
| `input` | the kind's input |
| `valid` | `true` when a conforming checker must accept the input |
| `faults` | `[]` when valid. Otherwise every label (§10.2) the checker must report, all of one stage: the first stage at which it must stop |
| `at` | optional, only when `valid` is false and the stage is `reader` or `lint`. It is the exact path of at least one problem the checker must report |

### 10.2 Labels and stages

| Stage | Labels |
|---|---|
| `envelope` | `envelope` |
| `payload` | `payload` |
| `reader` | `reader` |
| `key` | `key` |
| `trusted` | `trusted` |
| `signature` | `signature` |
| `words` | `words-doc` (a document is missing or does not read), `words-hash` (a hash differs) |
| `words-table` | `words-table` |
| `lint` | `lint-1` … `lint-15`, `refs`, `readers`, `totals`, `refusals`, `words-written`, `rows`, `offers`, `boundary`, `signs`, `does`, `state-guard`, `follows`, `engine`, `exports`, `names` (§3) |
| `in-force` | `in-force` |

The stages run in the order of §6.2: envelope, payload, reader, key, trusted, signature, words, words-table, lint. The `manifest` kind starts at the reader. `in-force` is the stage of `readInForce` alone.

### 10.3 The kinds

**`signed`:** a manifest arriving from outside (§6.2).
- **Input:** `{ "envelope", "words": { "en", "ur", "ur-Latn" }, "trusted": [ … ], "inForce": { "classes", "confirmed" }, "others": [ { "manifest", "words": { "en", "ur", "ur-Latn" } } ] }`.
- **The runner calls:**
  - `checkSignedManifest(envelope, { words, trusted, inForce: readInForce(input.inForce), others: others.map(o => o.manifest), othersWords })`;
  - `othersWords` is `Object.assign({}, ...others.map(o => wordsTableOf(o.words).words))`.

**`manifest`:** the same document unsigned, from the reader on.
- **Input:** `{ "manifest", "words", "inForce", "others" }`.
- **The runner calls:** `readManifest`, then `checkWordsHashes`, then `wordsTableOf`, then `lintManifest(manifest, { others, words: table, othersWords, inForce })`. It stops at the first that finds problems.

**`in-force`:** a table alone.
- **Input:** `{ "table" }`, any JSON value.
- **The runner calls:** `readInForce(table)`. The table is valid when the call does not throw.

**`words-doc`:** one words document alone.
- **Input:** `{ "doc", "hash" }`.
- **The runner calls:** `readWordsDoc(doc)` (`words-doc` when it fails), then compares `wordsHash(doc)` with `hash` (`words-hash` when they differ).

`others` is always present in `signed` and `manifest` inputs, and may be empty. The members are listed here as they read; §10.5 says the order in which the file writes them.

### 10.4 How a runner compares

1. **`valid`** must equal the checker's verdict.
2. **The stage.** When `valid` is false, every label in `faults` must belong to the stage at which the checker stopped.
   - The reference writes no labels. A runner of the reference finds the stage by running the stages of §6.2 itself, with the package's exports: `MANIFEST_PAYLOAD_TYPE`, `readManifest`, `checkWordsHashes`, `wordsTableOf` and `lintManifest`, plus attest's `resolveVerificationKey` (`@kashscript/attest/signing`) and `verifyEnvelope` (`@kashscript/attest/dsse`).
   - It should also check that this agrees with `checkSignedManifest`'s verdict.
3. **`at`.** When present, some problem's path must equal it exactly. A problem's path is its text before the first `": "`.
4. **A checker that labels its problems** compares `faults` with its own labels, as sets.

A checker that accepts everything fails the 251 invalid cases. One that refuses everything fails the 48 valid ones. One that refuses at the wrong stage fails rule 2.

### 10.5 The generator's recipe

Two generators that follow this section exactly write the same file, byte for byte. A difference is a bug in one of them or in this section.

**Keys.** Each seed is `SHA-256(UTF-8(label))`, used as an Ed25519 seed. In Node, the private key is `createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" })`, and the public key is the last 32 bytes of `createPublicKey(privateKey).export({ format: "der", type: "spki" })`.

| Symbol | Label | Public key (hex) | DID |
|---|---|---|---|
| P | `module-manifest/2 worked example` | `c5d7a2ef311546950a9f8923744eea91414d79a8220fdcf060dbd1d5000a19d9` | `did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ` |
| P-kash | the same key, did:kash spelling | | `did:kash:EKJ2XwdkkEiiutUCuzrVEn48B4jPvmnqS7rQG3FtVxX2` |
| S | `module-manifest/2 stranger` | `f59448d753d5536edb04cac8e2d3e2a3276b977443b7b941869cefac78c1e3b1` | `did:key:z6Mkvyu5Je8fVa5v5GXYhiZvMJGjRQuw4qbHYpgFBX4id3XE` |

In a change (below), P, P-kash and S stand for these DID strings.

**The bases.**
- **The module:** the manifest of §9.3 (publisher P) with the words documents of §9.2. Its `others` is `[]`.
- **The cartridge:** the manifest below (publisher P) with the words documents below. Its `others` is `[ { manifest: the module, words: the module's documents } ]`.

The cartridge `tool-repair` logs repairs to the module's tools. Each of its acts declares what it does, as every act of a cartridge must:

```json
{
  "format": "module-manifest/2",
  "id": "tool-repair",
  "version": 1,
  "kind": "cartridge",
  "publisher": "did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ",
  "requires": ["tool-room@1"],
  "objects": {
    "repair": {
      "about": "thing",
      "id": "rep",
      "fields": { "tool": { "type": "ref", "kind": "tool" }, "fault": { "type": "text" }, "loggedBy": { "type": "seat" }, "fixedAt": { "type": "time" } },
      "states": ["logged", "fixed"],
      "moves": ["-> logged", "logged -> fixed"],
      "term": "Kept while the tool room keeps the tool.",
      "subject": "fault"
    }
  },
  "acts": {
    "repair.log": {
      "version": 1, "on": "repair",
      "inputs": { "repair": { "type": "new-id", "kind": "repair" }, "tool": { "type": "ref", "kind": "tool", "choose": { "view": "tools" } }, "fault": { "type": "text" } },
      "effect": "-> logged", "consequence": "routine", "boundary": "inside", "who": ["fixer"],
      "helper": "prepares", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2",
      "does": { "sets": { "tool": { "input": "tool" }, "fault": { "input": "fault" }, "loggedBy": { "act": "by" } } }
    },
    "repair.fix": {
      "version": 1, "on": "repair",
      "inputs": { "repair": { "type": "ref", "kind": "repair", "fills": { "from": "row" } } },
      "effect": "logged -> fixed", "consequence": "routine", "boundary": "inside", "who": ["fixer"],
      "helper": "no", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2",
      "does": { "sets": { "fixedAt": { "act": "now" } } }
    }
  },
  "roles": { "fixer": { "acts": ["repair.log", "repair.fix"] } },
  "views": {
    "repairs": {
      "kind": "list", "object": "repair", "fields": ["fault", "tool", "loggedBy"], "groupBy": "nothing",
      "acts": ["repair.log", "repair.fix"], "params": [], "readers": "every-seat", "whenEmpty": ["repair.log"],
      "offer": ["repair.log"], "rows": {}
    }
  },
  "totals": { "repairs-done": { "counts": "repair", "at": "fixed", "time": "fixedAt", "by": ["tool", "period"] } },
  "words": {
    "en": "93e2e38b455b8adf9171534e6095b725de74360ffefa67a32550640aa6cf5649",
    "ur": "9cbb4df1fc32b45f66e455355803227680386766494d186e724fbccd95006c03",
    "ur-Latn": "442ab9c5fe707523728ba018e7dd5007905f10b610acbe746a7030de9b482233"
  }
}
```

Its words, in JCS form, have 14 keys. It needs 33. It takes the other 19 from the module's words through `othersWords`: `field.tool`, which both manifests use, and the 18 keys every manifest needs (§5.3). It writes `grouping.tool` itself, for its total groups by the module's kind `tool`.

```json
{"lang":"en","v":"words/1","words":{"act.repair.fix":"Mark fixed","act.repair.log":"Log a fault","field.fault":"Fault","field.fixedAt":"Fixed on","field.loggedBy":"Logged by","field.repair":"Repair","grouping.tool":"By tool","object.repair":"Repair","role.fixer":"Fixer","state.repair.fixed":"Fixed","state.repair.logged":"Waiting for repair","total.repairs-done":"Repairs done","view.repairs":"Repairs","view.repairs.empty":"No repairs."}}
```

```json
{"lang":"ur","v":"words/1","words":{"act.repair.fix":"ٹھیک قرار دیں","act.repair.log":"خرابی درج کریں","field.fault":"خرابی","field.fixedAt":"مرمت کی تاریخ","field.loggedBy":"درج کرنے والا","field.repair":"مرمت","grouping.tool":"اوزار","object.repair":"مرمت","role.fixer":"مستری","state.repair.fixed":"ٹھیک","state.repair.logged":"مرمت کا منتظر","total.repairs-done":"مکمل مرمتیں","view.repairs":"مرمتیں","view.repairs.empty":"کوئی مرمت نہیں۔"}}
```

```json
{"lang":"ur-Latn","v":"words/1","words":{"act.repair.fix":"Theek qaraar dein","act.repair.log":"Kharaabi darj karein","field.fault":"Kharaabi","field.fixedAt":"Marammat ki tareekh","field.loggedBy":"Darj karne wala","field.repair":"Marammat","grouping.tool":"Auzaar","object.repair":"Marammat","role.fixer":"Mistri","state.repair.fixed":"Theek","state.repair.logged":"Marammat ka muntazir","total.repairs-done":"Mukammal marammatein","view.repairs":"Marammatein","view.repairs.empty":"Koi marammat nahin."}}
```

Signed by P, the cartridge's payload is 1,865 bytes. Its manifest hash is `8d3f106d3fc3240599436f9473a022e40f93380beeebc00a28c85445bedd924d`, and its `sig` is `5Ymlj7i65ll5M6e5O/e/x4YoT2b0hBk7hXtjrdRP0CrTPSvnXn1qmI2eKKxUZvULcP7NWMDnaqEYJ3SDqeW4Aw==`.

**A change** is the list of steps in the table's Change column, separated by ` · `. `none` means the base as it is. The steps apply grouped by what they apply to, in the order of the recipe below (the `w:` steps, the hashes, the `m:` steps, the `o.w:` and `o.m:` steps, then the envelope's), and within one group in the order written. Most steps are JSON Patch operations (RFC 6902) at a JSON Pointer (RFC 6901). A prefix says what each applies to:
- **`w:`** applies to the words object `{ "en": doc, "ur": doc, "ur-Latn": doc }`;
- **`m:`** applies to the manifest;
- **`o.w:`** and **`o.m:`** apply to the first other's words and manifest;
- **`e:`** applies to the envelope.

How the operations are written after the prefix:
- `add <pointer> <value>` and `replace <pointer> <value>` take a JSON value;
- `remove <pointer>` takes none;
- `copy <from> to <pointer>` copies one member to another;
- `replace the whole document with <value>` replaces the root, at the pointer `""`;
- a `-` at the end of a pointer appends to an array.

Case 73's step is written out in words instead, because its value is 2,056 characters long.

Unquoted, `P`, `P-kash` and `S` stand for the DID strings above. Any other DID, written in backticks, is that string as it is. They appear in `m: replace /publisher …`, after `keyid`, and inside `trusted [ … ]`.

The other steps are named in words:
- `hashes kept`: skip step 3 below;
- `no others`: the cartridge's `others` is `[]`;
- `inForce <table>`: the acts in force to use;
- `signed by S`: S signs instead of P;
- `keyid <DID>`: the signature's keyid;
- `also signed by S` and `payload: the manifest after <steps>`: step 8 below;
- `trusted [ … ]`: the trusted list.

**Building one case of kind `signed` or `manifest`:**
1. Copy the base: its manifest, its words object, and for the cartridge its `others`.
2. Apply the `w:` steps.
3. Unless the change says `hashes kept`, set the manifest's `words.<lang>` to the words hash of the document in that slot, for each language whose slot holds an object: the hash of that object as it is (§5.2), whether or not it reads as a words document. A slot that is absent, or holds something else, keeps the base's hash.
4. Apply the `m:` steps.
5. For the cartridge, unless the change says `no others` (then `others` is `[]`), build the other in the same way: the module's words with the `o.w:` steps, its hashes set from them as in step 3, then the `o.m:` steps.
6. `inForce` is the given table, or `{"classes":{},"confirmed":[]}`.
7. For `manifest`, the input is `{ manifest, words, inForce, others }`.
8. For `signed`, build the envelope:
   - The payload is the UTF-8 JCS form of the manifest.
   - The signer is P, or S when the change says `signed by S`.
   - The keyid is the signer's did:key, unless the change gives `keyid`.
   - `sig` is base64 of the signer's Ed25519 signature over `PAE("application/vnd.kash.module-manifest+json", payload)`.
   - The envelope is `{ payloadType, payload: base64(payload), signatures: [ { keyid, sig } ] }`.

   Then, in this order:
   - `also signed by S` appends `{ keyid: S, sig: S's signature over the same PAE }`.
   - `payload: the manifest after <steps>` replaces `payload` with base64 of the JCS form of a copy of the manifest with those steps applied. The signature is not remade.
   - The `e:` steps apply.
   - `trusted` is the given list, or `[P]`.

   The input is `{ envelope, words, trusted, inForce, others }`.

**`in-force` and `words-doc`:** the input is `{ table }` or `{ doc, hash }`, as the table says.

**Writing the file:**
- Each case is an object with its members in this order: `name`, `kind`, `input`, `valid`, `faults`, then `at` when given.
- `input` has the members of every object inside it sorted by UTF-16 code units, at every depth. Arrays keep their order.
- `faults` lists its labels in the order its cell in §10.6 writes them.
- The file is `{ "format": "module-manifest/2", "cases": [ … ] }`, with the cases in the table's order, written as `JSON.stringify(file, null, 2) + "\n"`: UTF-8, no byte-order mark, LF line endings.

Built this way from the table below, the reference run wrote 4,126,004 bytes with SHA-256 `a5b3dfdd1165f0d701d8ab58f54b53b4f883e2c583c206ffe328701559d0aa46` (text v2.2; text v2 wrote 4,023,274 bytes, `7929be2c22c6b4a67b3bd7d2b3babd645d12f6e637ef60ca90e2e49c674e1649`), and every case passed against 0.1.0-alpha.4 under §10.4.

**Left open, because no case uses them:** whether `hashes kept` also holds for the other's hashes; more than one step after `payload:`; a trusted list of two DIDs; member names that read as array indices, which `JSON.stringify` writes first whatever the sort; a lone surrogate, which RFC 8785 refuses; and a fourth slot added to the words object. A later version of the cases says, if it ever uses one.

### 10.6 The cases

The 304 cases are 50 valid and 254 invalid: 20 `signed`, 270 `manifest`, 10 `in-force` and 4 `words-doc`. Every change starts from the base named in the Base column. Under §10.4, each was checked against the reference: its verdict, its stage, its `at`, and by reading the problems, every label.

| # | Name | Kind | Base | Change | valid | faults | at |
|---|---|---|---|---|---|---|---|
| 1 | `valid-module-signed` | signed | module | none | true | — |  |
| 2 | `valid-cartridge-signed` | signed | cartridge | none | true | — |  |
| 3 | `valid-module-did-kash` | signed | module | `m: replace /publisher P-kash` · keyid P-kash · trusted [P-kash] | true | — |  |
| 4 | `valid-module` | manifest | module | none | true | — |  |
| 5 | `valid-cartridge` | manifest | cartridge | none | true | — |  |
| 6 | `valid-pinned-lower` | manifest | module | `inForce {"classes":{"tool.add":"prepare"},"confirmed":[]}` | true | — |  |
| 7 | `valid-confirmed-with-sentence` | manifest | module | `inForce {"classes":{"tool.lend":"routine"},"confirmed":["tool.lend"]}` | true | — |  |
| 8 | `envelope-wrong-type` | signed | module | `e: replace /payloadType "application/vnd.kash.seat-request+json"` | false | envelope |  |
| 9 | `envelope-two-signatures` | signed | module | also signed by S | false | envelope |  |
| 10 | `envelope-no-signature` | signed | module | `e: replace /signatures []` | false | envelope |  |
| 11 | `payload-not-base64` | signed | module | `e: replace /payload "not base64!"` | false | payload |  |
| 12 | `payload-not-utf8` | signed | module | `e: replace /payload "//79"` | false | payload |  |
| 13 | `payload-not-json` | signed | module | `e: replace /payload "bW9kdWxlLW1hbmlmZXN0LzI="` | false | payload |  |
| 14 | `reader-signed` | signed | module | `m: add /price 1` | false | reader | `manifest` |
| 15 | `key-publisher-is-not-signer` | signed | module | signed by S · keyid S | false | key |  |
| 16 | `key-names-no-key` | signed | module | `m: replace /publisher "did:web:example.org"` · keyid `did:web:example.org` · trusted [`did:web:example.org`] | false | key |  |
| 17 | `trusted-empty` | signed | module | trusted [] | false | trusted |  |
| 18 | `trusted-stranger` | signed | module | `m: replace /publisher S` · signed by S · keyid S | false | trusted |  |
| 19 | `signature-by-another-key` | signed | module | signed by S · keyid P | false | signature |  |
| 20 | `signature-changed-payload` | signed | module | payload: the manifest after `replace /version 2` | false | signature |  |
| 21 | `signature-not-base64` | signed | module | `e: replace /signatures/0/sig "not base64!"` | false | signature |  |
| 22 | `words-hash-wrong-signed` | signed | module | `w: replace /en/words/view.tools "Every tool"` · hashes kept | false | words-hash |  |
| 23 | `reader-not-an-object` | manifest | module | `m: replace the whole document with []` | false | reader |  |
| 24 | `reader-top-extra-key` | manifest | module | `m: add /price 1` | false | reader | `manifest` |
| 25 | `reader-top-missing-key` | manifest | module | `m: remove /totals` | false | reader | `manifest` |
| 26 | `reader-format` | manifest | module | `m: replace /format "module-manifest/1"` | false | reader | `manifest` |
| 27 | `reader-id` | manifest | module | `m: replace /id "Tool Room"` | false | reader | `manifest` |
| 28 | `reader-version` | manifest | module | `m: replace /version 0` | false | reader | `manifest` |
| 29 | `reader-kind` | manifest | module | `m: replace /kind "plugin"` | false | reader | `manifest` |
| 30 | `reader-requires` | manifest | module | `m: replace /requires "tool-room@1"` | false | reader | `manifest` |
| 31 | `reader-devices` | manifest | module | `m: add /devices "camera"` | false | reader | `manifest` |
| 32 | `reader-object-extra-key` | manifest | module | `m: add /objects/tool/colour "red"` | false | reader | `objects.tool` |
| 33 | `reader-object-about` | manifest | module | `m: replace /objects/tool/about "person"` | false | reader | `objects.tool` |
| 34 | `reader-object-id-prefix` | manifest | module | `m: replace /objects/tool/id "t"` | false | reader | `objects.tool` |
| 35 | `reader-object-term` | manifest | module | `m: remove /objects/tool/term` | false | reader | `objects.tool` |
| 36 | `reader-object-readers` | manifest | module | `m: add /objects/tool/readers "everyone"` | false | reader | `objects.tool.readers` |
| 37 | `reader-field-extra-key` | manifest | module | `m: add /objects/tool/fields/name/max 40` | false | reader | `objects.tool.fields.name` |
| 38 | `reader-field-type` | manifest | module | `m: replace /objects/tool/fields/name/type "number"` | false | reader | `objects.tool.fields.name` |
| 39 | `reader-field-name` | manifest | module | `m: add /objects/tool/fields/due_back {"type":"day"}` | false | reader | `objects.tool.fields.due_back` |
| 40 | `reader-field-ref-kind` | manifest | module | `m: add /objects/tool/fields/place {"type":"ref"}` | false | reader | `objects.tool.fields.place` |
| 41 | `reader-act-extra-key` | manifest | module | `m: add /acts/tool.add/price 1` | false | reader | `acts.tool.add` |
| 42 | `reader-act-consequence` | manifest | module | `m: replace /acts/tool.add/consequence "minor"` | false | reader | `acts.tool.add` |
| 43 | `reader-act-helper` | manifest | module | `m: replace /acts/tool.add/helper "maybe"` | false | reader | `acts.tool.add` |
| 44 | `reader-act-boundary` | manifest | module | `m: replace /acts/tool.add/boundary {"receipt":"work-accepted"}` | false | reader | `acts.tool.add.boundary` |
| 45 | `reader-act-who` | manifest | module | `m: replace /acts/tool.add/who []` | false | reader | `acts.tool.add` |
| 46 | `reader-act-signs` | manifest | module | `m: replace /acts/tool.add/signs []` | false | reader | `acts.tool.add` |
| 47 | `reader-act-rule` | manifest | module | `m: replace /acts/tool.add/rule "always"` | false | reader | `acts.tool.add` |
| 48 | `reader-act-flag` | manifest | module | `m: add /acts/tool.add/frame false` | false | reader | `acts.tool.add` |
| 49 | `reader-act-exactly-one` | manifest | module | `m: add /acts/tool.add/exactlyOne ["name","name"]` | false | reader | `acts.tool.add` |
| 50 | `reader-act-joint` | manifest | module | `m: add /acts/tool.add/joint "Make-Tool"` | false | reader | `acts.tool.add` |
| 51 | `reader-input-extra-key` | manifest | module | `m: add /acts/tool.add/inputs/name/max 40` | false | reader | `acts.tool.add.inputs.name` |
| 52 | `reader-input-type` | manifest | module | `m: replace /acts/tool.add/inputs/name/type "number"` | false | reader | `acts.tool.add.inputs.name` |
| 53 | `reader-input-id-kind` | manifest | module | `m: remove /acts/tool.add/inputs/tool/kind` | false | reader | `acts.tool.add.inputs.tool` |
| 54 | `reader-input-kinds` | manifest | module | `m: add /acts/tool.add/inputs/tool/kinds ["tool"]` | false | reader | `acts.tool.add.inputs.tool` |
| 55 | `reader-input-one-of` | manifest | module | `m: add /acts/tool.lend/inputs/dueBack/oneOf ["soon","later"]` | false | reader | `acts.tool.lend.inputs.dueBack` |
| 56 | `reader-input-starts` | manifest | module | `m: replace /acts/tool.lend/inputs/dueBack/starts 3661` | false | reader | `acts.tool.lend.inputs.dueBack` |
| 57 | `reader-input-choose` | manifest | module | `m: add /acts/tool.lend/inputs/tool/choose {}` | false | reader | `acts.tool.lend.inputs.tool.choose` |
| 58 | `reader-input-fills` | manifest | module | `m: replace /acts/tool.lend/inputs/tool/fills {"from":"choice"}` | false | reader | `acts.tool.lend.inputs.tool.fills` |
| 59 | `reader-input-fills-next` | manifest | module | `m: add /acts/tool.lend/inputs/tool/fills/next true` | false | reader | `acts.tool.lend.inputs.tool.fills` |
| 60 | `reader-role-name` | manifest | module | `m: add /roles/Keeper {"acts":["tool.add"]}` | false | reader | `roles.Keeper` |
| 61 | `reader-role-acts` | manifest | module | `m: replace /roles/keeper/acts []` | false | reader | `roles.keeper` |
| 62 | `reader-view-extra-key` | manifest | module | `m: add /views/tools/colour "blue"` | false | reader | `views.tools` |
| 63 | `reader-view-kind` | manifest | module | `m: replace /views/tools/kind "grid"` | false | reader | `views.tools` |
| 64 | `reader-view-group-by` | manifest | module | `m: replace /views/tools/groupBy "person"` | false | lint-3, words-written | `views.tools` |
| 65 | `reader-view-readers` | manifest | module | `m: remove /views/tools/readers` | false | reader | `views.tools.readers` |
| 66 | `reader-view-queue-slots` | manifest | module | `m: replace /views/tools/kind "queue"` | false | reader | `views.tools` |
| 67 | `reader-view-opens` | manifest | module | `m: add /views/tools/opens {"view":"tools.due"}` | false | reader | `views.tools.opens` |
| 68 | `reader-rows-extra-key` | manifest | module | `m: add /views/tools/rows/limit 10` | false | reader | `views.tools.rows` |
| 69 | `reader-rows-state-rule` | manifest | module | `m: add /views/tools/rows/state [{"is":"lent","when":"true","tone":"red"}]` | false | reader | `views.tools.rows.state[0]` |
| 70 | `reader-rows-compute-name` | manifest | module | `m: add /views/tools/rows/compute {"due-back":"dueBack"}` | false | reader | `views.tools.rows.compute.due-back` |
| 71 | `reader-rows-nest` | manifest | module | `m: add /views/tools/rows/nest {"parts":{"kind":"tool","nest":{}}}` | false | lint-14 | `views.tools.rows.nest.parts` |
| 72 | `reader-condition-blank` | manifest | module | `m: replace /views/tools.due/rows/when "   "` | false | reader | `views.tools.due.rows.when` |
| 73 | `reader-condition-too-long` | manifest | module | m: replace /views/tools.due/rows/when with "true" followed by " and true" 228 times (2,056 characters) | false | reader | `views.tools.due.rows.when` |
| 74 | `reader-total-extra-key` | manifest | module | `m: add /totals/tools-lent/ratio true` | false | reader | `totals.tools-lent` |
| 75 | `reader-total-by` | manifest | module | `m: replace /totals/tools-lent/by []` | false | reader | `totals.tools-lent` |
| 76 | `reader-setting-topic` | manifest | module | `m: add /settings {"opening":{"topic":"billing","act":"tool.add","view":"tools"}}` | false | reader | `settings.opening` |
| 77 | `reader-setup-step` | manifest | module | `m: add /setup {"first":{"done":{"view":"tools","when":"count(rows) > 0"}}}` | false | reader | `setup.first` |
| 78 | `reader-refusal-code` | manifest | module | `m: add /refusals {"notHere":"refusal.not-here"}` | false | reader | `refusals.notHere` |
| 79 | `reader-refusal-key` | manifest | module | `m: add /refusals {"TOOL_GONE":"tool-gone"}` | false | reader | `refusals.TOOL_GONE` |
| 80 | `reader-words-language` | manifest | module | `m: add /words/fr "0000000000000000000000000000000000000000000000000000000000000000"` | false | reader | `words` |
| 81 | `reader-words-hex` | manifest | module | `m: replace /words/en "0CB68D50028AA16C57526BE5EB101662D821EAB65FBC49C8EF2DE463D323BA10"` | false | reader | `words.en` |
| 82 | `lint-1-personal-field` | manifest | module | `m: add /objects/tool/fields/phone {"type":"text"}` | false | lint-1, words-written | `objects.tool.fields.phone` |
| 83 | `lint-1-personal-input` | manifest | module | `m: add /acts/tool.add/inputs/email {"type":"text"}` | false | lint-1, words-written | `acts.tool.add.inputs.email` |
| 84 | `lint-2-score-field` | manifest | module | `m: add /objects/tool/fields/rating {"type":"text"}` | false | lint-2, words-written | `objects.tool.fields.rating` |
| 85 | `lint-2-count-of-mistakes` | manifest | module | `m: add /objects/tool/fields/lateCount {"type":"text"}` | false | lint-2, words-written | `objects.tool.fields.lateCount` |
| 86 | `lint-2-joined` | manifest | module | `m: add /objects/tool/fields/errorcount {"type":"text"}` | false | lint-2, words-written | `objects.tool.fields.errorcount` |
| 87 | `lint-3-position-field` | manifest | module | `m: add /objects/tool/fields/gps {"type":"text"}` | false | lint-3, words-written | `objects.tool.fields.gps` |
| 88 | `lint-3-param` | manifest | module | `m: replace /views/tools/params ["seat"]` | false | lint-3 | `views.tools.params` |
| 89 | `lint-3-total-by-nothing` | manifest | module | `m: replace /totals/tools-lent/by ["nothing"]` | false | lint-3 | `totals.tools-lent` |
| 90 | `lint-4-helper-binds` | manifest | module | `m: replace /acts/tool.lend/consequence "binds"` · `m: replace /acts/tool.lend/helper "does"` | false | lint-4 | `acts.tool.lend` |
| 91 | `lint-4-about-a-person` | manifest | module | `m: replace /acts/tool.lend/consequence "about-a-person"` · `m: replace /acts/tool.lend/helper "prepares"` | false | lint-4 | `acts.tool.lend` |
| 92 | `lint-5-money-field` | manifest | module | `m: add /objects/tool/fields/fee {"type":"text"}` | false | lint-5, words-written | `objects.tool.fields.fee` |
| 93 | `lint-6-work-without-rule` | manifest | module | `m: replace /objects/tool/about "work"` | false | lint-6, lint-7 | `acts.tool.add` |
| 94 | `lint-7-work-without-stop` | manifest | module | `m: replace /objects/tool/about "work"` · `m: replace /acts/tool.add/rule "procedure"` · `m: replace /acts/tool.lend/rule "procedure"` · `m: replace /acts/tool.return/rule "procedure"` | false | lint-7 | `views.tools` |
| 95 | `lint-8-id` | manifest | module | `m: replace /id "gpt-tool-room"` | false | lint-8 | `manifest.id` |
| 96 | `lint-8-word` | manifest | module | `w: replace /en/words/view.tools "All tools, by ChatGPT"` | false | lint-8 | `words.view.tools.en` |
| 97 | `lint-8-urdu-word` | manifest | module | `w: replace /ur/words/view.tools "ہدہد کے اوزار"` | false | lint-8 | `words.view.tools.ur` |
| 98 | `lint-9-floor-boundary` | manifest | module | `m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"}` | false | lint-4, lint-9, boundary | `acts.tool.lend` |
| 99 | `lint-9-floor-class-input` | manifest | module | `m: add /acts/tool.lend/inputs/severity {"type":"class"}` | false | lint-9, lint-13, words-written | `acts.tool.lend` |
| 100 | `lint-9-pinned` | manifest | module | `inForce {"classes":{"tool.lend":"binds"},"confirmed":[]}` | false | lint-9 | `acts.tool.lend` |
| 101 | `lint-9-pinned-signed` | signed | module | `inForce {"classes":{"tool.lend":"binds"},"confirmed":[]}` | false | lint-9 | `acts.tool.lend` |
| 102 | `lint-10-frame-act-offered` | manifest | module | `m: add /acts/tool.add/frame true` | false | lint-10 | `views.tools.acts` |
| 103 | `lint-11-no-subject` | manifest | module | `m: remove /objects/tool/subject` | false | lint-11 | `objects.tool` |
| 104 | `lint-11-seat-without-subject` | manifest | module | `m: replace /views/tools/fields ["dueBack","lentBy"]` | false | lint-11 | `views.tools` |
| 105 | `lint-12-heading-is-a-state` | manifest | module | `w: replace /en/words/view.tools "Lent out"` | false | lint-12 | `words.view.tools.en` |
| 106 | `lint-12-heading-with-a-mark` | manifest | module | `w: replace /en/words/field.name "Name ✓"` | false | lint-12 | `words.field.name.en` |
| 107 | `lint-12-folded` | manifest | module | `w: replace /ur-Latn/words/total.tools-lent "UDHAAR PAR!"` | false | lint-12 | `words.total.tools-lent.ur-Latn` |
| 108 | `lint-12-across-manifests` | manifest | cartridge | `w: replace /en/words/view.repairs "Lent out"` | false | lint-12 | `words.view.repairs.en` |
| 109 | `lint-13-confirmed-in-force` | manifest | module | `inForce {"classes":{},"confirmed":["tool.return"]}` | false | lint-13, words-written | `acts.tool.return` |
| 110 | `lint-13-confirmed-in-force-signed` | signed | module | `inForce {"classes":{},"confirmed":["tool.return"]}` | false | lint-13, words-written | `acts.tool.return` |
| 111 | `lint-13-two-signatures` | manifest | module | `m: replace /acts/tool.return/signs ["giver","receiver"]` | false | lint-13, words-written | `acts.tool.return` |
| 112 | `lint-13-missing-slot` | manifest | module | `w: replace /ur-Latn/words/act.tool.lend.confirm "{tool} udhaar dein."` | false | lint-13 | `words.act.tool.lend.confirm.ur-Latn` |
| 113 | `lint-14-not-yes-or-no` | manifest | module | `m: replace /views/tools.due/rows/when "dueBack"` | false | lint-14 | `views.tools.due.rows.when` |
| 114 | `lint-14-reads-a-seat` | manifest | module | `m: replace /views/tools.due/rows/when "lentBy != null"` | false | lint-14 | `views.tools.due.rows.when` |
| 115 | `lint-14-unbound-name` | manifest | module | `m: replace /views/tools.due/rows/when "owner = \"x\""` | false | lint-14 | `views.tools.due.rows.when` |
| 116 | `lint-14-reads-a-clock` | manifest | module | `m: replace /views/tools.due/rows/when "dueBack <= now()"` | false | lint-14 | `views.tools.due.rows.when` |
| 117 | `lint-14-order-by-seat` | manifest | module | `m: replace /views/tools/rows/order ["lentBy","id"]` | false | lint-14 | `views.tools.rows.order` |
| 118 | `lint-14-compute-type` | manifest | module | `m: add /views/tools/rows/compute {"lentBy":"\"x\""}` | false | lint-14 | `views.tools.rows.compute.lentBy` |
| 119 | `lint-14-state-not-a-state` | manifest | module | `m: add /views/tools/rows/state [{"is":"gone","when":"true"}]` | false | lint-14 | `views.tools.rows.state[0]` |
| 120 | `lint-14-choose-no-view` | manifest | module | `m: add /acts/tool.lend/inputs/tool/choose {"view":"shelves"}` | false | lint-14 | `acts.tool.lend.inputs.tool.choose` |
| 121 | `lint-14-choose-reads-a-seat` | manifest | module | `m: add /acts/tool.lend/inputs/tool/choose {"view":"tools","when":"lentBy = null"}` | false | lint-14 | `acts.tool.lend.inputs.tool.choose.when` |
| 122 | `lint-15-setting-no-act` | manifest | module | `m: add /settings {"opening":{"topic":"your-business","act":"tool.open","view":"tools"}}` | false | lint-15, words-written | `settings.opening` |
| 123 | `lint-15-setup-after-itself` | manifest | module | `m: add /setup {"first":{"act":"tool.add","done":{"view":"tools","when":"count(rows) > 0"},"after":"first"}}` | false | lint-15, words-written | `setup.first` |
| 124 | `lint-15-setup-done-condition` | manifest | module | `m: add /setup {"first":{"act":"tool.add","done":{"view":"tools","when":"count(rows)"}}}` | false | lint-15, words-written | `setup.first.done.when` |
| 125 | `refs-view-field` | manifest | module | `m: add /views/tools/fields/- "colour"` | false | refs, rows | `views.tools.fields` |
| 126 | `refs-act-not-in-role` | manifest | module | `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` | false | refs | `acts.tool.return` |
| 127 | `refs-effect-state` | manifest | module | `m: replace /acts/tool.return/effect "lent -> gone"` | false | refs | `acts.tool.return` |
| 128 | `refs-move` | manifest | module | `m: add /objects/tool/moves/- "in -> gone"` | false | refs | `objects.tool.moves` |
| 129 | `refs-when-empty` | manifest | module | `m: add /views/tools.due/whenEmpty ["tool.add"]` | false | refs | `views.tools.due.whenEmpty` |
| 130 | `refs-cartridge-without-module` | manifest | cartridge | no others | false | lint-3, lint-14, refs, words-written | `objects.repair.fields.tool` |
| 131 | `readers-hidden-field` | manifest | module | `m: add /objects/tool/fields/dueBack/readers {"holding":"tool.lend"}` | false | readers | `views.tools.rows` |
| 132 | `readers-hidden-object` | manifest | module | `m: add /objects/tool/readers {"holding":"tool.lend"}` | false | readers | `views.tools.rows` |
| 133 | `totals-not-a-state` | manifest | module | `m: replace /totals/tools-lent/at "gone"` | false | totals | `totals.tools-lent` |
| 134 | `totals-counts-a-stop` | manifest | module | `m: add /objects/tool/states/- "stopped"` · `m: replace /totals/tools-lent/at "stopped"` | false | totals, words-written | `totals.tools-lent` |
| 135 | `refusals-declared-twice` | manifest | cartridge | `m: add /refusals {"TOOL_GONE":"refusal.tool-gone"}` · `o.w: add /en/words/refusal.tool-gone "That tool is gone."` · `o.w: add /ur/words/refusal.tool-gone "وہ اوزار نہیں رہا۔"` · `o.w: add /ur-Latn/words/refusal.tool-gone "Woh auzaar nahin raha."` · `o.m: add /refusals {"TOOL_GONE":"refusal.tool-gone"}` | false | refusals | `refusals.TOOL_GONE` |
| 136 | `words-written-missing-key` | manifest | module | `w: remove /en/words/view.tools.empty` · `w: remove /ur/words/view.tools.empty` · `w: remove /ur-Latn/words/view.tools.empty` | false | words-written | `words` |
| 137 | `words-doc-missing` | manifest | module | `w: remove /ur` | false | words-doc |  |
| 138 | `words-doc-extra-key` | manifest | module | `w: add /en/about "tools"` | false | words-doc |  |
| 139 | `words-doc-version` | manifest | module | `w: replace /en/v "words/2"` | false | words-doc |  |
| 140 | `words-doc-language` | manifest | module | `w: replace /ur-Latn/lang "ur-Arab"` | false | words-doc |  |
| 141 | `words-doc-blank-word` | manifest | module | `w: replace /ur/words/view.tools " "` | false | words-doc |  |
| 142 | `words-doc-not-a-string` | manifest | module | `w: replace /en/words/view.tools 7` | false | words-doc |  |
| 143 | `words-hash-wrong` | manifest | module | `w: replace /en/words/view.tools "Every tool"` · hashes kept | false | words-hash |  |
| 144 | `words-table-language` | manifest | module | `w: copy /ur to /en` | false | words-table |  |
| 145 | `words-table-keys` | manifest | module | `w: remove /ur/words/view.tools.empty` | false | words-table |  |
| 146 | `in-force-none` | in-force |  | `table {"classes":{},"confirmed":[]}` | true | — |  |
| 147 | `in-force-table` | in-force |  | `table {"classes":{"tool.lend":"binds"},"confirmed":["tool.return"]}` | true | — |  |
| 148 | `in-force-not-an-object` | in-force |  | `table []` | false | in-force |  |
| 149 | `in-force-extra-key` | in-force |  | `table {"classes":{},"confirmed":[],"since":"2026-12-06"}` | false | in-force |  |
| 150 | `in-force-missing-key` | in-force |  | `table {"classes":{}}` | false | in-force |  |
| 151 | `in-force-unknown-class` | in-force |  | `table {"classes":{"tool.lend":"high"},"confirmed":[]}` | false | in-force |  |
| 152 | `in-force-inherited-name` | in-force |  | `table {"classes":{"tool.lend":"toString"},"confirmed":[]}` | false | in-force |  |
| 153 | `in-force-empty-name` | in-force |  | `table {"classes":{"":"binds"},"confirmed":[]}` | false | in-force |  |
| 154 | `in-force-confirmed-twice` | in-force |  | `table {"classes":{},"confirmed":["tool.lend","tool.lend"]}` | false | in-force |  |
| 155 | `in-force-confirmed-not-a-list` | in-force |  | `table {"classes":{},"confirmed":"tool.lend"}` | false | in-force |  |
| 156 | `words-doc-hash` | words-doc |  | the module's en document; hash: its words hash | true | — |  |
| 157 | `words-doc-jcs` | words-doc |  | the document of §0.3; hash: its SHA-256, given there | true | — |  |
| 158 | `words-doc-hash-differs` | words-doc |  | the module's en document; hash: the ur document's | false | words-hash |  |
| 159 | `words-doc-not-an-object` | words-doc |  | doc: "words/1"; hash: 64 zeros | false | words-doc |  |
| 160 | `lint-8-term` | manifest | module | `m: replace /objects/tool/term "Kept by Oreoasis."` | false | lint-8 | `objects.tool.term` |
| 161 | `lint-2-one-of` | manifest | module | `m: add /acts/tool.add/inputs/name/oneOf ["spanner","score"]` | false | lint-2 | `acts.tool.add.inputs.name.oneOf` |
| 162 | `lint-1-one-of-personal` | manifest | module | `m: add /acts/tool.add/inputs/name/oneOf ["spanner","phone"]` | false | lint-1 | `acts.tool.add.inputs.name.oneOf` |
| 163 | `lint-8-exchange` | manifest | module | `m: add /exchanges ["duedale-sync"]` · `w: add /en/words/exchange.duedale-sync "Sync"` · `w: add /ur/words/exchange.duedale-sync "ہم آہنگی"` · `w: add /ur-Latn/words/exchange.duedale-sync "Sync"` | false | lint-8 | `exchanges` |
| 164 | `lint-8-compute` | manifest | module | `m: add /views/tools/rows/compute {"name":"\"Powered by Oreoasis\""}` | false | lint-8 | `views.tools.rows.compute.name` |
| 165 | `lint-14-seat-view-name` | manifest | module | `m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"}` · `m: add /views/seats {"kind":"list","object":"seat","frame":true,"fields":["role","name","key"],"groupBy":"nothing","acts":[],"params":[],"readers":"every-seat","rows":{"when":"name = \"Alice\""}}` | false | lint-14, words-written | `views.seats.rows.when` |
| 166 | `lint-15-setup-seat-key` | manifest | module | `m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"}` · `m: add /views/seats {"kind":"list","object":"seat","frame":true,"fields":["role","name","key"],"groupBy":"nothing","acts":[],"params":[],"readers":"every-seat"}` · `m: add /setup {"first":{"view":"seats","done":{"view":"seats","when":"some r in rows satisfies r.key = \"did:kash:abc\""}}}` | false | lint-15, rows, words-written | `setup.first.done.when` |
| 167 | `rows-declared-empty` | manifest | module | `m: replace /views/tools.due/rows {}` | true | — |  |
| 168 | `rows-missing` | manifest | module | `m: remove /views/tools.due/rows` | false | rows | `views.tools.due` |
| 169 | `rows-ref-two-hops` | manifest | cartridge | `o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"}` · `m: replace /views/repairs/rows {"when":"tool.name != null and tool.home.name != null"}` | true | — |  |
| 170 | `rows-ref-third-hop` | manifest | cartridge | `o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"}` · `m: replace /views/repairs/rows {"when":"tool.home.home.name != null"}` | false | lint-14 | `views.repairs.rows.when` |
| 171 | `rows-ref-seats-compared` | manifest | cartridge | `o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"}` · `m: replace /views/repairs/rows {"when":"tool.lentBy = tool.home.lentBy"}` | false | lint-14 | `views.repairs.rows.when` |
| 172 | `rows-look` | manifest | cartridge | `m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"tool","take":"fault"}},"order":["firstFault","id"]}` | true | — |  |
| 173 | `rows-look-on-not-a-ref` | manifest | cartridge | `m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"fault","take":"fault"}}}` | false | rows | `views.repairs.rows.look.firstFault` |
| 174 | `rows-look-sum` | manifest | cartridge | `m: add /objects/repair/fields/parts {"type":"quantity"}` · `w: add /en/words/field.parts "Parts"` · `w: add /ur/words/field.parts "پرزے"` · `w: add /ur-Latn/words/field.parts "Purzay"` · `m: replace /views/repairs/rows {"look":{"partsUsed":{"in":["repair"],"by":"tool","on":"tool","take":"parts","sum":true}},"when":"partsUsed != null"}` | true | — |  |
| 175 | `rows-look-sum-not-a-quantity` | manifest | cartridge | `m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"tool","take":"fault","sum":true}}}` | false | rows | `views.repairs.rows.look.firstFault` |
| 176 | `rows-days` | manifest | module | `m: replace /views/tools.due/rows {"days":{"dueDay":{"of":"dueBack","zone":"at"},"thisDay":{"of":"asOf","zone":"now"}},"when":"state = \"lent\" and dueDay != null and dueDay <= thisDay","order":["dueBack","id"]}` | true | — |  |
| 177 | `rows-days-not-a-time` | manifest | module | `m: add /views/tools.due/rows/days {"nameDay":{"of":"name","zone":"at"}}` | false | rows | `views.tools.due.rows.days.nameDay` |
| 178 | `reader-rows-days-zone` | manifest | module | `m: add /views/tools.due/rows/days {"dueDay":{"of":"dueBack","zone":"here"}}` | false | reader | `views.tools.due.rows.days.dueDay` |
| 179 | `rows-union` | manifest | module | `m: replace /views/tools.due/rows {"of":[{"from":"tool","when":"state = \"lent\""},{"from":"tool","when":"state = \"in\" and dueBack != null"}],"order":["dueBack","id"]}` | true | — |  |
| 180 | `rows-union-order-not-given` | manifest | module | `m: replace /views/tools.due/rows {"of":[{"from":"tool","compute":{"sortKey":"name"}},{"from":"tool"}],"order":["sortKey","id"]}` | false | lint-14 | `views.tools.due.rows.order` |
| 181 | `rows-sent-from-nowhere` | manifest | cartridge | `m: replace /views/repairs/rows {"of":[{"from":"repair"},{"from":"tool"}]}` | false | rows | `views.repairs.rows.of[1].fields` |
| 182 | `reader-rows-union-one-part` | manifest | module | `m: replace /views/tools.due/rows {"of":[{"from":"tool"}]}` | false | reader | `views.tools.due.rows.of` |
| 183 | `rows-compute-cases` | manifest | module | `m: add /views/tools/rows/compute {"name":[{"when":"state = \"lent\"","value":"name + \" (lent)\""},{"when":"true","value":"name"}]}` | true | — |  |
| 184 | `rows-compute-case-not-yes-or-no` | manifest | module | `m: add /views/tools/rows/compute {"name":[{"when":"name","value":"name"}]}` | false | lint-14 | `views.tools.rows.compute.name[0].when` |
| 185 | `rows-compute-sent-nowhere` | manifest | module | `m: add /views/tools/rows/compute {"shelf":"name"}` | false | rows | `views.tools.rows.compute.shelf` |
| 186 | `rows-fields-present` | manifest | module | `m: add /views/tools/rows/fields ["name","dueBack"]` · `m: add /views/tools/rows/present {"dueBack":"state = \"lent\""}` | true | — |  |
| 187 | `rows-fields-not-the-views` | manifest | module | `m: add /views/tools/rows/fields ["name","lentAt"]` | false | rows | `views.tools.rows.fields` |
| 188 | `rows-present-not-sent` | manifest | module | `m: add /views/tools/rows/present {"lentAt":"state = \"lent\""}` | false | rows | `views.tools.rows.present.lentAt` |
| 189 | `rows-self-not-seats` | manifest | module | `m: add /views/tools/rows/self true` | false | rows | `views.tools.rows` |
| 190 | `offers-row` | manifest | module | `m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\"","by":["mandate","role:keeper"]},{"act":"tool.return","when":"state = \"lent\"","viewer":["owner","not-owner"]}]` | true | — |  |
| 191 | `offers-act-not-declared` | manifest | module | `m: add /views/tools.due/rows/offers [{"act":"tool.lend"}]` | false | offers | `views.tools.due.rows.offers[0]` |
| 192 | `offers-to-not-a-seat` | manifest | module | `m: add /views/tools/rows/offers [{"act":"tool.return","to":"name"}]` | false | offers | `views.tools.rows.offers[0]` |
| 193 | `offers-by-no-role` | manifest | module | `m: add /views/tools/rows/offers [{"act":"tool.return","by":["role:lender"]}]` | false | offers | `views.tools.rows.offers[0]` |
| 194 | `offers-named-act-to` | manifest | module | `m: replace /acts/tool.return/who "named"` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` · `m: add /views/tools/rows/offers [{"act":"tool.return","to":"lentBy"}]` | true | — |  |
| 195 | `offers-named-act-to-nobody` | manifest | module | `m: replace /acts/tool.return/who "named"` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` · `m: add /views/tools/rows/offers [{"act":"tool.return"}]` | false | offers | `views.tools.rows.offers[0]` |
| 196 | `offers-host-act` | manifest | module | `m: replace /acts/tool.return/who "host"` · `m: replace /acts/tool.return/signs ["host"]` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` · `m: add /views/tools/rows/offers [{"act":"tool.return"}]` | false | offers | `views.tools.rows.offers[0]` |
| 197 | `offers-view-offer-not-declared` | manifest | module | `m: add /views/tools.due/offer ["tool.add"]` | false | offers | `views.tools.due.offer` |
| 198 | `offers-when-empty-not-offered` | manifest | module | `m: remove /views/tools/offer` | false | offers | `views.tools.whenEmpty` |
| 199 | `lint-7-rows-offer-the-stop` | manifest | module | `m: replace /objects/tool/about "work"` · `m: add /objects/tool/states/- "stopped"` · `m: add /objects/tool/moves/- "lent -> stopped"` · `m: replace /acts/tool.add/rule "procedure"` · `m: replace /acts/tool.lend/rule "procedure"` · `m: replace /acts/tool.return/rule "procedure"` · `m: add /acts/stop {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool","fills":{"from":"row"}}},"effect":"lent -> stopped","consequence":"routine","boundary":"inside","who":"anyone","helper":"no","signs":["actor"],"rule":"procedure","entry":"ledger-entry/2"}` · `m: add /views/tools/acts/- "stop"` · `m: add /views/tools.due/acts/- "stop"` · `m: add /views/tools/rows/offers [{"act":"stop","when":"state = \"lent\""}]` · `w: add /en/words/act.stop "Stop"` · `w: add /ur/words/act.stop "روکیں"` · `w: add /ur-Latn/words/act.stop "Rokein"` · `w: add /en/words/state.tool.stopped "Stopped"` · `w: add /ur/words/state.tool.stopped "رکا ہوا"` · `w: add /ur-Latn/words/state.tool.stopped "Ruka hua"` · `m: add /views/tools.due/rows/offers [{"act":"stop","when":"state = \"lent\""}]` | true | — |  |
| 200 | `lint-7-rows-without-the-stop` | manifest | module | `m: replace /objects/tool/about "work"` · `m: add /objects/tool/states/- "stopped"` · `m: add /objects/tool/moves/- "lent -> stopped"` · `m: replace /acts/tool.add/rule "procedure"` · `m: replace /acts/tool.lend/rule "procedure"` · `m: replace /acts/tool.return/rule "procedure"` · `m: add /acts/stop {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool","fills":{"from":"row"}}},"effect":"lent -> stopped","consequence":"routine","boundary":"inside","who":"anyone","helper":"no","signs":["actor"],"rule":"procedure","entry":"ledger-entry/2"}` · `m: add /views/tools/acts/- "stop"` · `m: add /views/tools.due/acts/- "stop"` · `m: add /views/tools/rows/offers [{"act":"stop","when":"state = \"lent\""}]` · `w: add /en/words/act.stop "Stop"` · `w: add /ur/words/act.stop "روکیں"` · `w: add /ur-Latn/words/act.stop "Rokein"` · `w: add /en/words/state.tool.stopped "Stopped"` · `w: add /ur/words/state.tool.stopped "رکا ہوا"` · `w: add /ur-Latn/words/state.tool.stopped "Ruka hua"` | false | lint-7 | `views.tools.due.rows.offers` |
| 201 | `refs-fills-field` | manifest | module | `m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\""}]` · `m: add /acts/tool.lend/inputs/dueBack/fills {"from":"row","field":"dueBack"}` | true | — |  |
| 202 | `refs-fills-field-not-sent` | manifest | module | `m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\""}]` · `m: add /acts/tool.lend/inputs/dueBack/fills {"from":"row","field":"lentAt"}` | false | refs | `acts.tool.lend.inputs.dueBack.fills` |
| 203 | `engine-engagement` | manifest | cartridge | `m: add /objects/repair/fields/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /objects/repair/engine {"engagement":"job"}` | true | — |  |
| 204 | `engine-engagement-not-a-label` | manifest | cartridge | `m: add /objects/repair/engine {"engagement":"fault"}` | false | engine | `objects.repair.engine` |
| 205 | `engine-not-made` | manifest | module | `m: add /objects/tool/engine {"engagement":"name"}` | false | engine | `objects.tool.engine` |
| 206 | `engine-milestones` | manifest | cartridge | `o.m: add /objects/tool/engine {"engagement":"name"}` · `m: add /objects/repair/fields/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /objects/repair/engine {"milestones":"job","of":"tool"}` | true | — |  |
| 207 | `engine-milestones-of-not-an-engagement` | manifest | cartridge | `m: add /objects/repair/fields/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /objects/repair/engine {"milestones":"job","of":"tool"}` | false | engine | `objects.repair.engine` |
| 208 | `reader-engine-key` | manifest | cartridge | `m: add /objects/repair/engine {"engagement":"fault","of":"tool"}` | false | reader | `objects.repair.engine` |
| 209 | `engine-live` | manifest | cartridge | `m: add /objects/repair/fields/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /objects/repair/engine {"engagement":"job"}` · `m: add /views/repairs/live true` | true | — |  |
| 210 | `engine-live-without-engine` | manifest | module | `m: add /views/tools/live true` | false | engine | `views.tools` |
| 211 | `engine-joint` | manifest | cartridge | `o.m: add /objects/tool/engine {"engagement":"name"}` · `m: add /objects/repair/fields/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /objects/repair/engine {"milestones":"job","of":"tool"}` · `m: add /acts/repair.log/inputs/job {"type":"label"}` · `m: add /acts/repair.log/joint "draft_milestone"` | true | — |  |
| 212 | `engine-joint-unknown` | manifest | module | `m: add /acts/tool.add/joint "make_tool"` | false | engine | `acts.tool.add` |
| 213 | `engine-joint-not-milestones` | manifest | cartridge | `m: add /acts/repair.log/joint "draft_milestone"` | false | engine | `acts.repair.log` |
| 214 | `does-on-a-module` | manifest | module | `m: add /acts/tool.add/does {"sets":{"name":{"input":"name"}}}` | true | — |  |
| 215 | `does-required` | manifest | cartridge | `m: remove /acts/repair.fix/does` | false | does | `acts.repair.fix` |
| 216 | `does-names-its-object` | manifest | cartridge | `m: replace /acts/repair.log/inputs/repair/type "id"` | false | does | `acts.repair.log.does` |
| 217 | `does-the-core` | manifest | module | `m: replace /id "core"` · `m: add /acts/tool.add/does {}` | false | does | `acts.tool.add.does` |
| 218 | `does-checks` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}]` · `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"no-link","refuse":"REPAIR_REFUSED","says":"a fault is told in words, with no link"},{"unique":"fault","refuse":"REPAIR_REFUSED","says":"this fault is logged already"}]` | true | — |  |
| 219 | `does-check-not-registered` | manifest | cartridge | `m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}]` | false | does | `acts.repair.fix.does.checks[0]` |
| 220 | `does-check-state-not-a-state` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.fix/does/checks [{"state":"repair","in":["mended"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}]` | false | does | `acts.repair.fix.does.checks[0]` |
| 221 | `does-check-same-kinds` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"same":"repair","as":"tool","refuse":"REPAIR_REFUSED","says":"a repair is its own tool's"}]` | false | does | `acts.repair.log.does.checks[0]` |
| 222 | `does-check-shape-not-words` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"input":"tool","shape":"no-link","refuse":"REPAIR_REFUSED","says":"a tool is named with no link"}]` | false | does | `acts.repair.log.does.checks[0]` |
| 223 | `does-check-unique-not-a-field` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"unique":"repair","refuse":"REPAIR_REFUSED","says":"this repair is logged already"}]` | false | does | `acts.repair.log.does.checks[0]` |
| 224 | `does-check-named` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: replace /acts/repair.fix/who "named"` · `m: replace /roles/fixer/acts ["repair.log"]` · `m: add /acts/repair.fix/does/checks [{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault marks it fixed"}]` | true | — |  |
| 225 | `does-check-named-missing` | manifest | cartridge | `m: replace /acts/repair.fix/who "named"` · `m: replace /roles/fixer/acts ["repair.log"]` | false | does | `acts.repair.fix.does` |
| 226 | `does-check-same-person` | manifest | cartridge | `m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"}` · `m: add /acts/repair.fix/samePerson true` · `m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}]` | true | — |  |
| 227 | `does-check-same-person-missing` | manifest | cartridge | `m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"}` · `m: add /acts/repair.fix/samePerson true` | false | does | `acts.repair.fix.does` |
| 228 | `does-check-accepted` | manifest | cartridge | `o.m: add /objects/tool/engine {"engagement":"name"}` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/inputs/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /acts/repair.log/does/checks [{"accepted":"job","of":"tool","refuse":"REPAIR_REFUSED","says":"the engine reports this job neither accepted nor approved"}]` | true | — |  |
| 229 | `does-check-accepted-not-an-engagement` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/inputs/job {"type":"label"}` · `w: add /en/words/field.job "Job"` · `w: add /ur/words/field.job "کام"` · `w: add /ur-Latn/words/field.job "Kaam"` · `m: add /acts/repair.log/does/checks [{"accepted":"job","of":"tool","refuse":"REPAIR_REFUSED","says":"the engine reports this job neither accepted nor approved"}]` | false | does | `acts.repair.log.does.checks[0]` |
| 230 | `does-check-work-off-work` | manifest | cartridge | `m: add /acts/repair.fix/does/checks [{"work":"moving"}]` | false | does | `acts.repair.fix.does` |
| 231 | `reader-does-check-shape` | manifest | cartridge | `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"email","refuse":"REPAIR_REFUSED","says":"a fault is told in words"}]` | false | reader | `acts.repair.log.does.checks[0]` |
| 232 | `reader-does-check-says` | manifest | cartridge | `m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":" the repair is fixed already"}]` | false | reader | `acts.repair.fix.does.checks[0]` |
| 233 | `reader-does-check-refuse` | manifest | cartridge | `m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"repair_refused","says":"the repair is fixed already"}]` | false | reader | `acts.repair.fix.does.checks[0]` |
| 234 | `does-work-on` | manifest | cartridge | `o.m: add /objects/work {"about":"work","fields":{"title":{"type":"label"}},"states":["open","stopped","done"],"moves":["-> open","open -> stopped","open -> done"],"term":"Kept while the work is kept."}` · `m: add /acts/repair.fix/inputs/work {"type":"ref","kind":"work"}` · `w: add /en/words/field.work "Work"` · `w: add /ur/words/field.work "کام"` · `w: add /ur-Latn/words/field.work "Kaam"` · `m: replace /acts/repair.fix/rule "procedure"` · `m: add /acts/repair.fix/does/work {"on":"work"}` · `m: add /acts/repair.fix/does/checks [{"work":"moving"}]` | true | — |  |
| 235 | `does-work-checks-missing` | manifest | cartridge | `o.m: add /objects/work {"about":"work","fields":{"title":{"type":"label"}},"states":["open","stopped","done"],"moves":["-> open","open -> stopped","open -> done"],"term":"Kept while the work is kept."}` · `m: add /acts/repair.fix/inputs/work {"type":"ref","kind":"work"}` · `w: add /en/words/field.work "Work"` · `w: add /ur/words/field.work "کام"` · `w: add /ur-Latn/words/field.work "Kaam"` · `m: replace /acts/repair.fix/rule "procedure"` · `m: add /acts/repair.fix/does/work {"on":"work"}` | false | does | `acts.repair.fix.does` |
| 236 | `does-work-rule-without-work` | manifest | cartridge | `m: replace /acts/repair.fix/rule "procedure"` | false | does | `acts.repair.fix.does` |
| 237 | `does-sets` | manifest | cartridge | `m: replace /acts/repair.log/does/sets {"tool":{"input":"tool"},"fault":{"input":"fault","else":"tool.name"},"loggedBy":{"act":"by"},"fixedAt":null}` | true | — |  |
| 238 | `does-sets-not-a-field` | manifest | cartridge | `m: add /acts/repair.log/does/sets/colour {"input":"fault"}` | false | does | `acts.repair.log.does.sets.colour` |
| 239 | `does-sets-no-input` | manifest | cartridge | `m: replace /acts/repair.log/does/sets/fault {"input":"note"}` | false | does | `acts.repair.log.does.sets.fault` |
| 240 | `does-sets-not-a-word` | manifest | cartridge | `m: replace /acts/repair.fix/does/sets/fixedAt {"act":"rule"}` | false | does | `acts.repair.fix.does.sets.fixedAt` |
| 241 | `reader-does-sets-keep-and-else` | manifest | cartridge | `m: replace /acts/repair.log/does/sets/fault {"input":"fault","keep":true,"else":"tool.name"}` | false | reader | `acts.repair.log.does.sets.fault` |
| 242 | `does-also` | manifest | cartridge | `m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true}` · `w: add /en/words/field.earlier "Earlier repair"` · `w: add /ur/words/field.earlier "پچھلی مرمت"` · `w: add /ur-Latn/words/field.earlier "Pichhli marammat"` · `m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"fixed","sets":{"fixedAt":{"act":"now"}}}]` | true | — |  |
| 243 | `does-also-not-a-state` | manifest | cartridge | `m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true}` · `w: add /en/words/field.earlier "Earlier repair"` · `w: add /ur/words/field.earlier "پچھلی مرمت"` · `w: add /ur-Latn/words/field.earlier "Pichhli marammat"` · `m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"mended"}]` | false | does | `acts.repair.log.does.also[0]` |
| 244 | `does-also-another-manifests` | manifest | cartridge | `o.m: add /acts/tool.add/does {}` · `m: add /acts/repair.log/does/also [{"at":"tool","state":"lent"}]` | false | does | `acts.repair.log.does.also[0]` |
| 245 | `does-on-another-manifests` | manifest | cartridge | `m: add /acts/repair.lend {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool"}},"effect":"in -> lent","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{}}` · `m: add /roles/fixer/acts/- "repair.lend"` · `w: add /en/words/act.repair.lend "Lend for repair"` · `w: add /ur/words/act.repair.lend "مرمت کے لیے ادھار دیں"` · `w: add /ur-Latn/words/act.repair.lend "Marammat ke liye udhaar dein"` | false | does | `acts.repair.lend.does` |
| 246 | `reader-does-also-neither` | manifest | cartridge | `m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true}` · `w: add /en/words/field.earlier "Earlier repair"` · `w: add /ur/words/field.earlier "پچھلی مرمت"` · `w: add /ur-Latn/words/field.earlier "Pichhli marammat"` · `m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"]}]` | false | reader | `acts.repair.log.does.also[0]` |
| 247 | `does-also-makes-a-thing` | manifest | cartridge | `o.m: add /objects/thing {"about":"thing","fields":{"name":{"type":"label"},"place":{"type":"label"},"dueBy":{"type":"day"}},"states":["kept"],"moves":["-> kept"],"term":"Kept while it is kept."}` · `m: add /acts/repair.log/inputs/spare {"type":"new-id","kind":"thing","optional":true}` · `w: add /en/words/field.spare "Spare"` · `w: add /ur/words/field.spare "فالتو پرزہ"` · `w: add /ur-Latn/words/field.spare "Faaltu purza"` · `m: add /acts/repair.log/does/also [{"makes":"thing","id":"spare","sets":{"name":{"input":"fault"}}}]` | true | — |  |
| 248 | `does-also-makes-not-a-new-thing` | manifest | cartridge | `m: add /acts/repair.log/does/also [{"makes":"thing","id":"tool","sets":{"name":{"input":"fault"}}}]` | false | does | `acts.repair.log.does.also[0]` |
| 249 | `reader-does-also-makes` | manifest | cartridge | `m: add /acts/repair.log/does/also [{"makes":"tool","id":"repair","sets":{}}]` | false | reader | `acts.repair.log.does.also[0]` |
| 250 | `does-alone` | manifest | cartridge | `m: add /objects/repair/states/- "checked"` · `m: add /objects/repair/moves/- "fixed -> checked"` · `m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}}` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `w: add /en/words/act.repair.check "Check the repair"` · `w: add /ur/words/act.repair.check "مرمت جانچیں"` · `w: add /ur-Latn/words/act.repair.check "Marammat jaanchein"` · `w: add /en/words/state.repair.checked "Checked"` · `w: add /ur/words/state.repair.checked "جانچ لی گئی"` · `w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi"` · `m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"}` · `m: add /acts/repair.fix/samePerson true` · `m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}]` · `m: add /acts/repair.fix/does/alone "repair.check"` | true | — |  |
| 251 | `does-alone-without-same-person` | manifest | cartridge | `m: add /acts/repair.fix/does/alone "repair.log"` | false | does | `acts.repair.fix.does.alone` |
| 252 | `does-alone-helper` | manifest | cartridge | `m: add /objects/repair/states/- "checked"` · `m: add /objects/repair/moves/- "fixed -> checked"` · `m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}}` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `w: add /en/words/act.repair.check "Check the repair"` · `w: add /ur/words/act.repair.check "مرمت جانچیں"` · `w: add /ur-Latn/words/act.repair.check "Marammat jaanchein"` · `w: add /en/words/state.repair.checked "Checked"` · `w: add /ur/words/state.repair.checked "جانچ لی گئی"` · `w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi"` · `m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"}` · `m: add /acts/repair.fix/samePerson true` · `m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}]` · `m: add /acts/repair.fix/does/alone "repair.check"` · `m: replace /acts/repair.fix/helper "prepares"` | false | does | `acts.repair.fix.does.alone` |
| 253 | `does-alone-above-its-class` | manifest | cartridge | `m: add /objects/repair/states/- "checked"` · `m: add /objects/repair/moves/- "fixed -> checked"` · `m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}}` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `w: add /en/words/act.repair.check "Check the repair"` · `w: add /ur/words/act.repair.check "مرمت جانچیں"` · `w: add /ur-Latn/words/act.repair.check "Marammat jaanchein"` · `w: add /en/words/state.repair.checked "Checked"` · `w: add /ur/words/state.repair.checked "جانچ لی گئی"` · `w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi"` · `m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"}` · `m: add /acts/repair.fix/samePerson true` · `m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}]` · `m: add /acts/repair.fix/does/alone "repair.check"` · `m: add /acts/repair.fix/does/checks/- {"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}` · `m: replace /acts/repair.check/consequence "binds"` · `w: add /en/words/act.repair.check.confirm "Check {repair}."` · `w: add /ur/words/act.repair.check.confirm "{repair} جانچیں۔"` · `w: add /ur-Latn/words/act.repair.check.confirm "{repair} jaanchein."` | false | does | `acts.repair.fix.does.alone` |
| 254 | `state-guard-binds` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` | true | — |  |
| 255 | `state-guard-leaving` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` · `m: add /acts/repair.note {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}},"fault":{"type":"text"}},"effect":"logged -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"fault":{"input":"fault"}}}}` · `m: add /roles/fixer/acts/- "repair.note"` · `w: add /en/words/act.repair.note "Note the fault"` · `w: add /ur/words/act.repair.note "خرابی لکھیں"` · `w: add /ur-Latn/words/act.repair.note "Kharaabi likhein"` | false | state-guard | `acts.repair.note.does` |
| 256 | `state-guard-checked-from` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` · `m: add /acts/repair.note {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}},"fault":{"type":"text"}},"effect":"logged -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"fault":{"input":"fault"}}}}` · `m: add /roles/fixer/acts/- "repair.note"` · `w: add /en/words/act.repair.note "Note the fault"` · `w: add /ur/words/act.repair.note "خرابی لکھیں"` · `w: add /ur-Latn/words/act.repair.note "Kharaabi likhein"` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.note/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"a fixed repair is settled"}]` | true | — |  |
| 257 | `state-guard-also` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` · `m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true}` · `w: add /en/words/field.earlier "Earlier repair"` · `w: add /ur/words/field.earlier "پچھلی مرمت"` · `w: add /ur-Latn/words/field.earlier "Pichhli marammat"` · `m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"fixed"}]` | false | state-guard | `acts.repair.log.does.also[0]` |
| 258 | `state-guard-reached-by-also` | manifest | cartridge | `m: add /objects/batch {"about":"thing","fields":{"title":{"type":"label"}},"states":["open","done"],"moves":["-> open","open -> done"],"term":"Kept while the tool room keeps the tool.","subject":"title"}` · `m: add /acts/batch.close {"version":1,"on":"batch","inputs":{"batch":{"type":"ref","kind":"batch"},"repair":{"type":"ref","kind":"repair"}},"effect":"open -> done","consequence":"binds","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"state":"batch","in":["open"],"refuse":"REPAIR_REFUSED","says":"the batch is closed already"}],"also":[{"at":"repair","in":["logged"],"state":"fixed"}]}}` · `m: add /acts/batch.open {"version":1,"on":"batch","inputs":{"batch":{"type":"new-id","kind":"batch"},"title":{"type":"label"}},"effect":"-> open","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"title":{"input":"title"}}}}` · `m: replace /roles/fixer/acts ["repair.log","repair.fix","batch.open","batch.close"]` · `w: add /en/words/act.batch.open "Open a batch"` · `w: add /ur/words/act.batch.open "کھیپ کھولیں"` · `w: add /ur-Latn/words/act.batch.open "Khep kholein"` · `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `w: add /en/words/object.batch "Batch"` · `w: add /ur/words/object.batch "کھیپ"` · `w: add /ur-Latn/words/object.batch "Khep"` · `w: add /en/words/state.batch.open "Open"` · `w: add /ur/words/state.batch.open "کھلی"` · `w: add /ur-Latn/words/state.batch.open "Khuli"` · `w: add /en/words/state.batch.done "Done"` · `w: add /ur/words/state.batch.done "مکمل"` · `w: add /ur-Latn/words/state.batch.done "Mukammal"` · `w: add /en/words/field.title "Title"` · `w: add /ur/words/field.title "عنوان"` · `w: add /ur-Latn/words/field.title "Unwaan"` · `w: add /en/words/field.batch "Batch"` · `w: add /ur/words/field.batch "کھیپ"` · `w: add /ur-Latn/words/field.batch "Khep"` · `w: add /en/words/act.batch.close "Close the batch"` · `w: add /ur/words/act.batch.close "کھیپ بند کریں"` · `w: add /ur-Latn/words/act.batch.close "Khep band karein"` · `w: add /en/words/act.batch.close.confirm "Close {batch} with {repair}."` · `w: add /ur/words/act.batch.close.confirm "{batch} کو {repair} کے ساتھ بند کریں۔"` · `w: add /ur-Latn/words/act.batch.close.confirm "{batch} ko {repair} ke saath band karein."` | false | state-guard | `acts.repair.fix.does` |
| 259 | `state-guard-reopen` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` · `m: add /objects/repair/moves/- "fixed -> logged"` · `m: add /acts/repair.reopen {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{}}` · `m: add /roles/fixer/acts/- "repair.reopen"` · `w: add /en/words/act.repair.reopen "Reopen"` · `w: add /ur/words/act.repair.reopen "دوبارہ کھولیں"` · `w: add /ur-Latn/words/act.repair.reopen "Dobara kholein"` | false | state-guard | `acts.repair.reopen.does` |
| 260 | `follows` | manifest | cartridge | `m: add /objects/repair/fields/returnedAt {"type":"time"}` · `w: add /en/words/field.returnedAt "Returned on"` · `w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ"` · `w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh"` · `m: add /objects/repair/follows [{"act":"tool.return","at":"tool","in":["fixed"],"sets":{"returnedAt":{"act":"now"}}}]` | true | — |  |
| 261 | `follows-guarded` | manifest | cartridge | `m: replace /acts/repair.fix/consequence "binds"` · `w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed."` · `w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔"` · `w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein."` · `m: add /objects/repair/fields/returnedAt {"type":"time"}` · `w: add /en/words/field.returnedAt "Returned on"` · `w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ"` · `w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh"` · `m: add /objects/repair/follows [{"act":"tool.return","at":"tool","sets":{"returnedAt":{"act":"now"}}}]` | false | state-guard | `objects.repair.follows[0]` |
| 262 | `follows-wrong-act` | manifest | cartridge | `m: add /objects/repair/fields/returnedAt {"type":"time"}` · `w: add /en/words/field.returnedAt "Returned on"` · `w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ"` · `w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh"` · `m: add /objects/repair/follows [{"act":"repair.fix","at":"tool","sets":{"returnedAt":{"act":"now"}}}]` | false | follows | `objects.repair.follows[0]` |
| 263 | `follows-not-made` | manifest | module | `m: add /objects/tool/follows [{"act":"tool.lend","at":"name","sets":{}}]` | false | follows | `objects.tool.follows[0]` |
| 264 | `boundary-local-act` | manifest | module | `m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"}` · `m: replace /acts/tool.lend/consequence "reaches-out"` | false | boundary | `acts.tool.lend` |
| 265 | `signs-host` | manifest | module | `m: replace /acts/tool.add/who "host"` · `m: replace /acts/tool.add/signs ["host"]` · `m: replace /acts/tool.add/helper "no"` · `m: replace /roles/keeper/acts ["tool.lend","tool.return"]` | true | — |  |
| 266 | `signs-host-without-who` | manifest | module | `m: replace /acts/tool.add/signs ["host"]` | false | signs | `acts.tool.add.signs` |
| 267 | `signs-counterparty-inside` | manifest | module | `m: replace /acts/tool.lend/signs ["giver","counterparty"]` | false | signs | `acts.tool.lend.signs` |
| 268 | `reader-act-signs-unknown` | manifest | module | `m: replace /acts/tool.add/signs ["clerk"]` | false | reader | `acts.tool.add` |
| 269 | `lint-9-anyone-routine` | manifest | module | `m: replace /acts/tool.return/who "anyone"` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` | true | — |  |
| 270 | `lint-9-anyone-reaches-out` | manifest | module | `m: replace /acts/tool.return/who "anyone"` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` · `m: replace /acts/tool.return/consequence "reaches-out"` · `w: add /en/words/act.tool.return.confirm "Take back {tool}."` · `w: add /ur/words/act.tool.return.confirm "{tool} واپس لیں۔"` · `w: add /ur-Latn/words/act.tool.return.confirm "{tool} wapas lein."` | false | lint-9 | `acts.tool.return` |
| 271 | `lint-4-reaches-out-helper` | manifest | module | `m: replace /acts/tool.add/consequence "reaches-out"` · `w: add /en/words/act.tool.add.confirm "Add {name}."` · `w: add /ur/words/act.tool.add.confirm "{name} شامل کریں۔"` · `w: add /ur-Latn/words/act.tool.add.confirm "{name} shaamil karein."` | false | lint-4 | `acts.tool.add` |
| 272 | `lint-4-frame-act-helper-does` | manifest | module | `m: add /acts/tool.add/frame true` · `m: replace /acts/tool.add/helper "does"` | false | lint-4, lint-10 | `acts.tool.add` |
| 273 | `lint-4-binding-frame-act-prepared` | manifest | module | `m: replace /acts/tool.lend/inputs/dueBack {"type":"mandate"}` · `m: replace /acts/tool.lend/consequence "binds"` · `m: add /acts/tool.lend/frame true` · `m: replace /acts/tool.lend/helper "prepares"` | false | lint-4, lint-10 | `acts.tool.lend` |
| 274 | `lint-4-who-word-helper` | manifest | module | `m: replace /acts/tool.return/who "named"` · `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` · `m: replace /acts/tool.return/helper "prepares"` | false | lint-4 | `acts.tool.return` |
| 275 | `lint-3-group-by-a-kind` | manifest | module | `m: replace /views/tools/groupBy "tool"` · `w: add /en/words/grouping.tool "By tool"` · `w: add /ur/words/grouping.tool "اوزار"` · `w: add /ur-Latn/words/grouping.tool "Auzaar"` | true | — |  |
| 276 | `lint-3-group-by-no-kind` | manifest | module | `m: replace /views/tools/groupBy "shelf"` | false | lint-3, words-written | `views.tools` |
| 277 | `totals-by-without-a-ref` | manifest | cartridge | `m: replace /totals/repairs-done/by ["thing","period"]` | false | totals | `totals.repairs-done.by` |
| 278 | `totals-keys` | manifest | cartridge | `o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"}` · `m: add /totals/repairs-done/keys {"tool":"tool.home"}` | true | — |  |
| 279 | `totals-keys-period` | manifest | cartridge | `m: add /totals/repairs-done/keys {"period":"fixedAt"}` | false | totals | `totals.repairs-done.keys.period` |
| 280 | `reader-total-time-missing` | manifest | module | `m: remove /totals/tools-lent/time` | false | reader | `totals.tools-lent.time` |
| 281 | `totals-time-not-a-time` | manifest | module | `m: replace /totals/tools-lent/time "dueBack"` | false | totals | `totals.tools-lent.time` |
| 282 | `totals-when` | manifest | module | `m: add /totals/tools-lent/when "dueBack != null"` | true | — |  |
| 283 | `readers-total-hidden-field` | manifest | module | `m: add /objects/tool/fields/dueBack/readers {"holding":"tool.lend"}` · `m: add /totals/tools-lent/when "dueBack != null"` | false | readers | `totals.tools-lent` |
| 284 | `lint-5-a-word-is-whole` | manifest | module | `m: add /objects/tool/fields/costume {"type":"label"}` · `w: add /en/words/field.costume "Costume"` · `w: add /ur/words/field.costume "لباس"` · `w: add /ur-Latn/words/field.costume "Libaas"` | true | — |  |
| 285 | `lint-5-price-field` | manifest | module | `m: add /objects/tool/fields/price {"type":"label"}` | false | lint-5, words-written | `objects.tool.fields.price` |
| 286 | `lint-5-joined` | manifest | module | `m: add /objects/tool/fields/stockvalue {"type":"label"}` | false | lint-5, words-written | `objects.tool.fields.stockvalue` |
| 287 | `names-distinct` | manifest | cartridge | `o.m: add /exchanges ["tools-csv"]` · `m: add /exchanges ["repairs-csv"]` · `w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet"` · `w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein"` | true | — |  |
| 288 | `names-total-twice` | manifest | cartridge | `m: add /totals/tools-lent {"counts":"repair","at":"fixed","time":"fixedAt","by":["period"]}` | false | names | `totals.tools-lent` |
| 289 | `names-word-twice` | manifest | cartridge | `w: add /en/words/field.tool "Tool"` · `w: add /ur/words/field.tool "اوزار"` · `w: add /ur-Latn/words/field.tool "Auzaar"` | false | names | `words` |
| 290 | `names-exchange-twice` | manifest | cartridge | `o.m: add /exchanges ["tools-csv"]` · `m: add /exchanges ["tools-csv"]` · `w: add /en/words/exchange.tools-csv "Tools, as a spreadsheet"` · `w: add /ur/words/exchange.tools-csv "اوزار، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.tools-csv "Auzaar, spreadsheet mein"` | false | names | `exchanges.tools-csv` |
| 291 | `exports-csv` | manifest | cartridge | `m: add /exchanges ["repairs-csv"]` · `w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet"` · `w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein"` · `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool","fixedAt"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"},{"column":"tool","is":"tool.title"},{"column":"fixed","is":"fixedAt"},{"column":"state","is":"state"}]}}` | true | — |  |
| 292 | `exports-no-exchange` | manifest | cartridge | `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool","fixedAt"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"},{"column":"tool","is":"tool.title"},{"column":"fixed","is":"fixedAt"},{"column":"state","is":"state"}]}}` | false | exports | `exports.repairs-csv` |
| 293 | `exports-seat-field` | manifest | cartridge | `m: add /exchanges ["repairs-csv"]` · `w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet"` · `w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein"` · `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","loggedBy"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"}]}}` | false | exports | `exports.repairs-csv.fields` |
| 294 | `exports-column-not-sent` | manifest | cartridge | `m: add /exchanges ["repairs-csv"]` · `w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet"` · `w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein"` · `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fixed","is":"fixedAt"}]}}` | false | exports | `exports.repairs-csv.columns` |
| 295 | `exports-ics-fields` | manifest | cartridge | `m: add /exchanges ["repairs-ics"]` · `w: add /en/words/exchange.repairs-ics "Repairs, as a calendar"` · `w: add /ur/words/exchange.repairs-ics "مرمتیں، کیلنڈر میں"` · `w: add /ur-Latn/words/exchange.repairs-ics "Marammatein, calendar mein"` · `m: add /exports {"repairs-ics":{"as":"ics","file":"repairs.ics","object":"repair","fields":["fault"],"rows":{},"calendar":"Repairs"}}` | false | exports | `exports.repairs-ics.fields` |
| 296 | `exports-from-seats` | manifest | cartridge | `o.m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"}` · `m: add /exchanges ["repairs-csv"]` · `w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet"` · `w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں"` · `w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein"` · `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault"],"rows":{"of":[{"from":"repair"},{"from":"seat","fields":["fault"],"compute":{"fault":"role"}}]},"columns":[{"column":"fault","is":"fault"}]}}` | false | exports | `exports.repairs-csv` |
| 297 | `reader-exports-file` | manifest | cartridge | `m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.ics","object":"repair","fields":["fault"],"rows":{},"columns":[{"column":"fault","is":"fault"}]}}` | false | reader | `exports.repairs-csv` |
| 298 | `lint-10-rows-from-seats` | manifest | cartridge | `o.m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"}` · `m: replace /views/repairs/rows {"of":[{"from":"repair"},{"from":"seat","fields":["fault"],"compute":{"fault":"role"}}]}` | false | lint-10 | `views.repairs` |
| 299 | `lint-14-order-by-a-computed-seat` | manifest | module | `m: replace /views/tools/rows {"compute":{"holder":"lentBy"},"order":["holder","id"]}` | false | lint-14 | `views.tools.rows.compute.holder` |
| 300 | `shape-foreign-ulid` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-ulid","refuse":"REPAIR_REFUSED","says":"a fault is named by the engine's own id"}]` | true | — |  |
| 301 | `reader-foreign-ulid-with-prefix` | manifest | cartridge | `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-ulid","prefix":"eng","refuse":"REPAIR_REFUSED","says":"a fault is named by the engine's own id"}]` | false | reader | `acts.repair.log.does.checks[0]` |
| 302 | `shape-foreign-id` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-id","prefix":"eng","refuse":"REPAIR_REFUSED","says":"a fault is named by another part's id"}]` | true | — |  |
| 303 | `reader-foreign-id-without-prefix` | manifest | cartridge | `m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-id","refuse":"REPAIR_REFUSED","says":"a fault is named by another part's id"}]` | false | reader | `acts.repair.log.does.checks[0]` |
| 304 | `does-check-foreign-ulid-not-words` | manifest | cartridge | `m: add /refusals {"REPAIR_REFUSED":"refusal.repair"}` · `w: add /en/words/refusal.repair "That cannot be done to this repair."` · `w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔"` · `w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta."` · `m: add /acts/repair.log/does/checks [{"input":"tool","shape":"foreign-ulid","refuse":"REPAIR_REFUSED","says":"a tool is named by the engine's own id"}]` | false | does | `acts.repair.log.does.checks[0]` |

### 10.7 What this version does not cover

These cases test nothing of the following:
- P-256 publishers;
- a payload that is not canonical, or that repeats a member name;
- the two spellings of one key on the trusted list;
- extra members of an envelope;
- envelopes so malformed that the reference throws;
- a field's `kinds` that is not a list;
- `requires`.

§11 says why. Each is left until the rules decide, because a case would fix a behaviour that may be a fault.

Nor do they test what a host keeps (§8): how it computes rows, applies readers, builds offers, carries out a declared act, writes an exchange's file or asks the engine's joints. This format states no rule for those, so there is nothing to test here.

---

## 11. Where the reference does more, or less, than it says

These are what the reference does today. A case is never edited to make code pass. A change here follows the route in *Who writes the rules*.

1. **The signed payload need not be canonical.** The checker parses whatever bytes were signed. Bytes that are not their own JCS form pass, and so do duplicate member names, of which the last is kept, and a leading byte-order mark. Attest's registry text for the payload type says *canonical*. Two implementations can read one signed payload differently when it repeats a member.
2. **Spellings are compared exactly.** `publisher` is compared with `keyid`, and `keyid` with `trusted`, as strings. A host that trusts `did:kash:X` refuses the same key's `did:key`. A keyid with a `#fragment` passes when it is written the same way in all three places. did-kash.md §2(4) says the spellings are one party.
3. **A P-256 publisher is accepted** (ES256, DER, low-S), though `ManifestSigner` describes one key and this format asks for no second algorithm.
4. **Some malformed envelopes throw** (a `TypeError`) instead of returning a problem: a missing or non-array `signatures`, or a `null` signature. Members other than `payloadType`, `payload` and `signatures`, and a signature's members other than `keyid` and `sig`, are ignored.
5. **A field's `kinds` is checked only for being present.** A `kinds` of `5` makes `lintManifest` throw. A `kinds` of `"ab"` is read as the kinds `a` and `b`.
6. **`fills.input` and `fills.field` are tested as `String(value)`,** so a non-string whose string form is a WORD passes.
7. **`requires` is never compared with `others`.** A module and a cartridge are linted alike, but for `does` (§3.4).
8. **The readers lint is textual.** It flags a restricted field's name inside a string literal. It also flags any `.<name>` in an expression when some object of the manifest or the others has a restricted field of that name, whatever object the path reaches, so a field of the same name on another object is flagged too.
9. **A computed condition's type is not compared with its field's type.** `compute: { "title": "1 + 1" }` passes when `title` is a label: a condition may give words, a number or a yes or no to any plain field. A computed path's value is compared (lint 14).
10. **Condition sizes differ.** The reader counts UTF-16 code units and the parser counts UTF-8 bytes, so a condition in Urdu can pass the first and fail the second.
11. **Lint 12 lower-cases with the host's locale.** Under a Turkish or Azeri locale, `I` becomes `ı`, and a heading and a state can compare differently.
12. **Lint 4's receipt rule never stands alone.** `[boundary]` refuses every act whose boundary is a receipt, so lint 4's rule (a receipt boundary on an act that neither binds nor reaches out) only adds a second problem at the same path. It still refuses an act about a person that crosses the boundary: `about-a-person` is neither `binds` nor `reaches-out`.
13. **The id-prefix check compares the others with each other,** so a manifest can be refused for a collision between two of the manifests it stands on.
14. **One check in lint 1 cannot fire** once the reader has passed: `about` `person` or `people`.
15. **`INPUT_TYPES` lists `mandate` twice.**
16. **The comment at the head of `format.ts` names `input.<act>.<input>`,** but the code requires `field.<input>`. It also leaves out `exchange.<x>`, which the code requires.
17. **A test name misleads.** The reference's test *a second signature's act with no sentence* passes because of a `refs` problem, not lint 13.
18. **The core is told by its name.** A manifest whose `id` is `core` is held as the core (§3.1). Nothing checks that it is the host's own core, so any manifest may take the name. It only restricts: the core's acts may not declare `does`, and its objects may not follow or stand for the engine's. A cartridge named `core` can pass only with no acts.
19. **A total's `when` is read as a non-empty string,** not as a condition: the reader does not trim it or count its length. Lint 14 parses it, so a blank or over-long `when` is refused there, not by the reader.
20. **Two code patterns.** A check's `refuse` is a code (§1.1: `^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`), and a key of `refusals` matches `^[A-Z][A-Z0-9_]{2,63}$`. A code only one of them allows (`AB`, `A__B`, `A_`) cannot be both declared and refused with: the reader refuses it in one place, or `[does]` finds it unregistered.
21. **Ordering by an id is held three ways.** A part's `order` takes `id` whatever its kind. A union's `order` refuses an id of a kind about `seat`, even in a `frame` view. A computed path to a seat's id orders in a `frame` view alone. Only a `frame` view draws seats (lint 10), so no manifest outside the frame is affected.

---

## 12. Changelog

| Version | Date | Change |
|---|---|---|
| **module-manifest/3, text v1.1** | 2027-01-02 | **RW-46.** One more field type and input type, `measure`: a reading in one of the eight units of a quantity or in degrees Celsius or Fahrenheit, with tenths and below nought in degrees (§13.2, §13.8). It is not added up, orders no rows, and is no `quantity` (§13.4). A total may not read one whose name is a person's (§13.3, rule 1). The format id is unchanged, and so are `quantity` and its units. `module-manifest/2` is unchanged but for one refusal's words: the type `measure` in it is refused with the name of the format that has it. Twelve cases added, 109 in all, and none of the 97 before them changed. The reference is 0.1.0-alpha.8. **Not published.** |
| **module-manifest/3, text v1** | 2027-01-01 | **OS-M1 (2/2).** A second format, in §13: a total that sums, by the month, by a kind with a hyphen in its name, and by two groupings at once; a look-up by two references; a role's usual groups; the check shape `host`. A floor under every total of the format, and one refusal for a cartridge's offers. `module-manifest/2` is unchanged, with its text, its cases and every verdict. The reference is 0.1.0-alpha.7. **Not published.** |
| **module-manifest/2, text v2.3** | 2026-12-27 | **KS-B3.** No name and no case changes, and the format id is unchanged. **One verdict does:** a number written in a condition has at most 34 significant digits, in at most 64 characters, and a longer one is refused by lint 14, as outside the subset ([feel-subset.md](feel-subset.md) v1.1). §4.6 and §6.2 say what a reader does where the runtime has no memory or no algorithm: it throws, and names no problem of the manifest's. A check said *the envelope does not hold JSON* there, a condition was null, and a table of the acts in force was called of the wrong shape. The reference's line names no version that falls behind. The reference is 0.1.0-alpha.6. **Not published.** |
| **module-manifest/2, text v2.2** | 2026-12-16 | **OS-7id (1/2).** §1.9: one more member of `SHAPES`, `foreign-ulid` (an id the engine minted, exactly a ULID, no `prefix`; a `prefix` beside it is refused by the reader at the check, as `foreign-id` without one is). `foreign-id` and every other name, case and verdict are unchanged; **the format id is unchanged** (a value added to a closed list is not a new shape of the document, see the opening rule). Oreoasis's rule is its ADR-0051. Five cases added (300 to 304: the shape valid, a prefix beside it refused, `foreign-id` with its prefix valid, without it refused, and the shape on a `ref` input refused at `does`); three of the five held on alpha.3 already (301 to 303); 300 and 304 were red there. `cases.json` grows from 4,023,274 to 4,126,004 bytes. The reference is 0.1.0-alpha.4. **Not published.** |
| **module-manifest/2, text v2.1** | 2026-12-14 | **OS-11t.** §7.3: every check that takes the acts in force holds them to `readInForce`'s shape and throws the one `TypeError` for anything it would refuse, as for a missing table; `readInForce` refuses a table or `classes` that is not a plain object. The format, every name and every case are unchanged. The reference is 0.1.0-alpha.3. |
| **module-manifest/2, text v2** | 2026-12-14 | **OS-11s.** Written from the source of `@kashscript/module-manifest` 0.1.0-alpha.2 (attest 0.3.0-alpha.11, predicate 0.3.0-alpha.12), the one implementation since the package's ADR-0043. The format id, every registered name and the code are unchanged; the text now says what the code does. **Added to the format:** `signs` is a closed list (§1.9); `does` on an act, required on a cartridge's; `follows` and `engine` on an object; the engine's joint `draft_milestone`; every rows member (`from`, unions, `self`, `id`, look-ups, days, values by cases, `fields`, `present`, nests of nests, offers) and a view's `offer` and `live`; a total's `time` (required), `when` and `keys`; `exports`, an exchange's file as `csv` or `ics`. Groupings lose `project`, and a view or a total may group by an object's kind. **New checks (§3.4):** `rows`, `offers`, `boundary`, `signs`, `does`, `state-guard`, `follows`, `engine`, `exports` and `names`, and wider lints 3, 4, 5, 7, 8, 9, 10 and 14, `refs` (fills from a row), `readers` (every part, nest, look-up and offer, and totals) and `totals`. §4: rows and totals read refs two hops deep, never a nest's rows; a set-up step reads only a seat's state. §5: 18 common keys, a `grouping.<g>` for each kind grouped by, and no words for an object only an exchange's file writes; the money words widened (Oreoasis ADR-0046 §2). §8 is now *What a host keeps*: rows, readers, offers, objects and the compiler left the package in 0.1.0-alpha.2. **The bases** gain only what they must to stay valid: the module a `lentAt` time, the view's `offer` and the total's `time`; the cartridge `fixedAt`, `does` on both acts, the view's `offer` and `rows`, and its total's `time`, grouped by `tool` (with `grouping.tool` written and `grouping.project` gone). §9 and §10.5 are recomputed. **The cases** grow from 166 to 299: 133 new, 37 of them valid, one family for each addition, each with a valid case and planted faults. `cases.json` grows from 1,732,589 to 4,023,274 bytes. Rows 160 to 166, already in the generator but missing from §10.6's table, are now listed. **Six existing cases move**, their names and changes kept: #64 `reader-view-group-by`, from `reader` to `lint-3, words-written` at the same path, because a `groupBy` is a WORD the lints read (Oreoasis ADR-0044 §5); #71 `reader-rows-nest`, from `reader` to `lint-14` at the same path, because a nest may hold nests (Oreoasis ADR-0041 §7); #98 `lint-9-floor-boundary` adds `boundary`, because an act that crosses the boundary runs only through the engine's port (Oreoasis ADR-0045 §3); #125 `refs-view-field` adds `rows`, because a row sends the view's fields and this one is sent from nowhere (Oreoasis ADR-0040 §1 and ADR-0041 §7); #130 `refs-cartridge-without-module` adds `lint-3`, because its total groups by a kind it cannot find (Oreoasis ADR-0044 §5); #166 `lint-15-setup-seat-key` adds `rows`, because every view declares its rows (Oreoasis ADR-0040 §1). §11 drops what was the host's, and adds the core told by its name, a total's `when`, the two code patterns and ordering by an id. **Not published.** |
| **module-manifest/2, text v1.1** | 2026-12-07 | A generator written from this text alone, by an author who never opened the package, wrote `cases.json` byte for byte on its first run. §10.1, §10.3 and §10.5 now say the six things it had to infer, and §10.5 lists what no case uses. No byte of `cases.json` changes. §11 no longer lists the registry row's slip, corrected in attest 0.3.0-alpha.9 before any publish. |
| **module-manifest/2, text v1** | 2026-12-06 | **OS-11 (2/2).** Written from the source of `@kashscript/module-manifest` 0.1.0-alpha.0 (attest 0.3.0-alpha.9, predicate 0.3.0-alpha.11). The worked example and the 159 conformance cases were checked against it, and the example was recomputed with Node's built-ins alone. **Not published.** |

---

## 13. module-manifest/3

Everything in §0 to §11 holds for a document whose `format` is `module-manifest/3`, and so do the names, the payload type, the words' format, the hash and the signature. This section says what is added and what is stricter. **Each addition is in this format alone:** the same member in a `module-manifest/2` document is `"<member>" is not in the format`, as it always was. Its decision record is [ADR-0054](../docs/adr/0054-the-manifests-next-version.md).

### 13.1 Which format a document is in

A document says so in `format`, and is read, linted and held by that format's rules alone. A manifest may stand on manifests of either format, and each is held to its own.

**An older reader meets a `/3` document at the top:** `manifest: the format is module-manifest/2`. It refuses the document whole and reads no part of it. So a host takes a reader of this format before it takes its first document in it. 
**A caller says which formats it takes.** `readManifest(value, formats)` and `checkSignedManifest(envelope, { …, formats })` take the first alone where nothing is said, and then a `/3` document is refused in an older reader's own words. A host works out what a manifest declares by its own code (§8). One that does not know this section's parts would pass over them in silence: a look-up by two references would match by one. So it names both formats (`MANIFEST_FORMATS`) once it works out both. To a caller of both, any other `format` is `the format is module-manifest/2 or module-manifest/3`.

### 13.2 What is added

**In a total (§1.7):**

| Member | | Value |
|---|---|---|
| `by`, `keys` | as before | a grouping may be any NAME, so a kind with a hyphen in its name may be one (`stock-item`). No field's name has a hyphen, so such a grouping always has its path in `keys` |
| `by`: `month` | | the calendar month the total's `time` falls in, where the business is, in the zone in force then. As `period`, it has no path in `keys`. It is not one of the five groupings of §1.9, so its word (`grouping.month`) is asked for only where a total uses it. A view is not grouped by it |
| `sum` | optional | an object with exactly `of`, and `in` where `of` is a label. `of` is a WORD, the field of the object counted that is added up: a `quantity`, which has its own unit, or a `label` that holds an amount in decimal words. `in` is a WORD, another `label` of that object, which holds the amount's currency |
| `together` | optional | a non-empty list of pairs, each a list of two different groupings: what the total may be read by at once. **Nothing is ever crossed that is not named here** |

**In a look-up (§1.6):** `also`, optional: a non-empty list of objects with exactly `by` and `on`, each a WORD. A row is found when its `by` names what this row's `on` names, and the same holds of every entry of `also`. Each entry is held as the look-up's own `by` and `on` are.

**In a role (§1.5):** `usually`, optional: a non-empty list of roles, each once. They are the roles usually given with this one. **It gives nothing.** A page shows them and a program reads them, and the person who invites still chooses each and signs the mandate that results. A host never adds one by itself.

**In an input's `choose` (§1.4):** `exchange`, a NAME, and `list`, a WORD, always together and in place of `view`, `at` and `when`. The choices are then a list that another service brings in through that exchange. Each row of it is that service's id for a thing and its own word for it.
- **The value is the id alone,** held to a shape of this input's own (§13.4). The word is shown beside the id while a person chooses. It is never written, signed or kept.
- **It closes nothing.** The input is a `label`, and a person may always type the id. No member makes the list the only way, and one that tries is `"<member>" is not in the format`.

**In the check shapes (§1.9):** two more. `foreign-uuid` is an id from another part that is a UUID: 36 characters, `0-9a-f` in groups of 8, 4, 4, 4 and 12 with hyphens between, and no `prefix`. `host` is a host's name. A text has it when it is at most 253 characters and is one of:
- a name of the DNS: parts of 1 to 63 letters, digits and hyphens, joined by dots, none beginning or ending with a hyphen, and the last holding a letter;
- an IPv4 address: four numbers from 0 to 255 joined by dots, none with a leading zero;
- an IPv6 address in text (RFC 4291 §2.2).

A telephone number is none of these, unless it is written as four groups that each pass for a number up to 255.

**In the field types and the input types (§1.9), one more: `measure`** (text v1.1). It is a reading taken off a thing or a place: how warm a fridge is, how full a tank is. Its value is held as §13.8 says.
- **A `quantity` is how much of an item there is, and a `measure` is what an instrument reads.** So a `quantity` is added up, and a `measure` never is.
- **It takes no member of its own.** Its units are §13.8's, and a manifest names none.
- **In a `module-manifest/2` document** it is refused at the field's or the input's path: `a measure is in module-manifest/3 alone, and this document says it is module-manifest/2`. A reader before 0.1.0-alpha.8 refuses it in a `/3` document as a type it does not know, with the list of those it does.

### 13.3 What a total of this format may not say

Each rule is `[totals]`, at `totals.<t>` unless another path is given, and holds for every total of a `/3` document, new members or none. They ask one thing: **in a house of two seats, does the answer say something of one of them?** Put each seat in the other's place in every row, and no answer may change. No line may stand for what one seat owes, or for one seat's own time.

Words of a name are matched as in §3.2, and a word with an `s` after it is matched too.

1. **Nothing it reads is a seat's.** What a total reads is its `time`, `when`, every path of `keys`, and `sum`'s two fields. Leave out what stands between quotation marks, and take every run of letters as a name. None may be the name of such a field, on the object counted or on any object its references reach in two steps: a field of type `seat`, `role`, `mandate` or `rows`; a `bool` whose name has a word of the whose list; or a `bool`, `label`, `text` or `measure` whose name has one of PERSON_WORDS (§5.5). A name that could be one is taken for one.
2. **People's time is not counted.** The object counted, and each of its fields, has no word of the time list. And no act in the manifest or the others that acts on it is `about-a-person`.
3. **What waits on one seat is not counted.** No act on the object counted starts from the state `at` and is a named seat's: its `who` is `named`, or a row of some view offers it `to` a seat. The same said elsewhere is refused too:
   - **A row worked out from others.** No act in the manifest or the others acts on the object counted, and one of its fields is a `seat` that is not a signature's (rule 4), a `role`, or a `ref` to a kind that holds such a seat.
   - **A state that only another object's signatures begin and end.** `moves` has a move out of `at`, no act on the object counted starts from `at` or leads to it, and a named seat's act whose `effect` starts from a state acts on a kind that holds a `ref` to the object counted. A task *in review* is one, where the signature is on the review. Work that is *open* is not: its own act opens it.
4. **No line stands for a person.** A grouping that is a kind has no word of the person list, the time list or PERSON_WORDS, and holds no `seat` field but a signature's, whose name ends in `By` after another word (`openedBy`).
5. **Two at once,** at `totals.<t>.together`. Both are in `by`. One is `month`. The other is neither `period` nor `procedure`. No pair is named twice, in either order.
6. **A sum,** at `totals.<t>.sum`. `of` is a `quantity`, and `in` is absent; or `of` is a `label`, and `in` is another `label` of the same object.

`month` in `keys` is refused at `totals.<t>.keys.month`. The readers' rule for totals (§3.4) reads `sum`'s two fields as it reads `when`.

| List | Words |
|---|---|
| whose | you your yours own self holder signed agreed accepted confirmed acknowledged |
| time | shift swap hours overtime availability leave absence attendance roster rota timesheet holiday sickness holder worked |
| person | guest customer client patient tenant visitor resident passenger traveller traveler student pupil patron buyer payer contact employee staff individual man woman child parent lodger attendee mandate invitation passkey |

**`client` is on the list on purpose.** A client may be one person, and no manifest says that it is not.

**What these do not catch.** The lists are English, and catch a plain name and not a disguised one. And where one person does all of one kind of work, a count of that work is a count of theirs, by the month as by the day. No declaration says how many seats a house has, so no lint can see it.

### 13.4 The other lints

- **A `measure` in a condition** is typed as a `quantity` is (§4.3): the context `{ value: number, unit: string }`. Two readings say something of each other in one unit alone, so a condition that holds one against a limit asks for the same unit too: `value.value > maxLevel.value and value.unit = maxLevel.unit`. The reference converts none.
- **A `measure` is not added up and orders nothing.** The rules that name the types they take do not name it: a total's `sum` (§13.3, rule 6) and a look-up's (§3.4) take a `quantity`, and a view's rows are not put in order by a `measure`. Nor does it stand for a `quantity` in an amount worked out, or the reverse.
- **A look-up** is `[rows]`: each entry of `also` is refused at the look-up's path as `by` and `on` are, and so is a `by` named twice. The readers' rule reads both of its fields.
- **A role's `usually`** is `[refs]`, at `roles.<r>.usually`: each is a role of the manifest or the others, and not the role itself.
- **A choice another service brings in** is `[lint-14]`, at `acts.<a>.inputs.<i>.choose`, when any of these holds:
  - no manifest here, this one or the others, lists the `exchange`; or the one that lists it has a file for it in `exports`, for then the exchange gives out;
  - the input's type is not `label`, or it has a `oneOf`;
  - no check of the act's `does` names this input with the shape `foreign-id`, `foreign-ulid`, `foreign-uuid` or `fingerprint`. The other shapes say what a text is not, or hold no id;
  - it would choose a person or a counterparty. The act is `about-a-person`, or acts on an object about `seat`; or a word of the person list (§13.3), of PERSON_WORDS or of the list *booking reservation arrival departure appointment* stands in the name of the input, of the list, of the object acted on, or of a field the act sets from this input.
- **A word that is not ours is not written.** An input that `fills` from such a choice is `[refs]`, at its `fills`.
- **An offer `to` a seat, in a cartridge,** is `[offers]`, at the offer: its act acts on the kind of the row that offers it. A host leaves the name of a seat that has not yet signed out of every answer, and it knows that a row waits by exactly that. An offer by an act on another kind would leave the name in. A module's host holds its module's offers in code, so a module is not asked.

### 13.5 What a host owes a total

A declaration cannot hold this, and no case tests it (§8).

- **One sum for each unit and each currency.** Two are never added together, and none is converted.
- **A line gives its count beside its sum.**
- **A total is given whole or not at all.** An amount is digits, and at most one dot with digits after it. A currency is three capital letters. Where a row that counts has another amount or currency, the host gives no sum for that total and says so. To leave the row out would be a wrong number with nothing to show it.
- **Amounts are added exactly,** as decimals and never in binary floating point.
- **Only what is declared.** One grouping of `by`, or one pair of `together`.
- **No average, share, rate or order is worked out from it** for a page or a helper.

### 13.6 What a host owes a choice another service brings in

- **When it asks.** When the act's form is opened, by a seat that may do the act. Not before, not for a page that only offers the act, and never for a helper: a helper is not given the list.
- **What it asks with.** Its own leave, as its own ask. Nothing of the seat goes with it: not its name, its key, its role, or which act it opened.
- **Whose words they are.** Beside the list, the page says that the titles are the other side's words. Each is drawn as plain text beside its id, and is never a link or a mark of ours.
- **What is not whole is no list.** An answer is taken when every row has an id of the input's shape and one line of words, no id stands twice, and the other side does not say that there is more. Otherwise none of it is shown. A short list that looks whole misleads more than an empty field.
- **What it says then.** With no leave, no answer, or an answer it cannot read whole, the form says so in a line, and the id is typed. Under a list too, the form says that an id that is not in it may be typed.
- **What it keeps.** The id, in the act that was signed. The titles go when the form closes, and the ledger, the export and the log hold none.
- **What it answers for.** A host takes no manifest that names a list it does not know how to ask for, as it takes none that names a view it does not hold.

### 13.7 The cases

`specs/tck/module-manifest@3/cases.json`, written by `make-cases.mjs` beside it, in the form of §10.1 with `"format": "module-manifest/3"`. Its stages, labels and comparison are §10.2 to §10.4's. Its kinds are `manifest` and `signed`, and its runner takes both formats. Every case is one base, a small house in this format, with one change. The twelve of text v1.1 first give that house a reading of its fridge, and then change one thing. The generator imports none of this repository's code. Its one key comes from a fixed public label, as §10.5's do.

### 13.8 What a measure's value is

A manifest carries no value, so no case tests this. A host reads the value where it takes one, and every host reads the same. The reference exports the reader: `measureProblem(value)` gives one sentence, or null.

It is a JSON object with exactly `value` and `unit`.

| `unit` | `value` |
|---|---|
| `C`, `F`: degrees Celsius, degrees Fahrenheit | a number with tenths at the most, which may be below nought. Not below −273.15 in `C`, nor −459.67 in `F` |
| `piece`, `box`, `pack`, `kg`, `g`, `litre`, `ml`, `metre`: a quantity's (§1.9) | a whole number, not below nought |

- **At the most 1,000,000,000,** in any unit. Negative zero is refused, since JCS writes it as `0`.
- **Nothing is rounded.** 3.55 in `C` is refused and never made 3.6. A number has tenths when it is the nearest double to some number of tenths, as `3.5` and `-18.1` are when they are parsed. A sum of two of them may not be.
- **Nothing is read as a number that is not one.** `"3.5"` is refused, and so is `3.5` with no unit. A page that lets a person type a text turns it into the two members before anything is signed.
- **A host says what it refuses before the person signs,** and on the page where they typed it.
