# The module manifest — module-manifest/2

**`specs/module-manifest.md` — module-manifest/2 · BUILT 2026-12-06 · `@kashscript/module-manifest` (Apache-2.0; this text CC BY 4.0). Decision record: [ADR-0041](../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md).**
Code: [`packages/module-manifest/`](../packages/module-manifest/) · conditions in the [FEEL subset](feel-subset.md) · keys named as in [did-kash.md](did-kash.md) · registered names in attest ([attest.md](attest.md)) · conformance cases in `specs/tck/module-manifest@2/`.

> **Its reference is `@kashscript/module-manifest` 0.1.0-alpha.1,** with attest 0.3.0-alpha.9 and predicate 0.3.0-alpha.11 (both on npm under `alpha` since 2026-12-07), published under `alpha` by the founder's step. **0.1.0-alpha.0, published on 2026-12-07 before the review's findings were closed (ADR-0041's dated notes), must not be used.**

A module manifest is one strict JSON document. In it, a module or a cartridge declares its objects, acts, roles, views and totals, its settings and set-up steps, and the hashes of its words in three languages. Its publisher signs it. A part that draws or runs a module reads the manifest, checks it, and refuses it whole if one rule fails.

This text is written so that a stranger can build a reader and a checker from it alone. **The source is the authority.** Where the package does something this text does not expect, the text says what the code does, and §11 lists those places.

In this text, **the host** or **a part** is whoever runs the checker. **The reference** is `@kashscript/module-manifest` 0.1.0-alpha.1.

## Who writes the rules

**Oreoasis writes the manifest's rules** (ECOSYSTEM decision 102). This repository publishes the code, this text and the conformance cases. It changes them only after a rule has changed there. A change arrives by one route:

1. Oreoasis writes the rule in its own decision record.
2. A kernel prompt here changes the conformance cases first, then the code. It bumps the version and mirrors the public repository.
3. The founder publishes.
4. Oreoasis re-pins, and so does every other part that pins the package.

A host's own data changes with no release. That data is the acts in force for it (§7) and the publishers it trusts (§6.3).

A new shape of the document takes a new format id, appended to attest's registry. `module-manifest/2` is never edited and never given to another shape.

---

## 0. Names and bytes

### 0.1 The registered names

| Name | Registered in attest as | What it names | Exported as |
|---|---|---|---|
| `module-manifest/2` | `FORMAT_REGISTRY` | the manifest's `format` | `MANIFEST_FORMAT` |
| `application/vnd.kash.module-manifest+json` | `DST_REGISTRY`, family `dsse-type` | the DSSE payload type of a signed manifest | `MANIFEST_PAYLOAD_TYPE` |
| `words/1` | `FORMAT_REGISTRY` | a words document's `v` | `WORDS_FORMAT` |
| `procedure-steps/1` | `FORMAT_REGISTRY` | the compiler id a `compiler` input carries | `COMPILER` |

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

**Every level is closed.** A member the tables below do not name is refused. A required member must be present. `version`, `starts` and the flags are the only places a non-string scalar appears, apart from `rule: null`.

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
| `signs` | required | a non-empty list: the parties whose signatures the act needs |
| `rule` | required | `"procedure"` or `null` |
| `entry` | required | a string: the ledger entry it writes |
| `bodyText`, `samePerson`, `counter`, `frame` | optional | flags |
| `ruleFrom` | optional | a string: the `ref` input whose object carries the rule |
| `exactlyOne` | optional | a list of exactly two different strings: two inputs, exactly one of which is given |
| `joint` | optional | `^[a-z][a-z0-9_]*$`: the engine tool asked first |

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

### 1.5 Roles

A role is an object with exactly one member, `acts`: a non-empty list of acts. Roles are bundles of acts, and a mandate names them.

### 1.6 Views and their rows

**A view:**

| Member | | Value |
|---|---|---|
| `kind` | required | `list`, `detail` or `queue` |
| `object` | required | a string: the object whose rows it shows |
| `fields` | required | a list: the object's fields it shows, in order |
| `groupBy` | required | one of `nothing`, `procedure`, `place`, `thing`, `project`, `period` |
| `acts` | required | a list: the acts offered on each row |
| `params` | required | a list: what the view may be asked for, each an object's name (lint 3) |
| `readers` | required | readers |
| `frame` | optional | a flag |
| `opens` | optional | an object with required `view` and `with` (strings) and optional `from` (a string, a ref field) |
| `whenEmpty` | optional | a list of acts, a subset of `acts` |
| `exchanges` | optional | a list, a subset of the manifest's `exchanges` |
| `slots` | optional | an object with required `what` and optional `who`, `since`, `by` and `waitsOn`, each a string naming a field. **Required on a `queue` view** |
| `rows` | optional | rows, below |

**Rows**, where every member is optional:

| Member | Value |
|---|---|
| `when` | a condition: which rows are shown |
| `order` | a list of fields, or `id` |
| `state` | a list of state rules. Each rule is an object with exactly `is` (a string, a state) and `when` (a condition). The first rule that matches wins |
| `compute` | an object: computed field (a WORD) → a condition |
| `nest` | an object: rows field → a nest |

**A nest** has a required `kind` (a string) and optional `when`, `order`, `state` and `compute`, read as for rows. A nest holds no `nest` of its own.

### 1.7 Totals

A total is an object with exactly `counts` (a string, the object counted), `at` (a string, the state at which it is counted) and `by` (a non-empty list of groupings).

### 1.8 Settings, set-up steps and refusals

- **A setting** is an object with exactly `topic`, `act` and `view`, all required. `topic` is one of `your-business`, `people-and-seats`, `places-and-things`, `procedures`, `sign-offs`, `bookings`, `notices`, `colours`, `connections`, `leaving`. `act` and `view` are strings.
- **A set-up step** is an object with a required `done` and optional `act`, `view` and `after`, each a string. It must have `act` or `view`. `done` is an object with exactly `view` (a string) and `when` (a condition).
- **`refusals`** maps each code a part of this manifest raises to the key of its words. A code matches `^[A-Z][A-Z0-9_]{2,63}$`. A key matches `^refusal\.[a-z0-9]+(-[a-z0-9]+)*$`. Several codes may share one key.

### 1.9 The closed lists

| List | Members |
|---|---|
| consequences (`CONSEQUENCES`), ranked 0 to 5 (`CLASS_RANK`) | `read` 0, `prepare` 1, `routine` 2, `reaches-out` 3, `binds` 4, `about-a-person` 5 |
| helper modes (`HELPER_MODES`) | `does`, `prepares`, `no` |
| who words (`WHO_WORDS`) | `anyone`, `named`, `person`, `host` |
| about (`ABOUT`) | `thing`, `place`, `work`, `organisation`, `seat` |
| groupings (`GROUPINGS`) | `nothing`, `procedure`, `place`, `thing`, `project`, `period` |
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
- that a cartridge differs from a module (both are linted alike);
- what `entry`, `term`, `signs`, `devices`, a state name, a `joint` or a receipt profile mean, beyond their shapes;
- whether a `quantity`'s unit is one of the units.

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
| `objects` · `acts` · `roles` · `views` · `totals` · `settings` · `setup` · `refusals` · `words` | the member is not an object. For `words`, also its closed set |
| `objects.<o>` | the name, not an object, its closed set, `about`, `id`, `states`, `moves`, `term`, `subject`, `over`, and `madeBy`, `madeAt` or `fields` not being an object |
| `objects.<o>.madeBy.<state>` · `objects.<o>.madeAt.<act>` | one entry |
| `objects.<o>.readers` · `objects.<o>.fields.<f>.readers` | readers |
| `objects.<o>.fields.<f>` | the field's name, not an object, its closed set, `type`, and a `ref` or `rows` field without a kind |
| `acts.<a>` | the name, not an object, its closed set, `version`, `on`, `effect`, `consequence`, `helper`, `boundary` that is neither `"inside"` nor an object, `who`, `signs`, `rule`, `entry`, the flags, `ruleFrom`, `exactlyOne`, `joint`, and `inputs` not being an object |
| `acts.<a>.boundary` | the receipt's closed set, `receipt` and `side` |
| `acts.<a>.inputs.<i>` | the input's name, not an object, its closed set, `type`, `kind`, `kinds`, an id or a ref without a kind, the flags, `oneOf` and `starts` |
| `acts.<a>.inputs.<i>.choose` | not an object, its closed set, `view`, `at`, and having neither |
| `acts.<a>.inputs.<i>.choose.when` | the condition |
| `acts.<a>.inputs.<i>.fills` | not an object, its closed set, `from`, `input`, `field` and `next` |
| `roles.<r>` | the name, not an object, its closed set, `acts` |
| `views.<v>` | the name, not an object, its closed set, `kind`, `object`, `fields`, `groupBy` (a string, then one of the groupings), `acts`, `params`, `frame`, `whenEmpty`, `exchanges`, and a queue without slots |
| `views.<v>.readers` · `views.<v>.opens` · `views.<v>.slots` | readers; `opens` (not an object, closed set, `view`/`with`, `from`); `slots` (not an object, closed set) |
| `views.<v>.slots.<slot>` | the slot's value |
| `<rows>` | rows not an object, their closed set, `order`. Here `<rows>` is `views.<v>.rows` |
| `<rows>.when` | the condition |
| `<rows>.state` | not a list |
| `<rows>.state[<i>]` | not an object, its closed set, `is` |
| `<rows>.state[<i>].when` | the condition |
| `<rows>.compute` · `<rows>.compute.<f>` | not an object · the computed field's name and its condition |
| `<rows>.nest` · `<rows>.nest.<f>` | not an object · a nest: not an object, its closed set, `kind`, `order` |
| `<rows>.nest.<f>.when`, `.state`, `.state[<i>]`, `.state[<i>].when`, `.compute`, `.compute.<g>` | as for rows |
| `totals.<t>` · `settings.<s>` | the name, not an object, the closed set, every member |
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

**Labels.** Each lint below carries a label in brackets, used by the conformance cases (§10.2). The label is not in the problem: the reference writes no label.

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
- `totals.<t>`: a `by` entry is `nothing`, or is not a grouping.
- (A view's `groupBy` that is not a grouping is also checked here, but the reader refuses it first.)

**Lint 4. No helper does an act that binds, and none does or prepares one about a person.** `[lint-4]` At `acts.<a>`, on the declared consequence, an act is refused when:
- its consequence is `binds` and its helper is `does`. A helper may lay out the exact bytes, and a person signs them;
- its consequence is `about-a-person` and its helper is not `no`;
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

**Lint 8. Every name says what a thing does, never who powers it.** `[lint-8]` A text says who powers it when its lower-cased form (`toLowerCase`) contains an entry of POWERED_BY, or the text matches `/\bgpt\b/i`. A problem is reported at:
- `manifest.id`, for the manifest's id;
- the name's path, for every name (§3.2);
- `words.<key>.<lang>`, for every word in the manifest's own `words`. The others' words are not checked.
- `objects.<o>.term`, `acts.<a>.entry`, `acts.<a>.joint`, `acts.<a>.boundary.receipt`, `views.<v>.rows.compute.<f>`, and `views.<v>.rows.nest.<n>.compute.<f>`.

**Lint 9. No act declares a consequence below its floor, or below an act in force's class.** `[lint-9]` At `acts.<a>`, one problem at most:
- the declared consequence ranks below the act's floor (§7.1);
- otherwise, the declared consequence ranks below its held class (§7.4). That happens exactly when `inForce.classes` pins this act's name at a class ranked above the declared one.

**Lint 10. The frame's own stay the frame's.** `[lint-10]`
- `views.<v>`: the view is not `frame`, and its object (looked up) is about `seat` or is named `helper` or `model`.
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

**Lint 14. Conditions are in the FEEL subset, read no seat, and always answer.** `[lint-14]` §4 gives the rules. A problem is reported at these paths.

For each view with `rows` whose object is found (a view whose object is not found is skipped):
- `views.<v>.rows.when`: the condition's problems. It must answer yes or no.
- `views.<v>.rows.state[<i>]`: `is` is not a state of the object.
- `views.<v>.rows.state[<i>].when`: the condition's problems (yes or no).
- `views.<v>.rows.compute.<f>`: `<f>` is not a field of the object. Or its type is not one of `label`, `text`, `role`, `time`, `day`, `version`, `state`, `entry`, `step`, `sticker`, `link`, `bool`. Or the condition has problems; it may answer any type.
- `views.<v>.rows.order`: an entry other than `id` is not a field of the object, or its type is not one of `label`, `text`, `role`, `time`, `day`, `version`, `state`, `entry`, `step`, `sticker`, `link`, `class`, `consequence`, `helper`, `bool`.
- `views.<v>.rows.nest.<f>`: `<f>` is not a `rows` field of the object, or the field's `kind` differs from the nest's `kind`, or no object of that kind is found. After that, the nest's own `when`, `state`, `compute` and `order` are checked over the nested object, at `views.<v>.rows.nest.<f>.when`, `….state[<i>]`, `….state[<i>].when`, `….compute.<g>` and `….order`.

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

**What a view's rows are computed from is read by at least the view's readers.** `[readers]` This applies to each view with `rows` whose object is found. One set of readers is *stricter* than the view's when it is set, is not `every-seat`, and either the view's readers are `every-seat` or the two `holding` values differ.
- `views.<v>.rows`: the object's readers are stricter. Or a field whose readers are stricter appears in the rows' `when`, an `order` entry, a state rule's `when`, or a `compute` value.
- `views.<v>.rows.nest.<f>`: the same test for the nest's kind (when found), over the nest's own `when`, `order`, state rules and `compute`.

A field *appears* when its name occurs with no letter, digit, `_` or `.` just before it and no letter, digit or `_` just after it. This is a textual test (§11).

**Totals are counts, never of people, never of stops.** `[totals]` At `totals.<t>`, a total is refused when:
- `counts` names no object, or `at` is not one of its states;
- `counts` is one of `deviation`, `exception`, `account`, `seat`, `mandate`, `invitation`;
- `at` is `stopped`, or contains `stop`.

**A refusal code is one manifest's.** `[refusals]` At `refusals.<code>`: one of the others declares the same code.

**Every word is written.** `[words-written]` At `words`, one problem for each key of `wordKeysOf` (§5.3) that is in neither the manifest's words nor `othersWords`.

### 3.5 Problems that come together

One change often breaks more than one rule. The conformance cases list every label they raise. These pairs were checked against the reference:

- A receipt boundary on an act declared `routine` raises lint 4 and lint 9.
- An input of type `class` on a confirmed act raises lint 9 (the floor becomes `about-a-person`), lint 13 (a new slot) and `words-written` (the new `field.<input>`).
- A table that pins an act above its declared class raises lint 9. When the pin reaches out and the act has no sentence, it also raises lint 13 and `words-written`.
- An act listed as confirmed in force, or given two signers, with no sentence raises lint 13 and `words-written`.
- An object made about `work` raises lint 6 (every act with a `null` rule) and lint 7.
- Every new name needs its word, so `words-written` comes with it unless the words are added.

---

## 4. Conditions

### 4.1 Where they are

A manifest writes conditions in six places:
- a view's `rows.when`;
- a state rule's `when`;
- a `compute` value;
- each of these again inside a nest;
- an input's `choose.when`;
- a set-up step's `done.when`.

A condition decides which rows a seat is shown, in what order and in what state. **A condition never narrows by who somebody is.** A condition on a person (who opened a row, who holds it) would be a filter by a person. §4.5 says how this is held.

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

### 4.4 Scopes

| Condition | Names in scope | Seat fields refused by name |
|---|---|---|
| a view's `rows.when`, state rules, `compute` | `asOf` (date and time), `origin` (string), each of the view's `params` (string), then the object's fields with `id` and `state`. A field shadows an earlier name of the same spelling | the object's `seat` fields |
| the same inside `nest.<f>` | as above over the nested object, plus `parent`: a context of the outer object's fields with `id` and `state` | the nested object's `seat` fields |
| `choose.when` | `asOf`, `origin`, then the chosen object's fields with `id` and `state`; plus `you` (boolean) when the chosen object is about `seat` | the chosen object's `seat` fields, and `you` |
| `done.when` | `rows`: a list of contexts of the done view's object's fields with `id` and `state` (or of `{ id, state }` when the view or its object is not found); `asOf` | none |

### 4.5 Seats

- **Refused by name.** In the first three scopes above, a condition that reads a seat field of its own object at the top level is refused, even as `lentBy != null`.
- **Elsewhere, a seat is there or not.** A seat can also be reached through `parent`, through nested rows, or through a set-up step's `rows`. There it may be used only in these ways:
  - compared with `null` by `=` or `!=`;
  - as the target of a path, a filter or an index;
  - as the list a quantifier walks;
  - inside `count(…)`.

  Anything else that uses a value carrying a seat is refused. That covers comparing two seats, `in`, `between`, arithmetic, a list literal, and any other function (`distinct values(rows.openedBy)` counts people).
- **Where conditions run**, a seat is an empty context, so two seats are always alike. A condition that slipped past the lint still reads no person and no relation between people.

### 4.6 Evaluation

A page or a host that evaluates conditions uses:
- `evaluateCondition(src, vars)`: null on any error or when the step budget ends. Only `true` is met;
- `rowsAsFeel(rows, object)`: each declared field read by its type; a seat is an empty context, and an undeclared field is not read;
- `toFeel(decl, value)` and `fromFeel(value)`: one value each way;
- `feelOfJson(json)`: plain JSON, where an instant stays a string.

A checker does not evaluate. It only checks.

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
| `object.<o>` | each object |
| `field.<f>` | each field of each object, and each input of each act. One key serves every field and input of that name |
| `state.<o>.<s>` | each state of each object |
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
| `grouping.<g>` | the six groupings |

The last four rows are 19 keys that every manifest needs. A cartridge may take them, and any key it shares with a module, from the module's words through `othersWords`.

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
- **PERSON_WORDS** (lint 3, params): seat, actor, person, by, people, user, member, doer, worker.
- **MONEY_WORDS** (lint 5): balance, balances, payout, payouts, split, splits, fee, fees, escrow, escrowed, commission, commissions, wallet, custody.
- **MONEY_JOINED** (lint 5): payout, escrow, balance, commission, heldamount, platformcut, servicecharge, takerate.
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

The frame is required for a view (`frameViewRequired`) whose object is about `seat` or is `helper` or `model`. Lint 10 holds both.

### 7.3 The table

```json
{ "classes": { "<act name>": "<consequence>" }, "confirmed": [ "<act name>" ] }
```

- **`classes`:** the class each act in force is pinned at.
- **`confirmed`:** the acts in force that are confirmed today.

`readInForce(value)` reads a table from JSON strictly, and throws on anything else:
- the value is an object with exactly the two members `classes` and `confirmed`;
- `classes` is an object, and each of its names is a non-empty string pinned at one of the six consequences. The class is tested as an own member of the rank table, so `"toString"` is refused;
- `confirmed` is an array of non-empty strings, each named once.

Act names in the table are not tested against NAME. **`NONE_IN_FORCE`** is the frozen `{ classes: {}, confirmed: [] }`, for a reader with no acts in force.

The table is the host's data. Its renderer keeps its own copy of the manifests in force for it, as a literal, so no later manifest, however validly signed, can lower an act's class or drop its confirmation. The table is never read from a manifest under check. A missing table throws:
- `lintManifest` and `checkSignedManifest` throw a `TypeError`;
- `wordKeysOf`, `heldClass`, `heldConfirm`, `heldOffer` and `offerProblems` fail when they read it.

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

- **Lint 9** refuses an act declared below a pinned class (§3.3).
- **Lint 13** demands a sentence for every act held confirmed. A table can make an act held confirmed in two ways: by listing it in `confirmed`, or by pinning it at `reaches-out` or above.
- **`wordKeysOf`** adds `act.<a>.confirm` for every act held confirmed, so `words-written` refuses a manifest that lacks it.

**The same manifest can pass with `NONE_IN_FORCE` and fail with a table.** The worked example (§9.4) shows it. A pin below the declared class changes nothing.

---

## 8. Rows, readers, offers and objects

The package also holds the rules by which a page holds a host's answers, so that a page needs no host code. A checker of manifests does not need them. They are described here only as far as a page uses them, and no conformance case of this version tests them.

- **A row** (`Row`) is `{ id, state, fields, acts }`, where `acts` are the acts this seat may do on the row now.
- **A rule citation** (`RuleCitation`) is `{ id: "<procedure id>@<version>", hash }`, where `hash` is the SHA-256 hex of the DSSE payload of the entry that published the rule.
- **Readers** (`Reader { owner, acts }`):
  - Readers that are absent or `every-seat` let everyone read. The owner reads everything. Anyone else reads when their live work mandate's acts include `holding` (`mayReadBy`).
  - A field is read through its object's readers first, then its own (`mayReadField`).
  - `readableRows` drops a row of an object the seat may not read, and a field it may not read, at the top and in every nest. It leaves out whole a nest of a kind the seat may not read, because an empty list would say there are none.
  - It drops any act whose input would be filled from something hidden (`actReadsHidden`), including the rule a `procedure` act reads from its row or the row's parent.
  - `totalReadsHidden` refuses a total over, or grouped by, what the seat may not read. That includes the label of the grouping: `procedure.title`, `place.name`, `thing.name` or `project.title`.
- **Offers:**
  - An offer (`Offer`) replaces an act's bare name on a row with what is fixed, made and asked, its class, its confirmation, its frame, its mandate and its rule. It may carry only the keys in `OFFER_KEYS`: act, version, class, confirm, frame, mandate, rule, ruleFrom, fixed, make, ask, samePerson, exactlyOne, joint, fromChoice.
  - `heldOffer(offer, place, manifests, inForce)` returns null when the act is undeclared or at another version. Otherwise it constructs a closed offer from the declared act and the row the device shows: it re-reads what is fixed and made and the rule (`placedOf`), takes `ruleFrom` and `exactlyOne` only from the act's declaration, raises the class to at least the held class and the step's own class (`stepClassOf`), confirms whenever the act is held confirmed, sets `frame` whenever the frame is required, keeps `joint` only when the act declares a joint whose `gives` is a declared input, keeps only asks for the act's own inputs that are not fixed, made or filled by a joint, keeps `fromChoice` only for own inputs declaring `fills: { from: "choice" }` whose source input is asked, and strips every unknown key.
  - `offerProblems` checks an offer before it leaves a host. Its problems are written `<act>: <text>`.
  - `drawable` says whether a page can complete an offer from the offer alone. The typed inputs are label, role, text, source, time, day, date, class, quantity, bool and version.
- **Objects an act's data names:**
  - `prefixOf(manifests, kind)` gives a kind's id prefix.
  - `kindOfId(manifests, id, kinds)` finds the kind whose ids match `^<prefix>_[0-9a-f]{24}$`.
  - `objectsOf(manifests, act, values)` lists every id an act's data carries with its kind, sorted by kind and then by id.

---

## 9. Worked example

Every value below was printed by the reference's source on 2026-12-06 and recomputed by a separate script that uses only Node's built-ins. **No private key bytes are printed here.**

### 9.1 The key

- **The seed** is `SHA-256(UTF-8("module-manifest/2 worked example"))`, the 32-byte Ed25519 seed (RFC 8032 §5.1.5). It is not printed. Anyone can derive it, so this key stands behind nothing.
- **Public key (hex):** `c5d7a2ef311546950a9f8923744eea91414d79a8220fdcf060dbd1d5000a19d9`
- **did:key:** `did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ`
- **did:kash:** `did:kash:EKJ2XwdkkEiiutUCuzrVEn48B4jPvmnqS7rQG3FtVxX2`, the same key's other spelling

### 9.2 The words

Here are the three documents in their JCS form, which are the hashed bytes. There are 36 keys, the ones `wordKeysOf` requires (§5.3).

```json
{"lang":"en","v":"words/1","words":{"act.tool.add":"Add a tool","act.tool.lend":"Lend","act.tool.lend.confirm":"Lend {tool}, back by {dueBack}.","act.tool.return":"Take back","class.at-risk":"At risk","class.error":"Error","class.improvement":"Improvement","class.reckless":"Reckless","consequence.about-a-person":"About a person","consequence.binds":"Binds","consequence.prepare":"Prepares","consequence.reaches-out":"Reaches out","consequence.read":"Reads","consequence.routine":"Routine","field.dueBack":"Due back","field.lentBy":"Lent by","field.name":"Name","field.tool":"Tool","grouping.nothing":"No grouping","grouping.period":"By period","grouping.place":"By place","grouping.procedure":"By procedure","grouping.project":"By project","grouping.thing":"By thing","helper.does":"A helper does it","helper.no":"No helper","helper.prepares":"A helper prepares it","object.tool":"Tool","role.keeper":"Keeper","state.tool.in":"In the room","state.tool.lent":"Lent out","total.tools-lent":"Tools lent","view.tools":"All tools","view.tools.due":"Tools due back","view.tools.due.empty":"Nothing is due back.","view.tools.empty":"No tools yet."}}
```

```json
{"lang":"ur","v":"words/1","words":{"act.tool.add":"اوزار شامل کریں","act.tool.lend":"ادھار دیں","act.tool.lend.confirm":"{tool} ادھار دیں، واپسی {dueBack} تک۔","act.tool.return":"واپس لیں","class.at-risk":"خطرے میں","class.error":"غلطی","class.improvement":"بہتری","class.reckless":"بے احتیاطی","consequence.about-a-person":"کسی شخص کے بارے میں","consequence.binds":"پابند کرنا","consequence.prepare":"تیاری","consequence.reaches-out":"باہر رابطہ","consequence.read":"پڑھنا","consequence.routine":"معمول کا کام","field.dueBack":"واپسی کی تاریخ","field.lentBy":"ادھار دینے والا","field.name":"نام","field.tool":"اوزار","grouping.nothing":"کوئی گروہ نہیں","grouping.period":"مدت","grouping.place":"جگہ","grouping.procedure":"طریقہ کار","grouping.project":"منصوبہ","grouping.thing":"چیز","helper.does":"مددگار کرتا ہے","helper.no":"مددگار نہیں","helper.prepares":"مددگار تیار کرتا ہے","object.tool":"اوزار","role.keeper":"نگران","state.tool.in":"کمرے میں","state.tool.lent":"ادھار پر","total.tools-lent":"ادھار دیے گئے اوزار","view.tools":"سب اوزار","view.tools.due":"واپسی کے منتظر اوزار","view.tools.due.empty":"کوئی اوزار واپسی کا منتظر نہیں۔","view.tools.empty":"ابھی کوئی اوزار نہیں۔"}}
```

```json
{"lang":"ur-Latn","v":"words/1","words":{"act.tool.add":"Auzaar shaamil karein","act.tool.lend":"Udhaar dein","act.tool.lend.confirm":"{tool} udhaar dein, wapsi {dueBack} tak.","act.tool.return":"Wapas lein","class.at-risk":"Khatre mein","class.error":"Ghalti","class.improvement":"Behtari","class.reckless":"Be-ehtiyaati","consequence.about-a-person":"Kisi shakhs ke baare mein","consequence.binds":"Paaband karna","consequence.prepare":"Tayyari","consequence.reaches-out":"Bahar raabta","consequence.read":"Parhna","consequence.routine":"Mamool ka kaam","field.dueBack":"Wapsi ki tareekh","field.lentBy":"Udhaar dene wala","field.name":"Naam","field.tool":"Auzaar","grouping.nothing":"Koi giroh nahin","grouping.period":"Muddat","grouping.place":"Jagah","grouping.procedure":"Tareeqa-e-kaar","grouping.project":"Mansooba","grouping.thing":"Cheez","helper.does":"Madadgaar karta hai","helper.no":"Madadgaar nahin","helper.prepares":"Madadgaar tayyar karta hai","object.tool":"Auzaar","role.keeper":"Nigraan","state.tool.in":"Kamre mein","state.tool.lent":"Udhaar par","total.tools-lent":"Udhaar diye gaye auzaar","view.tools":"Sab auzaar","view.tools.due":"Wapsi ke muntazir auzaar","view.tools.due.empty":"Koi auzaar wapsi ka muntazir nahin.","view.tools.empty":"Abhi koi auzaar nahin."}}
```

| Language | Bytes | Words hash |
|---|---|---|
| en | 1,144 | `0cb68d50028aa16c57526be5eb101662d821eab65fbc49c8ef2de463d323ba10` |
| ur | 1,526 | `3ef98b8424098272c242411b637beb0084a10ea702521578ec02ed6386d14e1d` |
| ur-Latn | 1,290 | `64019e9f60e392e47286df79866d06e955966a122a9bf0d26c6ea259400a0d40` |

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
      "fields": { "name": { "type": "label" }, "dueBack": { "type": "day" }, "lentBy": { "type": "seat" } },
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
      "whenEmpty": ["tool.add"], "rows": { "order": ["dueBack", "id"] }
    },
    "tools.due": {
      "kind": "list", "object": "tool", "fields": ["name", "dueBack", "lentBy"], "groupBy": "nothing",
      "acts": ["tool.return"], "params": [], "readers": "every-seat",
      "rows": { "when": "state = \"lent\" and dueBack != null and dueBack <= asOf", "order": ["dueBack", "id"] }
    }
  },
  "totals": { "tools-lent": { "counts": "tool", "at": "lent", "by": ["period"] } },
  "words": {
    "en": "0cb68d50028aa16c57526be5eb101662d821eab65fbc49c8ef2de463d323ba10",
    "ur": "3ef98b8424098272c242411b637beb0084a10ea702521578ec02ed6386d14e1d",
    "ur-Latn": "64019e9f60e392e47286df79866d06e955966a122a9bf0d26c6ea259400a0d40"
  }
}
```

It passes the reader and every lint with `NONE_IN_FORCE`. Its points of interest:
- `tool.lend` has two signers, so it is confirmed by shape and writes its sentence `act.tool.lend.confirm`. The sentence covers the act's two slots, `{tool}` and `{dueBack}`. `tool.add`'s `tool` input is a `new-id`, which is not a slot.
- `lentBy` is a seat, so the object names its subject, `name`, and every view that shows `lentBy` shows `name`.
- `tools.due` reads `dueBack` and `asOf`, never `lentBy`.

**The canonical payload** is 2,144 bytes, one line. These are the bytes that are signed and hashed:

```json
{"acts":{"tool.add":{"boundary":"inside","consequence":"routine","effect":"-> in","entry":"ledger-entry/2","helper":"prepares","inputs":{"name":{"type":"label"},"tool":{"kind":"tool","type":"new-id"}},"on":"tool","rule":null,"signs":["actor"],"version":1,"who":["keeper"]},"tool.lend":{"boundary":"inside","consequence":"routine","effect":"in -> lent","entry":"ledger-entry/2","helper":"no","inputs":{"dueBack":{"starts":7,"type":"day"},"tool":{"fills":{"from":"row"},"kind":"tool","type":"ref"}},"on":"tool","rule":null,"signs":["giver","receiver"],"version":1,"who":["keeper"]},"tool.return":{"boundary":"inside","consequence":"routine","effect":"lent -> in","entry":"ledger-entry/2","helper":"no","inputs":{"tool":{"fills":{"from":"row"},"kind":"tool","type":"ref"}},"on":"tool","rule":null,"signs":["actor"],"version":1,"who":["keeper"]}},"format":"module-manifest/2","id":"tool-room","kind":"module","objects":{"tool":{"about":"thing","fields":{"dueBack":{"type":"day"},"lentBy":{"type":"seat"},"name":{"type":"label"}},"id":"tool","moves":["-> in","in -> lent","lent -> in"],"states":["in","lent"],"subject":"name","term":"Kept while the tool room keeps the tool."}},"publisher":"did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ","requires":[],"roles":{"keeper":{"acts":["tool.add","tool.lend","tool.return"]}},"totals":{"tools-lent":{"at":"lent","by":["period"],"counts":"tool"}},"version":1,"views":{"tools":{"acts":["tool.add","tool.lend","tool.return"],"fields":["name","dueBack","lentBy"],"groupBy":"nothing","kind":"list","object":"tool","params":[],"readers":"every-seat","rows":{"order":["dueBack","id"]},"whenEmpty":["tool.add"]},"tools.due":{"acts":["tool.return"],"fields":["name","dueBack","lentBy"],"groupBy":"nothing","kind":"list","object":"tool","params":[],"readers":"every-seat","rows":{"order":["dueBack","id"],"when":"state = \"lent\" and dueBack != null and dueBack <= asOf"}}},"words":{"en":"0cb68d50028aa16c57526be5eb101662d821eab65fbc49c8ef2de463d323ba10","ur":"3ef98b8424098272c242411b637beb0084a10ea702521578ec02ed6386d14e1d","ur-Latn":"64019e9f60e392e47286df79866d06e955966a122a9bf0d26c6ea259400a0d40"}}
```

- **The manifest hash:** `d62bc805417918ea485ea260d4d9aa37e4615ce1893b4a8a85be359ded4d8062`
- **The PAE prefix:** `DSSEv1 41 application/vnd.kash.module-manifest+json 2144 ` (it ends with one space), followed by the payload. The SHA-256 of the whole PAE is `b0c65fb715dd1ba41e998a771a23c62986da3f7e3586e9fa4cfec1ef63063716`.
- **The envelope:**

```json
{
  "payloadType": "application/vnd.kash.module-manifest+json",
  "payload": "eyJhY3RzIjp7InRvb2wuYWRkIjp7ImJvdW5kYXJ5IjoiaW5zaWRlIiwiY29uc2VxdWVuY2UiOiJyb3V0aW5lIiwiZWZmZWN0IjoiLT4gaW4iLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoicHJlcGFyZXMiLCJpbnB1dHMiOnsibmFtZSI6eyJ0eXBlIjoibGFiZWwifSwidG9vbCI6eyJraW5kIjoidG9vbCIsInR5cGUiOiJuZXctaWQifX0sIm9uIjoidG9vbCIsInJ1bGUiOm51bGwsInNpZ25zIjpbImFjdG9yIl0sInZlcnNpb24iOjEsIndobyI6WyJrZWVwZXIiXX0sInRvb2wubGVuZCI6eyJib3VuZGFyeSI6Imluc2lkZSIsImNvbnNlcXVlbmNlIjoicm91dGluZSIsImVmZmVjdCI6ImluIC0+IGxlbnQiLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoibm8iLCJpbnB1dHMiOnsiZHVlQmFjayI6eyJzdGFydHMiOjcsInR5cGUiOiJkYXkifSwidG9vbCI6eyJmaWxscyI6eyJmcm9tIjoicm93In0sImtpbmQiOiJ0b29sIiwidHlwZSI6InJlZiJ9fSwib24iOiJ0b29sIiwicnVsZSI6bnVsbCwic2lnbnMiOlsiZ2l2ZXIiLCJyZWNlaXZlciJdLCJ2ZXJzaW9uIjoxLCJ3aG8iOlsia2VlcGVyIl19LCJ0b29sLnJldHVybiI6eyJib3VuZGFyeSI6Imluc2lkZSIsImNvbnNlcXVlbmNlIjoicm91dGluZSIsImVmZmVjdCI6ImxlbnQgLT4gaW4iLCJlbnRyeSI6ImxlZGdlci1lbnRyeS8yIiwiaGVscGVyIjoibm8iLCJpbnB1dHMiOnsidG9vbCI6eyJmaWxscyI6eyJmcm9tIjoicm93In0sImtpbmQiOiJ0b29sIiwidHlwZSI6InJlZiJ9fSwib24iOiJ0b29sIiwicnVsZSI6bnVsbCwic2lnbnMiOlsiYWN0b3IiXSwidmVyc2lvbiI6MSwid2hvIjpbImtlZXBlciJdfX0sImZvcm1hdCI6Im1vZHVsZS1tYW5pZmVzdC8yIiwiaWQiOiJ0b29sLXJvb20iLCJraW5kIjoibW9kdWxlIiwib2JqZWN0cyI6eyJ0b29sIjp7ImFib3V0IjoidGhpbmciLCJmaWVsZHMiOnsiZHVlQmFjayI6eyJ0eXBlIjoiZGF5In0sImxlbnRCeSI6eyJ0eXBlIjoic2VhdCJ9LCJuYW1lIjp7InR5cGUiOiJsYWJlbCJ9fSwiaWQiOiJ0b29sIiwibW92ZXMiOlsiLT4gaW4iLCJpbiAtPiBsZW50IiwibGVudCAtPiBpbiJdLCJzdGF0ZXMiOlsiaW4iLCJsZW50Il0sInN1YmplY3QiOiJuYW1lIiwidGVybSI6IktlcHQgd2hpbGUgdGhlIHRvb2wgcm9vbSBrZWVwcyB0aGUgdG9vbC4ifX0sInB1Ymxpc2hlciI6ImRpZDprZXk6ejZNa3NtWjU4QnRDNW5EQzJQSnViWnBMNXNjN3plMUZMZjNDODhtTDZLRHVSQkpRIiwicmVxdWlyZXMiOltdLCJyb2xlcyI6eyJrZWVwZXIiOnsiYWN0cyI6WyJ0b29sLmFkZCIsInRvb2wubGVuZCIsInRvb2wucmV0dXJuIl19fSwidG90YWxzIjp7InRvb2xzLWxlbnQiOnsiYXQiOiJsZW50IiwiYnkiOlsicGVyaW9kIl0sImNvdW50cyI6InRvb2wifX0sInZlcnNpb24iOjEsInZpZXdzIjp7InRvb2xzIjp7ImFjdHMiOlsidG9vbC5hZGQiLCJ0b29sLmxlbmQiLCJ0b29sLnJldHVybiJdLCJmaWVsZHMiOlsibmFtZSIsImR1ZUJhY2siLCJsZW50QnkiXSwiZ3JvdXBCeSI6Im5vdGhpbmciLCJraW5kIjoibGlzdCIsIm9iamVjdCI6InRvb2wiLCJwYXJhbXMiOltdLCJyZWFkZXJzIjoiZXZlcnktc2VhdCIsInJvd3MiOnsib3JkZXIiOlsiZHVlQmFjayIsImlkIl19LCJ3aGVuRW1wdHkiOlsidG9vbC5hZGQiXX0sInRvb2xzLmR1ZSI6eyJhY3RzIjpbInRvb2wucmV0dXJuIl0sImZpZWxkcyI6WyJuYW1lIiwiZHVlQmFjayIsImxlbnRCeSJdLCJncm91cEJ5Ijoibm90aGluZyIsImtpbmQiOiJsaXN0Iiwib2JqZWN0IjoidG9vbCIsInBhcmFtcyI6W10sInJlYWRlcnMiOiJldmVyeS1zZWF0Iiwicm93cyI6eyJvcmRlciI6WyJkdWVCYWNrIiwiaWQiXSwid2hlbiI6InN0YXRlID0gXCJsZW50XCIgYW5kIGR1ZUJhY2sgIT0gbnVsbCBhbmQgZHVlQmFjayA8PSBhc09mIn19fSwid29yZHMiOnsiZW4iOiIwY2I2OGQ1MDAyOGFhMTZjNTc1MjZiZTVlYjEwMTY2MmQ4MjFlYWI2NWZiYzQ5YzhlZjJkZTQ2M2QzMjNiYTEwIiwidXIiOiIzZWY5OGI4NDI0MDk4MjcyYzI0MjQxMWI2MzdiZWIwMDg0YTEwZWE3MDI1MjE1NzhlYzAyZWQ2Mzg2ZDE0ZTFkIiwidXItTGF0biI6IjY0MDE5ZTlmNjBlMzkyZTQ3Mjg2ZGY3OTg2NmQwNmU5NTU5NjZhMTIyYTliZjBkMjZjNmVhMjU5NDAwYTBkNDAifX0=",
  "signatures": [
    {
      "keyid": "did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ",
      "sig": "sLGtB75uWMnZDjCodsrNt/eqxt0mRov15bXM9GJsR7z6kNgYxjsH9n9IfOyAv3m00zwcpVJFoJfVNNpFqSnzBw=="
    }
  ]
}
```

Ed25519 signatures are deterministic, so anyone who derives the key and signs the same payload writes the same `sig`. Signed with the did:kash spelling as both `publisher` and `keyid`, the payload changes, and so does the signature: it becomes `mlmi/wbAPJCgQY8cXAe9JthPA0DEMrUmpKN93HmQ/TNi2Ro/YR1FQbfsOEA/Ds8y44p8RFhS1DXUSSuAFqprAQ==`.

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
| `lint` | `lint-1` … `lint-15`, `refs`, `readers`, `totals`, `refusals`, `words-written` (§3) |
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

A checker that accepts everything fails the 148 invalid cases. One that refuses everything fails the 11 valid ones. One that refuses at the wrong stage fails rule 2.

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

The cartridge `tool-repair` logs repairs to the module's tools:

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
      "fields": { "tool": { "type": "ref", "kind": "tool" }, "fault": { "type": "text" }, "loggedBy": { "type": "seat" } },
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
      "helper": "prepares", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2"
    },
    "repair.fix": {
      "version": 1, "on": "repair",
      "inputs": { "repair": { "type": "ref", "kind": "repair", "fills": { "from": "row" } } },
      "effect": "logged -> fixed", "consequence": "routine", "boundary": "inside", "who": ["fixer"],
      "helper": "no", "signs": ["actor"], "rule": null, "entry": "ledger-entry/2"
    }
  },
  "roles": { "fixer": { "acts": ["repair.log", "repair.fix"] } },
  "views": {
    "repairs": {
      "kind": "list", "object": "repair", "fields": ["fault", "tool", "loggedBy"], "groupBy": "nothing",
      "acts": ["repair.log", "repair.fix"], "params": [], "readers": "every-seat", "whenEmpty": ["repair.log"]
    }
  },
  "totals": { "repairs-done": { "counts": "repair", "at": "fixed", "by": ["thing", "period"] } },
  "words": {
    "en": "1a4a87434e8a5734db74d6818ce98b76b55e0d7fa71e8fe77702ca419dd27714",
    "ur": "091d8db13b6e84a24f56971c5f5f9c6ff1ea91824cec2e23b5710e198176bfd1",
    "ur-Latn": "920065ce9b17b9c0d44b0acb1283796ed8417480ac783aa228dd32e344ee5d2b"
  }
}
```

Its words, in JCS form, have 12 keys. It needs 32. It takes the other 20 from the module's words through `othersWords`: `field.tool`, which both manifests use, and the 19 keys every manifest needs (§5.3).

```json
{"lang":"en","v":"words/1","words":{"act.repair.fix":"Mark fixed","act.repair.log":"Log a fault","field.fault":"Fault","field.loggedBy":"Logged by","field.repair":"Repair","object.repair":"Repair","role.fixer":"Fixer","state.repair.fixed":"Fixed","state.repair.logged":"Waiting for repair","total.repairs-done":"Repairs done","view.repairs":"Repairs","view.repairs.empty":"No repairs."}}
```

```json
{"lang":"ur","v":"words/1","words":{"act.repair.fix":"ٹھیک قرار دیں","act.repair.log":"خرابی درج کریں","field.fault":"خرابی","field.loggedBy":"درج کرنے والا","field.repair":"مرمت","object.repair":"مرمت","role.fixer":"مستری","state.repair.fixed":"ٹھیک","state.repair.logged":"مرمت کا منتظر","total.repairs-done":"مکمل مرمتیں","view.repairs":"مرمتیں","view.repairs.empty":"کوئی مرمت نہیں۔"}}
```

```json
{"lang":"ur-Latn","v":"words/1","words":{"act.repair.fix":"Theek qaraar dein","act.repair.log":"Kharaabi darj karein","field.fault":"Kharaabi","field.loggedBy":"Darj karne wala","field.repair":"Marammat","object.repair":"Marammat","role.fixer":"Mistri","state.repair.fixed":"Theek","state.repair.logged":"Marammat ka muntazir","total.repairs-done":"Mukammal marammatein","view.repairs":"Marammatein","view.repairs.empty":"Koi marammat nahin."}}
```

Signed by P, the cartridge's payload is 1,656 bytes. Its manifest hash is `ee019cf848656ac58b265be2a1021020b5d03fa9373a0eca5e9b8d8466922f5a`, and its `sig` is `5pWjleLQ7b0sbs9GqlfFa63pZ05nJk0prRta7LvCppIKsWANLexdVQjUs3203CwqhhghctX6746fGXadHQd+CQ==`.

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

Built this way from the table below, the reference run wrote 1,649,465 bytes with SHA-256 `1802332721848ec7e5e1fceb3c44a909b519d2f594664cdf3bd8e298f9e4b7c5`, and every case passed against 0.1.0-alpha.0 under §10.4.

**Left open, because no case uses them:** whether `hashes kept` also holds for the other's hashes; more than one step after `payload:`; a trusted list of two DIDs; member names that read as array indices, which `JSON.stringify` writes first whatever the sort; a lone surrogate, which RFC 8785 refuses; and a fourth slot added to the words object. A later version of the cases says, if it ever uses one.

### 10.6 The cases

The 159 cases are 11 valid and 148 invalid: 20 `signed`, 125 `manifest`, 10 `in-force` and 4 `words-doc`. Every change starts from the base named in the Base column. Under §10.4, each was checked against the reference: its verdict, its stage, its `at`, and by reading the problems, every label.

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
| 64 | `reader-view-group-by` | manifest | module | `m: replace /views/tools/groupBy "person"` | false | reader | `views.tools` |
| 65 | `reader-view-readers` | manifest | module | `m: remove /views/tools/readers` | false | reader | `views.tools.readers` |
| 66 | `reader-view-queue-slots` | manifest | module | `m: replace /views/tools/kind "queue"` | false | reader | `views.tools` |
| 67 | `reader-view-opens` | manifest | module | `m: add /views/tools/opens {"view":"tools.due"}` | false | reader | `views.tools.opens` |
| 68 | `reader-rows-extra-key` | manifest | module | `m: add /views/tools/rows/limit 10` | false | reader | `views.tools.rows` |
| 69 | `reader-rows-state-rule` | manifest | module | `m: add /views/tools/rows/state [{"is":"lent","when":"true","tone":"red"}]` | false | reader | `views.tools.rows.state[0]` |
| 70 | `reader-rows-compute-name` | manifest | module | `m: add /views/tools/rows/compute {"due-back":"dueBack"}` | false | reader | `views.tools.rows.compute.due-back` |
| 71 | `reader-rows-nest` | manifest | module | `m: add /views/tools/rows/nest {"parts":{"kind":"tool","nest":{}}}` | false | reader | `views.tools.rows.nest.parts` |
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
| 98 | `lint-9-floor-boundary` | manifest | module | `m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"}` | false | lint-4, lint-9 | `acts.tool.lend` |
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
| 125 | `refs-view-field` | manifest | module | `m: add /views/tools/fields/- "colour"` | false | refs | `views.tools.fields` |
| 126 | `refs-act-not-in-role` | manifest | module | `m: replace /roles/keeper/acts ["tool.add","tool.lend"]` | false | refs | `acts.tool.return` |
| 127 | `refs-effect-state` | manifest | module | `m: replace /acts/tool.return/effect "lent -> gone"` | false | refs | `acts.tool.return` |
| 128 | `refs-move` | manifest | module | `m: add /objects/tool/moves/- "in -> gone"` | false | refs | `objects.tool.moves` |
| 129 | `refs-when-empty` | manifest | module | `m: add /views/tools.due/whenEmpty ["tool.add"]` | false | refs | `views.tools.due.whenEmpty` |
| 130 | `refs-cartridge-without-module` | manifest | cartridge | no others | false | lint-14, refs, words-written | `objects.repair.fields.tool` |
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

### 10.7 What this version does not cover

These cases test nothing of the following:
- P-256 publishers;
- a payload that is not canonical, or that repeats a member name;
- the two spellings of one key on the trusted list;
- extra members of an envelope;
- envelopes so malformed that the reference throws;
- a field's `kinds` that is not a list;
- `requires`;
- rows, readers, offers and objects (§8).

§11 says why. Each is left until the rules decide, because a case would fix a behaviour that may be a fault.

---

## 11. Where the reference does more, or less, than it says

These are what the reference does today. A case is never edited to make code pass. A change here follows the route in *Who writes the rules*.

1. **The signed payload need not be canonical.** The checker parses whatever bytes were signed. Bytes that are not their own JCS form pass, and so do duplicate member names, of which the last is kept, and a leading byte-order mark. Attest's registry text for the payload type says *canonical*. Two implementations can read one signed payload differently when it repeats a member.
2. **Spellings are compared exactly.** `publisher` is compared with `keyid`, and `keyid` with `trusted`, as strings. A host that trusts `did:kash:X` refuses the same key's `did:key`. A keyid with a `#fragment` passes when it is written the same way in all three places. did-kash.md §2(4) says the spellings are one party.
3. **A P-256 publisher is accepted** (ES256, DER, low-S), though `ManifestSigner` describes one key and this format asks for no second algorithm.
4. **Some malformed envelopes throw** (a `TypeError`) instead of returning a problem: a missing or non-array `signatures`, or a `null` signature. Members other than `payloadType`, `payload` and `signatures`, and a signature's members other than `keyid` and `sig`, are ignored.
5. **A field's `kinds` is checked only for being present.** A `kinds` of `5` makes `lintManifest` throw. A `kinds` of `"ab"` is read as the kinds `a` and `b`.
6. **`fills.input` and `fills.field` are tested as `String(value)`,** so a non-string whose string form is a WORD passes.
7. **`requires` is never compared with `others`.** A module and a cartridge are linted alike.
8. **The readers lint is textual.** It flags a restricted field's name inside a string literal, and it misses a field read as `x.field` or reached from a nest's `parent`.
9. **A computed value's type is not compared with its field's type.** `compute: { "title": "1 + 1" }` passes when `title` is a label.
10. **Condition sizes differ.** The reader counts UTF-16 code units and the parser counts UTF-8 bytes, so a condition in Urdu can pass the first and fail the second.
11. **Lint 12 lower-cases with the host's locale.** Under a Turkish or Azeri locale, `I` becomes `ı`, and a heading and a state can compare differently.
12. **Lint 4 refuses an act about a person that crosses the boundary**: `about-a-person` is neither `binds` nor `reaches-out`.
13. **The id-prefix check compares the others with each other,** so a manifest can be refused for a collision between two of the manifests it stands on.
14. **Two checks in lints 1 and 3 cannot fire** once the reader has passed: `about` `person` or `people`, and a `groupBy` that is not a grouping.
15. **`INPUT_TYPES` lists `mandate` twice.**
16. **The comment at the head of `format.ts` names `input.<act>.<input>`,** but the code requires `field.<input>`. It also leaves out `exchange.<x>`, which the code requires.
17. **`actReadsHidden` takes the last manifest that declares an act.** Every other lookup takes the first. `totalReadsHidden` groups `period` by `time` fields only, not `day` fields.
18. **A test name misleads.** The reference's test *a second signature's act with no sentence* passes because of a `refs` problem, not lint 13.

---

## 12. Changelog

| Version | Date | Change |
|---|---|---|
| **module-manifest/2, text v1.1** | 2026-12-07 | A generator written from this text alone, by an author who never opened the package, wrote `cases.json` byte for byte on its first run. §10.1, §10.3 and §10.5 now say the six things it had to infer, and §10.5 lists what no case uses. No byte of `cases.json` changes. §11 no longer lists the registry row's slip, corrected in attest 0.3.0-alpha.9 before any publish. |
| **module-manifest/2, text v1** | 2026-12-06 | **OS-11 (2/2).** Written from the source of `@kashscript/module-manifest` 0.1.0-alpha.0 (attest 0.3.0-alpha.9, predicate 0.3.0-alpha.11). The worked example and the 159 conformance cases were checked against it, and the example was recomputed with Node's built-ins alone. **Not published.** |
