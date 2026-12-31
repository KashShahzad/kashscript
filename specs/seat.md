# The seat's device: its sign-in, its entries, the ledger's heads, evidence and the day

**`specs/seat.md` — seat-sign-in/2 and the seat's formats · BUILT 2026-12-06, changed 2026-12-07 (§7: a take's key is its COSE key's own) and 2026-12-14 (OS-11s: a sibling establishment's challenge and `signInWith`, §2; rows placed under a head, §6.7; §12; OS-11t: a placed take counts only as evidence counts it, §6.7; §12) and 2026-12-27 (KS-B3: what a runtime could not judge is no refusal, §0, §4.7; §12) · `@kashscript/seat` (Apache-2.0; this text CC BY 4.0). Decision record: [ADR-0041](../docs/adr/0041-the-module-manifest-and-the-seat-in-the-open-protocol.md).**

> **Its reference is `@kashscript/seat`, from 0.1.0-alpha.3 on** (OS-11t, ADR-0043 and its dated note; alpha.2, OS-11s, was never published), with attest 0.3.0-alpha.11 or later, which registers the names this text uses. What §0 and §4.7 say of a runtime that cannot run a key's algorithm is so from 0.1.0-alpha.5. npm has 0.1.0-alpha.4 `[v 12-27, npm view]`; the package's own changelog says what each version changed, and the founder publishes. **0.1.0-alpha.0, published on 2026-12-07 before the review's findings were closed (ADR-0041's dated notes), must not be used; 0.1.0-alpha.1 lacks the device's placed rows, the sibling challenge and `signInWith`; 0.1.0-alpha.2, packed and never published, reads a placed take as its seat's whoever signed it.**

Code: [`packages/seat/`](../packages/seat/). The source is the authority. Where this text and the code differ, the code says what a device does, and this text is to be corrected.

## Who writes the rules

Oreoasis writes the seat's rules (ECOSYSTEM decision 102). This repository publishes the code, this text and its conformance cases. A change goes one way:

1. Oreoasis writes the rule in its own decision record.
2. A kernel prompt here changes the conformance cases first (§11), then the code. It bumps the package's version and mirrors the public repository.
3. The founder publishes.
4. Oreoasis re-pins.

A changed format gets a new id. An id already registered is never edited: attest's registries are append-only.

## What the device does

A seat is a role, a sign-in and a mandate, and nothing else. Its device is the code in the browser where a person works. It:

- keeps a P-256 key of its own, the **device key**, which signs. The seat's **passkey** only vouches for it: once per sign-in, the passkey signs a statement that names the device key;
- checks each part's challenge before the passkey is touched, and builds that statement itself;
- signs the seat's entries and reads with the device key;
- holds the ledger's host to every head it has checked. A ledger that lost, moved or changed a row the device saw is refused, in words;
- checks that each row the host places under a head it holds is a row of this ledger there, before a page reads it;
- checks a row's evidence before it shows the row as signed;
- reads and writes days in the business's time zone, so that a ledger never needs a time-zone database to replay.

A **part** is a service that takes sign-ins at an address: today, an establishment's own address. The **host** keeps an establishment's ledger and signs its heads.

What the formats never carry: a challenge names no seat. A statement names no seat, no host and no time. A passkey's user handle names an establishment and random characters, never a person. A signed read is kept by nobody, in no ledger and no audit trail. Nothing here lists, scores or looks up a person, and no check asks anyone anything: each is made over what it is given. What the device holds, the heads its host signed and the entries it signed, is the person's to keep and to show.

## 0. Conventions

- **Canonical JSON** is RFC 8785 (JCS), as attest's `canonicalJson` writes it: object keys sorted by UTF-16 code units, no whitespace, strings as ECMAScript's `JSON.stringify` writes them (characters outside ASCII are not escaped), numbers as ECMAScript writes them (−0 as `0`). A value `undefined` anywhere is refused. It is written `JCS(x)` below, and its bytes are its UTF-8.
- **Hashes** are SHA-256. **hex** is lowercase, two digits a byte. Wherever a check reads a hash, it asks for `^[0-9a-f]{64}$` (HEX64): an uppercase hash is refused.
- **base64url** is RFC 4648 §5 without padding. The device writes no `=`. Its reader (`base64UrlToBytes`) takes only `[A-Za-z0-9_-]`: a `=` or any other character is refused, and so is a length of one more than a multiple of 4. Unused trailing bits are ignored.
- **base64** is RFC 4648 §4 with padding: a DSSE payload and a DSSE signature. Its readers are the platform's `atob` (WHATWG forgiving-base64: padding may be missing, and ASCII whitespace is skipped).
- **A tagged hash** is `TH(tag, v) = SHA-256(UTF-8(tag) ‖ UTF-8(JCS(v)))`. Every tag here ends in a line feed, written `\n` (byte 0x0A), which is part of its bytes.
- **A leaf** is `LEAF(tag, h) = SHA-256(0x00 ‖ UTF-8(tag) ‖ h)`, with `h` 32 raw bytes. **A node** is `NODE(l, r) = SHA-256(0x01 ‖ l ‖ r)` (RFC 6962).
- **DSSE** (v1) is `{ "payloadType", "payload", "signatures": [ { "keyid", "sig" } ] }`. A signature is over `PAE = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`, where SP is byte 0x20 and LEN is a byte length in decimal. Every envelope in this file is signed over `JCS(body)` (attest's `signEnvelope` with `{ canonical: true }`). A signature verifies under the key its `keyid` names: Ed25519 is 64 raw bytes, and ES256 is strict DER, low-S only. attest's `verifyEnvelope` passes when at least one signature verifies, and skips a sibling it cannot read.
- **A key's name** is `did:kash:` followed by base58btc (alphabet `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`, each leading zero byte written `1`) of: for Ed25519, the 32 raw bytes; for P-256, `0x80 0x24` and the 33-byte compressed point (`0x02` for an even y, `0x03` for an odd one). The same key's standard spelling is `did:key:z…` ([did-kash.md](did-kash.md) §3). A DSSE check resolves either spelling, with or without a `#fragment`, of at most 128 characters before the fragment (attest's `resolveVerificationKey`). The device writes `did:kash`. **Every comparison of names in this file is of exact strings**: the `did:key` spelling of the same key is another string, and fails it. "Signed by K" means `signedBy(env, K)`: `env` is an object whose `payloadType` is an entry's, `application/vnd.kash.ledger-entry+json`; it has exactly one signature; that signature's `keyid` is the string K; and attest's `verifyEnvelope`, resolving keys with `resolveVerificationKey`, verifies it, with K among the keyids it verified. A fault inside the check is false, never a throw. K may be either spelling of a key, so long as the `keyid` is that very string. **What the runtime could not do is no fault of the entry's:** where it cannot run K's algorithm, `signedBy` throws an error whose code is `ALG_UNAVAILABLE`, and where it has no memory for a step, its own error is thrown. So does every check below that asks it (0.1.0-alpha.5).
- **Instants** are written as `Date.prototype.toISOString` writes them. Where a check reads one, it asks for `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$` (ISO_INSTANT) and reads it with `Date.parse`. Durations are in milliseconds.

## 1. Formats and names

Every name below is registered in attest's registries: the DSSE types and tags in `DST_REGISTRY`, the format ids in `FORMAT_REGISTRY`.

| Name | Kind | What it names |
|---|---|---|
| `challenge/2` | format id | a part's challenge (§2) |
| `seat-sign-in/2` | format id | a sign-in statement (§3) |
| `seat-register/2` | format id | the statement a passkey is made over, in the same shape (§3) |
| `kash-seat-part-v1\n` | tagged hash | one part's entry in a statement (§3) |
| `kash-seat-statement-v1\n` | tagged hash | what a passkey signs (§3) |
| `ledger-entry/2` | format id | an entry's body (§5) |
| `application/vnd.kash.ledger-entry+json` | DSSE type | an entry |
| `work-mandate/1` | format id | a work mandate (§5) |
| `seat-request/1` | format id | a seat's signed read, or the request that carries its sign-in (§5) |
| `application/vnd.kash.seat-request+json` | DSSE type | such a request |
| `ledger-export-request/1` | format id | a seat's request for an export (§5) |
| `application/vnd.kash.ledger-export-request+json` | DSSE type | such a request |
| `kash-ledger-row-v1\n` | merkle leaf | a row's leaf in the ledger's tree (§6) |
| `kash-ledger-head-v1\n` | merkle leaf | a head's leaf in a batch the public witnesses stamp (§6) |
| `/log/ledger` | format id | the name of a ledger's log in its heads: `<host key>/log/ledger` (§6) |
| `application/vnd.kash.log-checkpoint+json` | DSSE type | a head: attest's checkpoint, `kashscript-log-checkpoint/1` ([trust-log.md](trust-log.md)) (§6) |
| `seat-evidence/2` | format id | a row's evidence (§7) |

A ledger's rows are chained under the name `ledger:<establishment id>` (`ledgerChainOf`).

**First forms.** Four first forms are still read in what was recorded, so that earlier ledgers still check. None is made or admitted again.

- `ledger-entry/1`: an entry that names no head. No ledger is opened in it, and no device signs it.
- `seat-sign-in/1` and `seat-register/1`: one host's statement, naming the seat, the device key, the address, a nonce, the times and the host's code. Its passkey was given the bare `SHA-256(UTF-8(JCS(statement)))`, base64url (`firstPasskeyChallengeFor`). It is never asked of a passkey again, because a passkey that signs the untagged hash of whatever it is handed can be made to sign for somebody else's device.
- `challenge/1`: the input of the first form's code, `HMAC-SHA256(secret, UTF-8(JCS({ v: "challenge/1", purpose, establishment, seat, invitation, origin, nonce, issuedAt, until })))` in base64url, with `invitation` for a registration only. `firstStatementCodeIsHosts` checks it, so that a host can say why it refuses one.

The device's own checks refuse a sign-in of the first form: evidence (§7) and `rememberSignIn` (§5.7) read only `seat-sign-in/2`.

**Refused: `seat-evidence/1`.** The first form of evidence carried each envelope alone, so a host that made up a seat of its own (its own device key and passkey, and a take nobody admitted) could make a row green. `checkEvidence` answers *not checked* for it (§7). Nothing outside the tests ever carried it. Its name stays registered, marked refused, so that it is never given to anything else.

**The host's own.** `prepared/1` (a preparation's fingerprint, §5.3), `ledger-witnesses/1` (the witnessed heads, §6.4), the host's signature on a row (§6.1) and the host's exports belong to the host. They are registered so that their names are never reused, and this text does not specify them.

## 2. A part's challenge, and the checks before signing

A part hands a challenge to anyone at its address and keeps no copy. The challenge carries its own code. Taking one and never using it leaves no trace.

```
{
  "v":             "challenge/2",
  "purpose":       "sign-in" or "register",
  "part":          the address the device asked, where the part answers,
  "establishment": the ledger's establishment id,
  "origin":        the page's address, where the passkey is used,
  "invitation":    the invitation being taken (a registration's only),
  "nonce":         32 random bytes, base64url,
  "issuedAt":      an instant, by the part's clock,
  "until":         an instant, by the part's clock,
  "code":          base64url(HMAC-SHA256(secret, UTF-8(JCS(every other member))))
}
```

- **The code** is made over the challenge without its `code` member, every other member included, `v` among them (`challengeCode`). Only the host, which holds the secret, can check it (`challengeIsHosts` works the code again and compares the two strings in constant time). The secret's length, and how long a challenge lives, are the host's own.
- **The nonce** makes the challenge's hash in a statement say nothing of the times inside it.
- **The times** are the part's. The device does not check them. The part checks them by its own clock, and no part's clock decides for another's.

`readChallenge(c, purpose)` holds a challenge to its shape: `c` is a plain object whose keys are exactly the nine above (ten with `invitation`, for a registration only), every value is a string, `v` is `"challenge/2"`, and `purpose` is the purpose asked.

**The device's checks**, in this order, before the passkey is asked anything (`signIn`, and `takeSeat`, `takeSeatWith` and `takePasskey` for a take). `P` is the device's own part: `ledger.part` when it is set, else `ledger.origin`.

1. Its own part's challenge passes `readChallenge(c, purpose)`. Else `CHALLENGE_SHAPE`.
2. `c.part === P`, `c.origin === ledger.origin` and `c.establishment === ledger.establishment`. Else `CHALLENGE_NOT_FOR_PART`.
3. The device learns the host's clock from the challenge: its offset is `Date.parse(c.issuedAt)` less the device's own clock, when that is a number. Every request's `at` is written with it (§5.4). Nothing is refused for a time.
4. For a take, steps 1 to 3 run for the registration's challenge (purpose `register`), then for the sign-in's (purpose `sign-in`). Then, when the device holds no head yet, the head the answer carries must pass `readHead` (§6.3), else `LedgerNotAsSeen` with `HEAD_NOT_THIS_LEDGERS`. That head is the first it holds the host to (§6.5).
5. Each other challenge, in the order given (`others`, a list of `{ part, challenge }`):
   - **One asked of `P` (`o.part === P`) is a sibling establishment's.** An organisation's establishments at one address are served by one part, so a sibling's challenge rides the same touch. It is admitted only when `readChallenge(o.challenge, purpose)` holds, `purpose` being the device's own challenge's (so it has a `challenge/2`'s shape, with an `invitation` for a registration only); `o.challenge.part === P`; `o.challenge.origin === ledger.origin`; and `o.challenge.establishment !== ledger.establishment`. Anything else asked of `P`, a fault of shape included, is refused with `CHALLENGE_NOT_FOR_PART`: this ledger's own part is asked once for this ledger. A sibling's code and times are not checked here: they are the part's (§4.10).
   - **One asked of another part** is refused with `CHALLENGE_NOT_FOR_PART` when `namesItsPart(o.challenge, o.part, ledger.origin)` is false. `namesItsPart(c, part, origin)` is true when `c` is an object (not `null`, not an array), `c.part === part` and `c.origin === origin`. Nothing else of another part's challenge is read: it is opaque here.
6. The statement is built (§3): one to eight parts in all, siblings included, and no two equal part hashes, else a plain error with no code.

In a take, the registration's other parts (step 5) are checked before the passkey is made, and the sign-in's after it is made and before it signs.

**One touch for sibling establishments: `signInWith(touch, challenge)`.** A device that signed in with a sibling's challenge among its others holds a statement that holds both establishments' challenges, and one assertion over it. A device for the sibling, with the same device key and the sibling's ledger, adopts them: nothing is signed again, and the passkey is not asked. `touch` is `{ statement, assertion }`, as the first device holds them (`signedIn`), and `challenge` is the sibling's own. In this order:

1. `challenge` passes steps 1 and 2 for purpose `sign-in`, on this device's ledger. Else `CHALLENGE_SHAPE` or `CHALLENGE_NOT_FOR_PART`. As in step 3, the device learns the host's clock from it, even when a later step refuses.
2. `readStatement(touch.statement, "seat-sign-in/2")` holds (§3). Else `STATEMENT_SHAPE`.
3. The statement's `carrier` is this device's key's name, and its `origin` is `ledger.origin`. Else `STATEMENT_NOT_THIS_DEVICE`.
4. `partHashOf(P, challenge)` is in the statement's `parts`. Else `CHALLENGE_NOT_FOR_PART`.

The device then holds `{ statement: touch.statement, assertion: touch.assertion, challenge }` as its sign-in, and gives it. Until then its sign-in is as it was. The assertion is not read: the part checks it (§4.10), as it checks every sign-in. A `touch` that is `null` or absent throws at step 2, with no code; any other that holds no statement is `STATEMENT_SHAPE`.

## 3. The statement

The device builds the statement itself, and is never handed one.

**A part's hash.** `partHashOf(part, challenge) = hex(TH("kash-seat-part-v1\n", { part, challenge }))`. `part` is the address the device asked. `challenge` is what that part gave, as given: for the device's own part, the whole `challenge/2` object, its code included; for another part, any JSON value.

**The statement** has exactly these four members:

```
{ "v": "seat-sign-in/2" (or "seat-register/2"), "carrier": the device key's did:kash, "origin": the page's address, "parts": [ part hashes ] }
```

`statementOf(v, carrier, origin, asked)` builds it, with `asked = [ { part: P, challenge: its own }, ...others ]`. It refuses an `asked` of no entry or of more than 8 ("A sign-in names between one and 8 parts."). It works out each entry's hash, sorts the hashes as strings in ascending order, and refuses two equal ones ("Two parts gave the same challenge."). Lowercase hex sorts as its bytes do.

The statement names no seat, no host and no time. Each part finds its own challenge's hash in `parts`, and reads its own times inside its own challenge, which travels in the entry or request it opened.

`readStatement(s, v)` holds a statement to its shape: exactly the four members, `s.v === v`, `carrier` and `origin` strings, and `parts` an array of 1 to 8 HEX64 strings in strictly ascending order (so no repeats).

**What the passkey signs.** `passkeyChallengeFor(s) = base64url(TH("kash-seat-statement-v1\n", s))`, 43 characters. The 32 raw bytes are the WebAuthn `challenge`. The authenticator's client data carries them back as base64url without padding, the same 43 characters, and the checks compare that string exactly (§4). The passkey is given this and nothing else, never a value a part handed over. So a hostile part can make the passkey sign nothing but this device's own statement, and a challenge passed on from another part hashes to an entry its own part does not find.

**The first form.** `firstPasskeyChallengeFor(s) = base64url(SHA-256(UTF-8(JCS(s))))`, over a `seat-sign-in/1` or `seat-register/1` statement. It is read in what was recorded, and never asked of a passkey again.

## 4. The passkey

### 4.1 What the device asks of the browser

The device calls an authenticator port (`navigator.credentials`, in a page):

- `create({ rpId, rpName, userName, userId, challenge, pubKeyCredParams: [-7, -8] })` gives a `Registration`: `{ credentialId, publicKeyCose, alg, authenticatorData, clientDataJSON }`, each a base64url string except `alg`, a COSE number. `rpName` defaults to the rpId. It is shown beside the passkey and is never in signed bytes.
- `get({ rpId, challenge, allowCredentialIds? })` gives an `Assertion`, `{ credentialId, authenticatorData, clientDataJSON, signature }` in base64url, or `null` when no passkey answered.
- `read({ rpId })`, optional, gives the user handle of the passkey the person chooses, or `null`. It signs nothing.

`challenge` is the passkey challenge of §3, as base64url.

**The user handle.** `userHandleFor(establishment) = base64url(UTF-8(establishment + "." + base64url(12 random bytes)))`: the establishment, a dot and 16 random characters. The random part lets an authenticator keep two passkeys for one site. `establishmentOfUserHandle(h)` reads one back: `h` is a string of 1 to 128 characters, decoded from base64url, then read as UTF-8 (fatal), and matched against `^(est_[0-9a-f]{24})\.[A-Za-z0-9_-]{16}$`. It gives the establishment id, or `null` for anything else. The handle names no person and no seat, and no part sees it: an assertion carries none.

### 4.2 CBOR, as far as COSE keys and authenticator data need it

`decodeCbor` reads one item, of definite length only:

- The first byte's top 3 bits are the major type, and its low 5 bits are `info`. The argument is `info` when it is below 24, else 1, 2 or 4 bytes big-endian for `info` 24, 25 or 26. `info` 27 to 31 (8-byte and indefinite lengths) is refused. An argument written longer than it needs to be is accepted.
- Major 0 is an unsigned integer and major 1 is −1 − argument. Major 2 is a byte string, and major 3 a text string read as fatal UTF-8. Major 4 is an array. Major 5 is a map whose keys are integers or text strings; a repeated key is refused. Major 7 is only `false` (0xf4), `true` (0xf5) or `null` (0xf6). Tags (major 6), every other simple value, and floats are refused.
- Reading past the end is refused.

### 4.3 Authenticator data (`parseAuthenticatorData`)

```
rpIdHash (32) ‖ flags (1) ‖ signCount (4) ‖ [ attested credential data ] ‖ [ extensions ]
attested credential data = AAGUID (16) ‖ credentialIdLength (2, big-endian) ‖ credentialId ‖ credentialPublicKey (one CBOR map)
```

- It is at least 37 bytes long.
- The flags are UP `0x01`, UV `0x04`, BE `0x08`, BS `0x10`, AT `0x40` and ED `0x80`. BE, BS and the reserved bits are read and never judged. signCount is not read.
- With AT, it is at least 55 bytes long; then come the credential id, of the stated length, and a CBOR item that must be a map (the COSE key). The COSE key's bytes are exactly that item's bytes.
- With ED, a CBOR map follows, each of whose keys is one of `credProps`, `prf`, `largeBlob`, `uvm`, `appid` and `minPinLength`.
- No byte may follow.

Any fault is `PASSKEY_UNREADABLE` in the checks below.

### 4.4 Client data (`parseClientData`)

Client data is read from its exact bytes, which the signature covers, and is never serialised again.

- It is at most 2048 bytes, read as fatal UTF-8 and parsed by `JSON.parse` into a plain object.
- `type`, `challenge` and `origin` are strings.
- Every key is 1 to 64 characters long, and is none of `lat`, `lng`, `lon`, `coord`, `coords`, `coordinate`, `coordinates`, `pos`, `position`, `loc`, `location`, `where`, `whereabouts`, `score`, `rank`, `rating`, `seat`, `actor`, `person`, `doer`, `email`, `phone` and `mobile`, in any case.
- Every string value is at most 512 characters long and, trimmed, does not look like a pair of coordinates: `^-?\d{1,3}\.\d{3,}\s*[,;/\s]\s*-?\d{1,3}\.\d{3,}$`.
- A value that is not a string is allowed only as a boolean under `crossOrigin` or `sameOriginWithAncestors`, or as an object under `tokenBinding` whose keys are only `status` and `id`, each a string of at most 256 characters. Numbers, arrays and other objects are refused.
- `crossOrigin` counts only when it is the boolean `true`.

So the grease keys that browsers add, and `topOrigin`, pass. Any fault is `PASSKEY_UNREADABLE`.

### 4.5 COSE keys, and a seat key's name

A seat's passkey is ES256 or EdDSA: a work mandate names its delegate by a self-certifying did:kash, and only those two key types have one.

| Algorithm | COSE map | Raw key | Name |
|---|---|---|---|
| ES256 | `1` (kty): 2; `3` (alg): −7; `-1` (crv): 1; `-2` (x): 32 bytes; `-3` (y): 32 bytes | `0x04 ‖ x ‖ y`, 65 bytes | the did:kash of the compressed point |
| EdDSA | `1`: 1; `3`: −8; `-1`: 6; `-2` (x): 32 bytes | `x`, 32 bytes | the did:kash of the 32 bytes |
| RS256 | `1`: 3; `3`: −257 | recognised, and refused | none |

Other labels in the map are ignored. Any other key is refused. As an authenticator writes them, with the labels in this order, ES256 is `a5 01 02 03 26 20 01 21 58 20 <x> 22 58 20 <y>` (77 bytes) and EdDSA is `a4 01 01 03 27 20 06 21 58 20 <x>` (42 bytes). −257 is `39 01 00`.

`seatKeyOfCose` gives the raw key, and `didOfSeatKey` names it. **An ES256 key whose point is not on the curve throws** (identity-core's point compression raises `INVALID_KEY_BYTES`) in `checkRegistration`, `passkeyOfCose` and `passkeyOfRegistration`, instead of returning a refusal. No conformance case holds one.

### 4.6 A registration: `checkRegistration(reg, expectedChallenge, { origin, rpId })`

Attestation is "none": no attestation statement is read. In order:

1. The client data (§4.4) and the authenticator data (§4.3) read. Else `PASSKEY_UNREADABLE`.
2. `type === "webauthn.create"`. Else `PASSKEY_WRONG_CEREMONY`.
3. `challenge === expectedChallenge`. Else `PASSKEY_CHALLENGE`.
4. The client data's `origin` is `origin`, and `crossOrigin` is not `true`. Else `PASSKEY_ORIGIN`.
5. `rpIdHash` is `SHA-256(UTF-8(rpId))`. Else `PASSKEY_RP`.
6. UP and UV are both set. Else `PASSKEY_NOT_VERIFIED`.
7. AT is set: a credential is attested. Else `PASSKEY_NO_CREDENTIAL`.
8. `base64url(credential id bytes) === reg.credentialId`. Else `PASSKEY_CREDENTIAL`.
9. `base64url(COSE key bytes) === reg.publicKeyCose`. Else `PASSKEY_KEY`.
10. The COSE key is a seat's (§4.5). Else `PASSKEY_ALG_REFUSED`, for RS256 and for every other fault of the key.

It gives `{ ok: true, passkey: { credentialId, alg: "ES256" or "EdDSA", cose: reg.publicKeyCose, did } }`, or `{ ok: false, code, message }`. `reg.alg` is not read.

### 4.7 A signature: `checkAssertion(a, passkey, expectedChallenge, { origin, rpId })`

`passkey` is `{ credentialId, alg, cose, did }`, as a registration gave it. In order:

1. `a.credentialId === passkey.credentialId`. Else `PASSKEY_CREDENTIAL`.
2. The client data, the authenticator data and `passkey.cose` read (§4.2 to §4.5). Else `PASSKEY_UNREADABLE`, for an RS256 passkey too. `passkey.alg` and `passkey.did` are not read: the key is the COSE key's.
3. `type === "webauthn.get"`. Else `PASSKEY_WRONG_CEREMONY`.
4. `challenge === expectedChallenge`. Else `PASSKEY_CHALLENGE`.
5. The origin, as in §4.6. Else `PASSKEY_ORIGIN`.
6. The rpIdHash, as in §4.6. Else `PASSKEY_RP`.
7. UP and UV are both set. Else `PASSKEY_NOT_VERIFIED`.
8. The signature verifies (`verifyPasskeySignature`). Else `PASSKEY_SIGNATURE`.

**The signature** is over `authenticatorData ‖ SHA-256(clientDataJSON)`, both as their exact bytes.

- ES256: the signature is DER. It is read into `r ‖ s` (`derToRawEcdsa`) and verified with WebCrypto's ECDSA over P-256 and SHA-256, which takes any `s`, high or low. WebAuthn authenticators do not normalise `s`, so a high-S signature passes here: DSSE's low-S rule (§0) is not WebAuthn's.
- EdDSA: the signature is 64 raw bytes, verified with WebCrypto's Ed25519.
- Anything that throws inside the verification (a malformed signature or key) is a signature that does not verify.
- **A runtime that cannot run the passkey's algorithm has judged nothing:** `verifyPasskeySignature` and `checkAssertion` throw an error whose code is `ALG_UNAVAILABLE` (a browser without Ed25519, for an EdDSA passkey). Where the runtime has no memory for a step, its own error is thrown. Neither is `PASSKEY_SIGNATURE`: the page says that this browser could not check, and never that the signature is bad.

**A signature that is not base64url throws** (`not base64url`) instead of returning a refusal: it is decoded outside the check's guard. No conformance case holds one. The AT flag is not refused in an assertion: attested data there is read, and ignored.

### 4.8 What these readers also accept

The package accepts the following. No conformance case pins them, so a stricter reader is not wrong:

- DER read leniently: a long-form sequence length is skipped without being checked, each integer's length is one byte, leading zeros past 32 bytes are stripped and shorter integers are padded, and bytes after the second integer are ignored;
- a CBOR argument longer than it needs to be; trailing bytes after a stored COSE key are refused (`PASSKEY_UNREADABLE`) in both `passkeyOfCose` and `checkAssertion`;
- unused trailing bits in base64url;
- in client data, a repeated key, whose last value counts (`JSON.parse`), and a `crossOrigin` written as a string, which is read as not cross-origin;
- a registration whose `alg` does not match its key.

### 4.9 Reading a passkey without checking it

- `passkeyOfCose(credentialId, cose)`: the passkey a take with a held passkey names. Its algorithm and name are derived from the COSE key, never taken as given. RS256 gives `PASSKEY_ALG_REFUSED`, and any other fault gives `PASSKEY_UNREADABLE` (`checkRegistration` says `PASSKEY_ALG_REFUSED` for the same faults).
- `passkeyOfRegistration(reg)`: what the device uses to sign its first entry. The host, and every checker, run `checkRegistration` over the same bytes. It throws on unreadable authenticator data or a missing credential (`PASSKEY_NO_CREDENTIAL: …`). For an RS256 key it gives `alg: "ES256"` and `did: ""`, so that the host refuses the key in plain words.

### 4.10 What a part checks itself

The device gives a part, inside a signed request or entry, the statement, the passkey's signature and the part's own challenge (`{ statement, assertion, challenge }`, and for a take also `register`). With the functions above, the part checks:

- its own code: `challengeIsHosts(secret, challenge)`. Only it can;
- its times, `issuedAt` and `until`, by its own clock;
- `readChallenge(challenge, purpose)` and `readStatement(statement, v)`;
- that `partHashOf(its own address, challenge)` is in `statement.parts`. After one touch for sibling establishments, each establishment's request carries the one statement with its own challenge, and is checked so;
- that the statement's `carrier` is the key that signed the request or the entry, and that the statement's and the challenge's `origin` is its establishment's address;
- the passkey: `checkRegistration(registration, passkeyChallengeFor(registration statement), place)` when one is made, and `checkAssertion(assertion, the passkey it holds, passkeyChallengeFor(statement), place)` for each signature;
- a request's age: `at` no more than `SEAT_REQUEST_MAX_AGE_MS` (2 minutes) before its own clock, and `EXPORT_REQUEST_MAX_AGE_MS` (also 2 minutes) for an export request.

These checks are the host's code, and their refusals are its own. A stranger checking a recorded ledger can make every one of them except the code, and is told so.

## 5. What the device signs

### 5.1 The device key

`SeatDeviceBase.make` makes a P-256 key with WebCrypto, its private half not extractable. A page keeps it as a `CryptoKey`, and `restore` takes it up again. Its name is `didOfDeviceKey(publicKey)`: the did:kash of the compressed point of the 65-byte uncompressed public key. It signs DSSE envelopes in ES256 (DER, low-S), with that name as the `keyid`, over `JCS(body)`. ECDSA takes a random nonce, so a device's envelope is never the same twice. An entry's id does not depend on the signature (§5.5).

### 5.2 An entry's body (`ledger-entry/2`)

```
{
  "v":             "ledger-entry/2",
  "establishment": the establishment id,
  "act":           { "name": the act's name, "version": an integer },
  "actor":         { "kind": "seat", "seat": the seat id, "key": the seat passkey's did:kash, "device": the device key's did:kash }
                or { "kind": "host", "key": the host's key }
                or { "kind": "helper", "helper": the helper's id, "key": the helper's key },
  "principal":     the organisation's name,
  "mandate":       { "id", "hash" } or null,
  "rule":          { "id", "hash" } or null,
  "objects":       [ { "kind", "id" }, … ],
  "after":         { "treeSize", "rootHash" }       when the signer had checked a head,
  "text":          a string                         (optional),
  "check":         "same-person"                    (optional),
  "data":          an object                        (optional),
  "ceremony":      { "register"?: …, "signIn": … }  (a seat's),
  "run":           an object                        (a helper's, read by the host),
  "prepared":      { "exception": a string }        (optional)
}
```

The act, its version and the objects are the caller's: the package names no act. `mandate.hash` is `mandateHashOf` of the work mandate cited (§5.5), and `rule` is the rule version the act is done under. `after` is the head the signer had checked when it signed, never one learned by reading (§6.5).

A seat's `ceremony.signIn` is `{ statement, assertion, challenge }`: the statement (§3), the passkey's signature over its passkey challenge, and the device's own part's challenge.

**The entries the device makes.** Each is signed by the device key, with `v` `"ledger-entry/2"`, the ledger's `establishment`, and the ledger's organisation as `principal`.

- **A take** (`takeSeat`). The seat id is made here: `randomId("seat")`, which is `seat_` and 24 hex characters (12 random bytes). `actor` is the seat, with the new passkey's name as `key`. `mandate` and `rule` are null, `objects` is empty, and `after` is the head the device holds. `data` is `{ "invitation": the registration challenge's invitation, "role": the role, "passkey": { credentialId, alg, cose, did } }`, and `ceremony` is `{ "register": { statement, registration, challenge }, "signIn": … }`, the statement being `seat-register/2`. The passkey is read from the registration, not checked: the host checks it.
- **A take with a passkey already held** at the same address (`takeSeatWith`): as a take, with the passkey derived from its COSE key by `passkeyOfCose`. Its `register` carries `assertion` (the held passkey's signature over the registration statement) in place of `registration`. When another passkey answers, the device refuses with `PASSKEY_OTHER`; when none answers, with `PASSKEY_MISSING`.
- **A take on a link** (`takePasskey`): as a take, for the seat the link was made for (named by the caller). Its `data` is `{ invitation, passkey }`, with no role.
- **An act** (`signAct`). `actor` is the seat. `mandate`, `rule` (null when not given) and `objects` (empty when not given) are as given, and `text`, `check`, `data` and `prepared` appear when they are given. `after` is the largest head the device holds. An act signed without asking for a head first (`unasked`, as a stop is) names the head the device had when its person signed in or last acted, and no `after` when it had none. An act that is not unasked, on a device that holds no head, is refused with a plain error. `ceremony` is `{ signIn }`.
- **An invitation** (`invite`): an act whose `data` is `{ "invitation": { "id": "inv_" and 24 hex characters, "tokenSha256": the hex SHA-256 of the token's UTF-8, "role", "expiresAt" } }`. The token is the base64url of 32 random bytes. Only its hash is sent, and the inviter hands the link over. `expiresAt` is the sign-in challenge's `issuedAt` plus 7 days.
- **A link for a new passkey** (`passkeyLink`): an act whose `data` is `{ "seat", "invitation": { "id", "tokenSha256", "expiresAt" }, "replaces": the passkey it replaces, or null }`. For the device's own seat, `mandate` is null; the link is made only within 10 minutes of the sign-in challenge's `issuedAt`, by the host's time, else `SIGN_IN_NOT_FRESH`; and it ends 10 minutes after that `issuedAt`. For another seat, it cites the mandate given and ends 7 days after that `issuedAt`.

**Work mandates** (`mandateFor`, `helperMandateFor`). A grant carries one in an act's `data.mandate`.

```
{
  "v":         "work-mandate/1",
  "id":        "<the organisation>/mandate/m-<24 hex characters>",
  "principal": the organisation,
  "delegate":  { "key": the passkey's did:kash, "kind": "seat", "role": the role }
            or { "key": the helper's key, "kind": "helper", "role": "helper" },
  "scope":     { "acts": [ act names ] },
  "dates":     { "from": an instant, "until": an instant },
  "practice":  true                                  (only when asked)
}
```

`from` is the sign-in challenge's `issuedAt`. `until` is the earliest of three: what was asked (the end of a day in a zone, `dayEndsAt(day, zone)` of §8; or `from` plus a number of days of 86 400 000 ms each; or, when nothing is asked, `from` plus 366 days); `from` plus 366 days; and the end of the organisation's own mandate.

### 5.3 Prepared bytes

A seat's act over bytes a helper laid out carries `prepared: { exception }`, the exception the helper raised to ask for the signature. How the host fingerprints a preparation (`prepared/1`) is its own, and the device does not read it.

### 5.4 Requests

A request is signed by the device key and kept by nobody. `at` is an instant: the host's time, as the device last learned it (§2, step 3).

```
seat-request/1, carrying a sign-in (signInRequest):
  { "v": "seat-request/1", "establishment", "signIn": true, "at", "actor": { "device" }, "ceremony": { statement, assertion, challenge } }

seat-request/1, a read (seatRequest):
  { "v": "seat-request/1", "establishment", "ask", "at", "actor": { "seat", "key", "device" }, "ceremony": the current sign-in }

ledger-export-request/1 (exportRequest):
  { "v": "ledger-export-request/1", "establishment", "kind": "ledger" or "audit" or "mine", "at", "actor": { "seat", "key", "device" }, "ceremony": the current sign-in }
```

They travel in DSSE types `application/vnd.kash.seat-request+json` and `application/vnd.kash.ledger-export-request+json`. A request that carries a sign-in names the device key alone, so the answer, which says whose seat the passkey holds, is given to that key and to nobody else.

`ask` is one of `{ "view", "params" }`, `{ "total", "by" }`, `{ "joint", … }`, `{ "exchange", … }`, `{ "helper" }`, `{ "run": { … } }`, `{ "head": { "seen": [ heads ] } }`, `{ "witnesses": { "after": a number } }`, `{ "evidence": { "view", "params", "row", "within": a head } }` and `{ "feed": true }`. What each means is the host's: the device signs what its caller names. Two are the device's own. `headRequest` asks `{ head: { seen } }` with the last 8 heads it holds (`HELD_HEADS_MAX`). `evidenceRequest` asks `{ evidence: { view, params, row, within } }` with the largest head it holds, and makes no request when it holds none.

### 5.5 Ids and hashes

- **An entry's id** (`entryIdOf`) is the hex SHA-256 of its DSSE payload's bytes, after base64 decoding.
- **An entry's body** (`bodyOf`) is the payload's bytes read as fatal UTF-8 and parsed by `JSON.parse`, when the result is a plain object and its `JCS` is the text itself. Else it is `null`. Nothing else is checked here, `v` included.
- **A mandate's hash** (`mandateHashOf`) is the hex `SHA-256(UTF-8(JCS(mandate)))`.

### 5.6 Plain errors

A few faults carry no code, and are not refusals a person meets: "Sign in first." (an act, a request or a mandate before a sign-in), the two of `statementOf` (§3), and an act before any head was held (§5.2).

### 5.7 Keeping the seat a sign-in names: `rememberSignIn(answer, takeActs)`

A device that holds no seat signs in, and the host's answer names the seat and carries the entry that registered the passkey (`answer.seat.id` and `answer.take`). The device keeps the seat only when all of this holds, and refuses with `SIGN_IN_SEAT` otherwise:

1. `take` is an object, and `seat.id` is a string.
2. `bodyOf(take)` reads. Its `establishment` and `principal` are the ledger's, its act's name is one of `takeActs`, and its actor is a seat.
3. It is signed by the device key its actor names: exactly one signature, with that `keyid`, verifying under `resolveVerificationKey`.
4. `data.passkey` has string `credentialId`, `cose` and `did`, and `alg` `"ES256"` or `"EdDSA"`, and `passkeyOfCose` derives the same `alg` and `did` from `cose`. The entry's word for them is never taken.
5. The passkey's `credentialId` is the one that signed this sign-in, and the actor's `key` is the passkey's name.
6. The actor's `seat` is `seat.id`.
7. The take's own `ceremony.signIn` reads (`readStatement` for `seat-sign-in/2`, `readChallenge` for sign-in, and an object `assertion`). Its statement's `carrier` is the take's device key, its statement's and challenge's `origin` are the ledger's, its challenge's `establishment` is the ledger's, and `partHashOf(challenge.part, challenge)` is in its `parts`.
8. `checkAssertion` passes for the take's sign-in and for this sign-in, each under the derived passkey.

So a host that signs a take of its own, around a passkey whose public half it holds, is refused.

A runtime that cannot run the algorithm of a key asked here gives no refusal: `rememberSignIn` throws `ALG_UNAVAILABLE` (§0), and keeps nothing.

## 6. The ledger

### 6.1 Rows

The host keeps the ledger as the kernel's chain. Row n is:

```
{
  "sessionId":       "ledger:<establishment id>",
  "stepIndex":       n,
  "actorDid":        the host's key,
  "payloadMutation": { "entry": the entry's DSSE envelope, as signed, "claimedAt": an instant },
  "signature":       the host's own signature on the row
}
```

**A row's hash** (attest's `chainBlockHash`, through `rowHashOf`) is the hex `SHA-256(UTF-8(JCS(row)) ‖ UTF-8(previousHash))`, where `previousHash` is the previous row's hash as 64 hex characters, and 64 `0` characters for row 0. `claimedAt` is the host's time for the row. `signature` is a string in a form the host defines (today `ed25519:` and 128 hex characters). The device never checks it: it only hashes it.

The kernel sizes the hashed buffer by the canonical text's length in UTF-16 code units. When the text is printable ASCII, the result is as written above. Every row is printable ASCII when the establishment id, the keys and the host's signature are, because the entry travels in base64. Otherwise the UTF-8 bytes are cut to that length before the previous hash is written, or, more than 64 bytes past it, `chainBlockHash` throws and `rowHashOf` gives `null`. The package exports `isAscii` (`^[\x20-\x7e]*$`) for the host's own check. A `previousHash` of any length but 64 also gives `null`.

### 6.2 The tree

The tree is RFC 9162 §2.1's over the rows' leaves, `leaf_i = LEAF("kash-ledger-row-v1\n", the hash of row i)` (`rowLeafOf`). The root of the first n rows is `MTH(leaf_0 … leaf_n−1)`: one leaf is its own root, and more are `NODE(MTH(the first k), MTH(the rest))`, with k the largest power of two smaller than n. A ledger's root at each length is fixed by its rows. Sizes start at 1.

- **A row's path** (`LedgerTree.path(index, treeSize)`) is RFC 9162's audit path, the nearest sibling first.
- **An extension** (`LedgerTree.extension(from, to)`) is RFC 9162's consistency proof, `SUBPROOF(from, D[to], true)`, which is empty when `from === to`.
- **A proof**, as the device reads one (`isPath`), is an array of at most 64 HEX64 strings.
- `rowInHead(rowHash, index, head, path)`: `isPath(path)` and a HEX64 `rowHash`, then RFC 9162 §2.1.3.2 over `rowLeafOf(rowHash)` (attest's `rfc6962VerifyInclusion`). It is false unless `0 ≤ index < treeSize` and the path leads exactly to the root.
- `headExtends(earlier, later, proof)`: `isPath(proof)`, then RFC 9162 §2.1.4.2 (attest's `rfc6962VerifyConsistency`). It is false when `earlier.treeSize` is less than 1 or more than `later.treeSize`. When the sizes are equal, it is true only for an empty proof and equal roots. Otherwise it is false for an empty proof, and true only when the proof leads to both roots.

### 6.3 A head

A head is attest's checkpoint over the ledger's tree, signed by the host's key, in DSSE type `application/vnd.kash.log-checkpoint+json`, its `keyid` exactly the host's key:

```
{
  "format":        "kashscript-log-checkpoint/1",
  "logId":         "<host key>/log/ledger",
  "treeSize":      n,
  "rootHash":      the root of n rows,
  "timestampUnix": 0,
  "previous":      null when n is 1, else { "treeSize": n − 1, "rootHash": the root of n − 1 rows }
}
```

`headPayloadOf` makes it, every member fixed by the rows. So there is one head for each length of a ledger, and two different heads of one length are the host's signature against itself. A head states no time: the last row's time would tell whoever holds a head when somebody else last acted. The host's key must be a did:kash, because the log id must be.

`readHead(envelope, hostKey)` never throws. It accepts the head when attest's `verifyCheckpoint(envelope, { logId: hostKey + "/log/ledger" })` does, that is, when:

1. the envelope has a string `payloadType`, a string `payload` and a `signatures` array, and `payloadType` is `application/vnd.kash.log-checkpoint+json`;
2. the payload, decoded from base64, read as UTF-8 (not fatal) and parsed by `JSON.parse`, is an object of exactly six members: `format` is `"kashscript-log-checkpoint/1"`; `logId` matches `^(did:kash:[1-9A-HJ-NP-Za-km-z]+)\/log\/([a-z0-9][a-z0-9-]{0,62})$` with a key that decodes; `treeSize` is a safe integer of at least 1; `rootHash` is HEX64; `timestampUnix` is a safe integer of at least 0; and `previous` is `null`, or an object whose `treeSize` is a safe integer of at least 1 and whose `rootHash` is HEX64 (other members of it are allowed);
3. `logId` is exactly `hostKey + "/log/ledger"`;
4. a signature whose `keyid` is exactly the key in the log id verifies (others are skipped);
5. `previous.treeSize` is not more than `treeSize`.

It gives `{ ok: true, head: { treeSize, rootHash }, payloadSha256: the hex SHA-256 of the payload bytes, signatureChecked: true }`. A runtime that cannot run the host key's algorithm (a browser without Ed25519) gives `{ ok: true, head, payloadSha256: null, signatureChecked: false }`: the head's hashes still hold the host here, and it proves nothing to anyone else. Anything else gives `{ ok: false, code: "HEAD_NOT_THIS_LEDGERS" }`.

The device holds a host to a head's size and root, and to nothing else in it. It does not check that `timestampUnix` is 0, that `previous` is the head of one row fewer, or that the payload is canonical.

### 6.4 A head as a leaf

A head is one leaf of a batch the public witnesses stamp: `LEAF("kash-ledger-head-v1\n", payloadSha256)` (`headLeafOf`). The batch, and the file the witnessed heads travel in (`ledger-witnesses/1`), are the host's. The device does not read them.

### 6.5 Which heads a device holds

The device holds the heads it checked and has not yet seen inside a later one: one, except for a moment when two acts were answered at once. It keeps them sorted by size, and `after` is the largest. It also remembers the last 64 heads it let go of, each because a later one was shown to hold it.

- **The first head.** A take's answer carries the ledger's head. A device that holds none takes it after `readHead` alone: the first head it is given is the first it holds the host to. After a restart, `rememberHeads(envelopes)` takes up each head that `readHead` accepts, and drops the rest without a word.
- **Asking.** At each sign-in, and before it signs, the device asks for the head against the heads it holds (`headRequest`, §5.4). It never asks because of a read: what an entry names is when its person signed in or acted, which the entry says already, and nothing of what they looked at in between. A stop is signed without asking (§5.2).
- **`see(seen, answer)`**, for the host's answer `{ head, extends }`:
  1. `readHead(answer.head, hostKey)` accepts it. Else `HEAD_NOT_THIS_LEDGERS`.
  2. For each head `h` in `seen`, at index `i`: when the new head's size is less than `h.treeSize`, `LEDGER_SHORTER`; when `headExtends(h, the new head, answer.extends[i])` is false, `LEDGER_CHANGED`. An answer with no `extends` array has no proof.
  3. The new head is held, and every head in `seen` is let go. Unless the head was asked for an act about to be signed (`forAct`), it becomes the head an unasked act names.
- **`admitted(entry, answer, atMs)`**, for the host's answer to an entry the device signed, `{ stepIndex, hash, claimedAt, proof: { head, previousHash, signature, path, extends } }`:
  1. `readHead(proof.head, hostKey)` accepts it. Else `HEAD_NOT_THIS_LEDGERS`.
  2. `stepIndex` is a safe integer of at least 0, `hash` is HEX64, `claimedAt` matches ISO_INSTANT, `previousHash` is HEX64 and `signature` is a string; `rowHashOf(entry, { sessionId: "ledger:<establishment>", stepIndex, hostKey, claimedAt, previousHash, signature })` equals `hash`; and `rowInHead(hash, stepIndex, head, path)` holds. Else `ROW_NOT_WHAT_WAS_SIGNED`.
  3. When the entry names `after`, `headExtends(after, head, extends)` holds. Else `LEDGER_CHANGED`.
  4. The new head is held and the entry's `after` is let go; the new head becomes the one an unasked act names when it is larger. It gives `{ clocksDiffer }`: whether `claimedAt` is more than 10 minutes (`CLOCKS_DIFFER_MS`) from `atMs`, the device's own clock. The person is told, and nothing is recorded.

  The entry's signature is not checked here: the device signed it.
- **Holding a head** (`hold(new head, let go)`): a held head stays held when it is neither the new head (the same size and root) nor among those let go. The others, except one equal to the new head, join the remembered list, of which the last 64 are kept. The new head is added, and the list is sorted by size.
- **Going on** (`startAgain`). After a loss was found, the person may choose to go on from the ledger as the host gives it now. The device gives back the heads it held, which are the host's own signature on the ledger as it was, to keep, and holds none.

### 6.6 `LedgerNotAsSeen`

Every refusal in §6.5, and every refusal in §6.7 but `HEAD_NOT_HELD`, is a `LedgerNotAsSeen` error. Its `name` is `"LedgerNotAsSeen"`, and its `code` is one of `LEDGER_SHORTER`, `LEDGER_CHANGED`, `HEAD_NOT_THIS_LEDGERS` and `ROW_NOT_WHAT_WAS_SIGNED`. `held` is the envelopes of the heads the device holds. `answered` is true when the host said the entry is in the ledger (from `admitted`), so that nothing says it was not recorded, and false from `see` and `placedIn`. `heldSigned` says whether the device could check the host's signature on every head it holds. What the device held, it still holds.

### 6.7 Rows placed under a head: `placedIn(answer)`

The host's answer to a head request (§6.5) may carry, beside the head, rows of the ledger placed under it: `{ head, extends, placed: { opening, zones, takes } }`. `opening` is the ledger's first row, `zones` the rows that set the business's time zone (§8), and `takes` the asking seat's own takes. So a page reads a day only in a zone its own ledger holds, and holds the seat a sign-in named to a take the ledger carries. Which rows are zones and takes is the host's to choose, and the caller's to read by each body's act: the device names no act, and reads `zones` and `takes` as lists of rows. The page takes the head first (`see`), then reads what is placed under it. `extends` is `see`'s, and is not read here.

`placedIn(answer)` takes nothing as given. In this order:

1. `answer` is read as an object (anything else as `{}`), and `readHead(answer.head, hostKey)` accepts its head (§6.3). Else `LedgerNotAsSeen` with `HEAD_NOT_THIS_LEDGERS`.
2. The device holds that head: one of the heads it holds (§6.5) has the same size and root. Any of them will do, an earlier one too. Else a plain error whose code is `HEAD_NOT_HELD`.
3. `answer.placed` is an object whose members are exactly `opening`, `takes` and `zones`, and `zones` and `takes` are arrays.
4. **A placed row** `p`, under that head: `p` is an object, and so are `p.entry` and `p.at`; `at.stepIndex` is a safe integer with `0 ≤ stepIndex < head.treeSize`; `at.claimedAt` matches ISO_INSTANT; `at.previousHash` is HEX64; `at.signature` is a string; `at.path` is an array of HEX64 strings; `rowHashOf(p.entry, { sessionId: "ledger:" + ledger.establishment, stepIndex, hostKey, claimedAt, previousHash, signature })` is not null, and `rowInHead` holds for it at `stepIndex`, under the head, by `path` (§6.2: a path of more than 64 fails); `p.entry.payloadType` is `application/vnd.kash.ledger-entry+json`; `bodyOf(p.entry)` reads, with `v` `"ledger-entry/2"` or `"ledger-entry/1"`; and the body's `establishment` and `principal` are the ledger's (`ledger.establishment`, `ledger.orgDid`).
5. **The opening** is a placed row at `stepIndex` 0, whose body's actor is `{ kind: "host", key: hostKey }`, and which is signed by the host's key (§0). It is known by who signed it and where, never by an act's name.
6. **Each zone**, in order, is a placed row.
7. **Each take**, in order, is a placed row whose body's actor is a seat (`kind` `"seat"`). When the device holds a seat (from a take, §5.2; from a sign-in's answer, §5.7; or by `remember`, after a restart), the actor's `seat` is that seat's id. A device that holds no seat yet takes any seat's take. **And each take counts only as evidence counts a take** (§7, step 6, under the take's own actor's `seat` and `key`; 2026-12-14, OS-11t): it is signed by the device key its actor names, and by nothing else; its `data.passkey` is the actor's `key`, read from its own COSE key by `passkeyOfCose`; and its own `ceremony.signIn` vouches for that device under that passkey at this address and in this establishment (§7, steps 5 and 10). So a take signed by the ledger's host key, under whatever `keyid`, a take another seat's device signed, and a take whose statement or passkey names another key are refused. A take on a link is a take like any other: the take on the owner's recovery, whose link the host signs (§7, step 7), is checked as any take is, and counts. What this proves is a device that a passkey vouched for at this address, never that the seat was given that passkey (below).

A fault in steps 3 to 7 refuses the whole answer, with `LedgerNotAsSeen` and `ROW_NOT_WHAT_WAS_SIGNED`, and nothing in it is read. A runtime that cannot run the algorithm of the opening's key or of a take's has found no fault: `placedIn` throws `ALG_UNAVAILABLE` (§0), and nothing says that the ledger changed. **A stop waits for neither:** it is signed without asking (above), and a page that asks first all the same goes on past this error as it does past `LedgerNotAsSeen`. Whatever the answer, the device's heads do not change.

It gives `{ opening, zones, takes }`, in the order given, each row as `{ entry, body, at: { stepIndex, claimedAt, previousHash, signature, path } }`: the envelope as given, its body as `bodyOf` reads it, and those five members of its `at`.

What it does not check: the signature on a zone (only the opening's and the takes'), any row's act, the order of the rows, or a row given twice. Nor does it ask what evidence asks of a seat's whole chain: whether a take's passkey had been replaced, or its wait was over, at a later row; `placedIn` places a take, and never counts a signature by it. Nor does it ask whether the seat was ever given the take's passkey (an invitation, a claim or a link made by someone who could): a device key and a passkey the host made itself, at this address, make a take under any seat's id that passes, as such a take passes evidence's own check (§7's limit: the row is in the ledger for good, for an export's check to refuse). **A caller that holds a sign-in's seat to a placed take matches the take's `key` to the passkey that seat signed in with;** a take by any other key confirms nothing. (Until 2026-12-14 a take was read as its seat's whoever signed it; OS-11t made it a rule, §12.) A placement proves that a row is the ledger's under this head; it never proves that no later row (a later zone) was withheld. What bounds that is what bounds every row: the heads' extensions, the witnesses' stamps, and the next entry naming the head its device saw (§6.5). `placedIn` throws, instead of refusing, when the body of the opening, or of a take, reads but has no `actor`. No conformance case holds one.

## 7. Evidence

A row whose state is made by signatures carries evidence. A seat that signed the row, or the owner, asks for it by a signed read of that one row (`evidenceRequest`). Everyone else reads the state in plain words, with no tick. The device checks the evidence, and only then shows the row as signed.

```
{
  "v":       "seat-evidence/2",
  "row":     { "view", "id", "object", "state" },
  "madeBy":  [ act names ]                 (not read: the device's own manifest says what makes the state),
  "entries": [ a placed entry for each act that made the state ],
  "seats":   { seat id: { "take": a placed entry, "grant": a placed entry or null, "passkeys"?: [ placed entries ] } },
  "opening": a placed entry, the ledger's first row,
  "within":  { "treeSize", "rootHash" }, the head every entry is placed under,
  "limit":   what evidence cannot show, in words
}

a placed entry: { "entry": a DSSE envelope, "at": { "stepIndex", "claimedAt", "previousHash", "signature", "path" } }
```

Each part of the evidence is signed and checked alone. The document itself is not signed, and is kept by nobody. For a seat that signed with a later passkey, `passkeys` carries each link and the take on it, in order, from the seat's first passkey to the one that signed.

**`checkEvidence(ev, shown, madeBy, ctx, held, declared = {})`.** `shown` is the row as the device shows it, `{ view, id, object, state, fields }`. `madeBy` is the acts that the device's own manifest says make that state (an object's `madeBy`, [module-manifest.md](module-manifest.md) §1.3). `ctx` is `{ establishment, orgDid, origin, rpId, hostKey }`. `held` is the largest head the device holds, or null. `declared` is `{ madeAt?: { act name: time field }, ruleFields?: [ field ] }`, also from the device's own manifests. The checks run in order, and the first fault gives `{ checked: false, why }`:

1. `ev.v` is `"seat-evidence/1"`: not checked.
2. `ev` is an object with `v` `"seat-evidence/2"`, an object `row`, an array `entries`, objects `seats` and `opening`, and a `within` of exactly `{ treeSize, rootHash }` (two members: a safe integer of at least 1, and a HEX64 hash).
3. `row.id`, `row.object` and `row.view` are `shown`'s.
4. `row.state` is `shown.state`.
5. `madeBy` is not empty.
6. `entries` has as many entries as `madeBy` has acts.
7. `held` is not null, and `within` is `held` (the same size and root).

**Placed.** A placed entry `p` is in the ledger the device holds when `p.entry` and `p.at` are objects; `stepIndex` is a safe integer with `0 ≤ stepIndex < held.treeSize`; `claimedAt` matches ISO_INSTANT; `previousHash` is HEX64; `signature` is a string; and `rowInHead(rowHashOf(entry, { sessionId: "ledger:" + ctx.establishment, stepIndex, hostKey: ctx.hostKey, claimedAt, previousHash, signature }), stepIndex, held, path)` holds. Every entry envelope checked below must carry DSSE `payloadType` `"application/vnd.kash.ledger-entry+json"` and a canonical body whose `v` is `"ledger-entry/2"` or `"ledger-entry/1"`.

8. **The opening** is placed, at `stepIndex` 0. Its body reads, with `actor` `{ kind: "host", key: ctx.hostKey }` and with the ledger's `establishment` and `principal`, and it is signed by the host's key.
9. **Each entry**, in order:
   1. It is placed. Its body reads, with the ledger's `establishment` and `principal`.
   2. Its act's name is in `madeBy`, and no earlier entry had it.
   3. Its `objects` include `{ kind: shown.object, id: shown.id }`.
   4. Its actor is a seat (a helper's signature never makes a row green), and it is signed by the device key the actor names.
   5. Its `ceremony.signIn` reads: `readStatement` for `seat-sign-in/2`, `readChallenge` for sign-in, and an object `assertion`. The statement's `carrier` is the actor's device, the statement's and the challenge's `origin` are `ctx.origin`, the challenge's `establishment` is the ledger's, and `partHashOf(challenge.part, challenge)` is in its `parts`. The challenge's code and times are not checked: no device can check them.
   6. The seat's take, `seats[seat].take`, is placed. Its body reads with this ledger's `establishment` and `principal`, its actor is a seat with this seat id, and it is signed by the device key it names. Its `data.passkey` has the actor's `key` as its `did`, a string `credentialId` and `cose`, and `alg` `"ES256"` or `"EdDSA"`. Its `did` and `alg` are the key's own: `passkeyOfCose(credentialId, cose)` reads the key and must give the same `did` and `alg`, as `rememberSignIn` does (§5.7), or the take is not placed; and the take's own `ceremony.signIn` must vouch for its device key under that passkey at this address (as in steps 5 and 10, asking the same of a take as `rememberSignIn`). This holds for every take evidence reads, the chain's too. Before 2026-12-07 the take's word for them was taken, so one passkey could stand behind two seats under two names (the founder's ruling). That passkey is the chain's first: put by nobody, answering as this seat, and working from the take's `claimedAt`. **The seat's take is the take that takes a seat, which names a role:** its `data.role` is a string, as §11.4 builds it. A take on a link names none (§5.2), so the take on a link or on a recovery's claim is never shown in its place: it would turn a passkey put in the seat's place into the seat's own, unmarked and unwaited (2026-12-10, H1).
   7. `passkeys` holds pairs: each link, then the take on it. Both are placed, both bodies read, and both are in this establishment. The chain must run in ledger order: from the seat's first take through each link and take pair, `stepIndex` must strictly increase (`take.stepIndex < link_0.stepIndex < take_0.stepIndex < link_1.stepIndex < …`) and `claimedAt` must never decrease (`take.claimedAt ≤ link_0.claimedAt ≤ take_0.claimedAt ≤ …`).
      - A link a seat signed names this seat (`data.seat`), an `invitation` object, and optionally `replaces` (`null` or a passkey DID string), and is signed by its device key. When this seat made it, it must have been made under the chain's current (latest) passkey (`chain[chain.length - 1]`), never a replaced passkey, at a `claimedAt` not before that passkey's working time, and the link's `ceremony.signIn` must vouch for its device key under that passkey (as in steps 5 and 10): the new passkey takes that one's mark and whom it answers as, works from the later of the take's `claimedAt` and that passkey's working time, and replaces `replaces` when given as a string. When another seat made it, that seat must also be shown in `seats` (with its placed take and any passkey chain, resolved only up to the link's `stepIndex`, so lawful mutual recovery passes while any cycle still fails), the link must appear strictly after that passkey's take (`link.stepIndex > under.takenAtStep`), must be made under a passkey that seat holds whose wait is over and that has not been replaced by a later working passkey at the link's `claimedAt`, and the link's `ceremony.signIn` must vouch for its device key under that passkey: the new passkey is put, answers as whom that passkey answers as, works from the take's `claimedAt` plus 72 hours (`PUT_WAIT_MS`), and replaces `replaces` when given as a string or every earlier passkey when `replaces` is `null` or absent.
      - A link the host signed (the owner's recovery) has the host's key as its actor and a `data.claim` object, and is signed by the host's key. The new passkey is put, answers as this seat, works from the link's `claimedAt` plus 72 hours, and replaces every passkey taken before that working time.
      - Any other link is not checked.
      - The take on the link: it has no `data.role`; the link's id (`invitation.id`, or `claim.id`) is a string equal to the take's `data.invitation`; its actor is a seat with this seat id; its `claimedAt` is not before the link's; its passkey reads as in step 6, under its own actor's `key`; and that passkey is not already in the chain.
   8. The chain's last passkey's `did` is the entry's actor `key`, and the entry's `stepIndex` is strictly greater than that passkey's take's `stepIndex`.
   9. The entry's `claimedAt` is not before that passkey's working time.
   10. `checkAssertion(signIn.assertion, that passkey, passkeyChallengeFor(statement), { origin: ctx.origin, rpId: ctx.rpId })` passes.
   11. When the entry cites a mandate: `seats[seat].grant` is placed; its body's actor is a seat; its `data.mandate` is present; it is signed by its device key; `mandateHashOf(data.mandate)` is the citation's `hash`; the mandate's `delegate.key` is one of the chain's passkeys; and its `delegate.kind` is `"seat"`. A grant is known by what it carries, never by its act's name. The mandate's dates, scope, principal and id are not checked.
   12. When `declared.madeAt` names a time field for this act, and `shown.fields` has it, it equals the entry's `claimedAt`.
   13. For each field in `declared.ruleFields` that `shown.fields` has and is not null, when the entry's `rule` is not null: the field is an object whose `id` and `hash` are the entry's `rule`'s.
   14. For each member of the entry's `data` that `shown.fields` has, when its value is a string, a number or a boolean: the shown value equals it. A shown value that is an object with a string `seat` is read as that seat, or else, with a string `id`, as that id.
   15. The signature counts: whom its passkey answers as joins the signers, and a put passkey adds one to `put`.
10. Checked: `{ checked: true, signatures: the number of entries, signers: the number of different seats answering, put }`.

**What a row shows** (`evidenceSays(verdict)`). Not checked: `null`, and the state stays in words. Fewer than two signatures: `"one-key"`, said in words, with no tick. As many seats as signatures: `"every-signature"`, the only verdict shown green. Fewer seats than signatures: `"one-seat"`, in words, because two signatures from one seat are not two. A put signature is said beside whichever is shown.

Each of these was checked against the package, and §11 holds a case for each:

| Evidence | Verdict | Says |
|---|---|---|
| two seats, one signing under a mandate the other granted | checked: 2 signatures, 2 signers, 0 put | `every-signature` |
| one seat signing both acts | checked: 2, 1, 0 | `one-seat` |
| one act, signed by one seat | checked: 1, 1, 0 | `one-key` |
| an entry signed by another key than the device it names | not checked | null |
| for another row (`row.id` not the shown row's), or an entry about another row | not checked | null |
| placed under another head than the one held, or a path from another head | not checked | null |
| an entry naming the seat's first passkey, signed by another passkey | not checked | null |
| an entry naming a passkey the seat is not shown taking | not checked | null |
| a take whose `did` or `alg` is not its COSE key's own | not checked | null |
| the take on a link, shown as the seat's first take (a put or a recovered passkey passed off as the seat's own) | not checked | null |
| a first take that names no role, or a later take that names one | not checked | null |
| a passkey another seat put in place, signing before its wait | not checked | null |
| the same, after its wait | checked: 1, 1, 1 | `one-key` |
| the same, beside the putting seat's own signature | checked: 2, 1, 1 | `one-seat` |
| the first form, `seat-evidence/1` | not checked | null |

What evidence cannot show is in its `limit`, the package's `EVIDENCE_LIMIT`:

> Each signature is checked here, by the key that made it, back to the seat it was taken with, each passkey it took since, and the mandate it was granted, and each is a row of the ledger this device holds its host to. A passkey another seat put in a seat's place counts as that seat's, and signs only after its wait; one the owner's recovery put in place, which the host signs itself, counts as the owner's after its wait. Either is marked for good. What evidence cannot show is that nothing ended the seat or its mandate, or halted or replaced a passkey, before or after the signature: a host chooses the rows it shows, and can hide a row that would show it; and the device checks placement and signatures, never admission, so a row the ledger refused — a take, a link, a grant or a signature — may be shown as if admitted, passing only if the host wrote it into the ledger, where it is for good, for anyone checking it to refuse. Leaving rows out never changes whom a row the ledger admitted is answered by. The chain ends at the ledger's opening, signed by its host's key on the organisation's mandate: the organisation's own key is not in the ledger.

**What a host that chooses the rows can and cannot do** (2026-12-10, H2 and H3). A device checks the chain it is shown, from the passkey that signed back to the seat's take. Each step of that chain is fixed by signed content: a take names its link, a link names the key it was made under, and the seat's take names a role. So the host chooses nothing in the middle of the chain, and what it leaves out never changes whom a row the ledger admitted is answered by. What it can leave out is a row that is **not** on that chain: a replacement, a halt, or the end of a seat or a mandate. Then a signature that the ledger's own rules refuse (one by a passkey that had been replaced, for example) is checked here, when the replacing pair is shown the same signature is refused (§11, `self-link-under-replaced-passkey`), and when it is left out it is not. That signature is a row of the ledger the host signed the head of and must hold for good, and anyone checking the export refuses it. A device that must see it earlier needs a head that commits to each seat's rows; this format has none, and a conformance case does not ask a device to find what it was never shown. A passkey put in a seat's place by another **names the one it replaces**, as the ledger's rule does (`replaces` names a passkey, or every earlier one for a recovery): a passkey made under the one it names, in its wait, halts it in the ledger and is not reached by it, so the chain of that passkey does not contain the put and the device asks nothing of it.

`checkEvidence` throws, instead of answering not checked, when a placed entry's body lacks `act`, `actor` or `objects`, and when a sign-in's `assertion.signature` is not base64url (§4.7). It also throws where the runtime cannot run the algorithm of a signature it asks (`ALG_UNAVAILABLE`), or has no memory for a step (§0): the row then stays in words, and nothing says that its evidence does not check. No conformance case holds one.

## 8. The day

A `day` is signed as the moment it ends where the business is: the last millisecond before the next midnight in the zone in force. Every zone in use is a whole number of quarter hours from UTC, within fourteen hours either way, so that moment is always the last millisecond of a minute 14, 29, 44 or 59, in UTC. That shape is all a ledger checks on replay (`isDayEnd`). It never asks a time-zone database, whose rules change, so a ledger replays the same anywhere. Whether a day ends in the zone in force is asked only by the host that admits it.

Zones are IANA names, read through the runtime's `Intl` (`zoneKnown`). A zone's history is a list of settings `{ zone, from }`, in the order they were set. Before any, the zone is UTC.

- `isDay(day)`: `day` matches `^(\d{4})-(\d{2})-(\d{2})$`, and `Date.UTC` of it, written back, is the same string (so 2027-02-29 is not a day).
- `dayOf(instant, zone)`: the calendar day there, as `YYYY-MM-DD`, from `Intl.DateTimeFormat("en-US", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit", hourCycle: "h23" })`.
- `dayEndsAt(day, zone)`: a string that is not a day is refused with `DAY_SHAPE`. From `t0`, the UTC midnight that starts `day`, it searches between `t0 + 9 h` (never past the day there) and `t0 + 37 h` (always past it), halving, for the last millisecond whose `dayOf` is not after `day`, and writes it as an instant.
- `dayStartsAt(day, zone)`: the millisecond after the day before ends. `dayNoonAt(day, zone)`: twelve hours after that.
- `isDayEnd(v)`: `v` matches ISO_INSTANT; `Date.parse` reads it, and it is written back the same; and its UTC milliseconds are 999, its seconds 59, and its minutes 14, 29, 44 or 59.
- `endsADayIn(v, zone)`: `isDayEnd(v)`, and `dayEndsAt(dayOf(v, zone), zone) === v`. This is the host's check when it admits a day.
- `zoneAt(zones, at)`: the zone of the last setting whose `from` is not after `at`, or UTC when there is none. `zoneNow(zones)`: the last setting's zone, or UTC.
- `readDay(v, zones)`: the day a signed `day` names. It tries each zone of the history, the latest set first, then UTC, skipping repeats and zones the runtime does not know, and gives `dayOf(v, zone)` for the first in which `endsADayIn(v, zone)`. A day that ends a day in none of them (its zone's rules have changed since) is read in `zoneNow(zones)`, or in UTC when that zone is not known. So a later change of zone never moves a day already signed.

Before the year 1000, `dayOf` writes a year of fewer than four digits, and `dayEndsAt`'s comparison of strings goes wrong (for `0100-01-01` it gives `0100-01-01T09:00:00.000Z`). Such days are outside this format, and no case holds one.

## 9. Refusals

Each code that the device's own checks raise has its words, so that a page can say it in its person's language with no manifest and no host between (`SEAT_REFUSALS`, `SEAT_REFUSAL_WORDS`, `seatRefusalWords(code, lang)`, in the languages `en`, `ur` and `ur-Latn`). A code a part raises is declared, with its words, by the manifest its publisher signs (its `refusals`, [module-manifest.md](module-manifest.md) §1.8): a page looks in the manifests in force first, then here. The Urdu and the Roman Urdu words are drafts.

| Code | Raised by | Key |
|---|---|---|
| `CHALLENGE_NOT_FOR_PART` | the device's challenge checks, and `signInWith` (§2) | `refusal.passkey-elsewhere` |
| `CHALLENGE_SHAPE` | the device's challenge checks, and `signInWith` (§2) | `refusal.sign-in-again` |
| `DAY_SHAPE` | `dayEndsAt`, `dayStartsAt`, `dayNoonAt`, and a mandate until a day (§8, §5.2) | `refusal.day` |
| `HEAD_NOT_HELD` | `placedIn`, for a head the device does not hold (§6.7) | `refusal.head-first` |
| `HEAD_NOT_THIS_LEDGERS` | `readHead`, `see`, `admitted`, `placedIn`, a take (§6) | `refusal.ledger-not-as-seen` |
| `LEDGER_CHANGED` | `see`, `admitted` (§6.5) | `refusal.ledger-not-as-seen` |
| `LEDGER_SHORTER` | `see` (§6.5) | `refusal.ledger-not-as-seen` |
| `PASSKEY_ALG_REFUSED` | `checkRegistration`, `passkeyOfCose` (§4) | `refusal.passkey-kind` |
| `PASSKEY_CHALLENGE` | `checkRegistration`, `checkAssertion` (§4) | `refusal.passkey-elsewhere` |
| `PASSKEY_CREDENTIAL` | `checkRegistration`, `checkAssertion` (§4) | `refusal.passkey-kind` |
| `PASSKEY_KEY` | `checkRegistration` (§4.6) | `refusal.passkey-kind` |
| `PASSKEY_MISSING` | the device, when no passkey answered (§5.2) | `refusal.passkey-missing` |
| `PASSKEY_NOT_VERIFIED` | `checkRegistration`, `checkAssertion` (§4) | `refusal.not-signed` |
| `PASSKEY_NO_CREDENTIAL` | `checkRegistration`, `passkeyOfRegistration` (§4) | `refusal.passkey-kind` |
| `PASSKEY_ORIGIN` | `checkRegistration`, `checkAssertion` (§4) | `refusal.passkey-elsewhere` |
| `PASSKEY_OTHER` | `signIn` and `takeSeatWith`, when another passkey answered (§5.2) | `refusal.passkey-other` |
| `PASSKEY_RP` | `checkRegistration`, `checkAssertion` (§4) | `refusal.passkey-elsewhere` |
| `PASSKEY_SIGNATURE` | `checkAssertion` (§4.7) | `refusal.not-signed` |
| `PASSKEY_UNREADABLE` | `checkRegistration`, `checkAssertion`, `passkeyOfCose` (§4) | `refusal.passkey-kind` |
| `PASSKEY_WRONG_CEREMONY` | `checkRegistration`, `checkAssertion` (§4) | `refusal.passkey-elsewhere` |
| `ROW_NOT_WHAT_WAS_SIGNED` | `admitted`, `placedIn` (§6.5, §6.7) | `refusal.ledger-not-as-seen` |
| `SIGN_IN_NOT_FRESH` | `passkeyLink` (§5.2) | `refusal.sign-in-again` |
| `SIGN_IN_SEAT` | `rememberSignIn` (§5.7) | `refusal.passkey-other` |
| `STATEMENT_NOT_THIS_DEVICE` | `signInWith`, for a statement naming another device key or address (§2) | `refusal.sign-in-again` |
| `STATEMENT_SHAPE` | `signInWith`, for a statement that is not a sign-in's (§2) | `refusal.sign-in-again` |

| Key | English words |
|---|---|
| `refusal.passkey-elsewhere` | This passkey was asked for somewhere other than this business's own address. Open the business's address and use the passkey made there. |
| `refusal.passkey-kind` | This passkey is of a kind this system cannot check. Make a new one on this device, or use another device. |
| `refusal.passkey-missing` | The passkey gave nothing back: the request was cancelled or ran out of time. Try again. |
| `refusal.passkey-other` | Another passkey answered than this seat's. Use the passkey this seat was made with. |
| `refusal.not-signed` | The passkey's signature does not check, so nothing was recorded. Try again. |
| `refusal.sign-in-again` | Your sign-in is over, or too old for this. Sign in again with your passkey. |
| `refusal.ledger-not-as-seen` | This business's ledger is not what this device saw before: something in it is missing or changed. Keep this device's copy and tell the owner. A stop is still taken. |
| `refusal.day` | That is not a day, as 2027-02-28. |
| `refusal.head-first` | This screen fell out of step with the ledger. Try again. |

`refusalCodeOf(e)` reads a refusal's code: an error's `code` member when it matches `^[A-Z][A-Z0-9_]{2,63}$`, else the code that begins its message (`CODE: …`), else null. `seatRefusalWords` gives null for a code that is not an own member of `SEAT_REFUSALS`. `ALG_UNAVAILABLE` is not one: it refuses nothing, so a page has words of its own for it.

## 10. A worked example

Every value below was printed by the package's own source, and worked again by a second script that uses only Node's built-ins and none of this repository's code. Keys come from public labels: an Ed25519 seed, or a P-256 scalar, is `SHA-256(UTF-8(label))`. No private key, seed or scalar is printed here. The host's secret for challenge codes is the SHA-256 of a label too.

### 10.1 Keys and place

| Role | Label | Key | Name |
|---|---|---|---|
| host | `seat@2 worked example host` | Ed25519 | `did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT` |
| organisation | `seat@2 worked example organisation` | Ed25519 | `did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD` |
| device | `seat@2 worked example device` | P-256 | `did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV` |
| passkey | `seat@2 worked example passkey` | Ed25519 (COSE EdDSA) | `did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR` |
| a second passkey | `seat@2 worked example passkey es256` | P-256 (COSE ES256) | `did:kash:DnaexjQo6otPxwSgb6zCoxubCmccL4d8QhwV8GhBbTYpEWrv` |

- The device's public key, uncompressed: `0444a75470afc694c09fa35ed9213a1a66bf798f62ed3bbc38f6f619e0ff42fcd6d542d94b689b2b6a122449b325440a210e9ef49d85c45f5c8cf971709a25c741`.
- The passkey's public key: `1582f989c704e9aa2d88966d68b4488cc8cf02f1088a9fb4d6c1c632fa13c800`. Its COSE key, 42 bytes: `a40101032720062158201582f989c704e9aa2d88966d68b4488cc8cf02f1088a9fb4d6c1c632fa13c800`, in base64url `pAEBAycgBiFYIBWC-YnHBOmqLYiWbWi0SIzIzwLxCIqftNbBxjL6E8gA`. Its credential id is the first 16 bytes of `SHA-256(UTF-8("seat@2 worked example credential"))`: `Yty4NvCNVZNXJQRNHP90yA`.
- The second passkey's public key: `04dfedf86ccc691db998f6cdbf98ebb4d6bd50e60b1199fee843d4f7b771b0163b510ee626749d2a90cc6657b38724f40824bfaeeb02d8f99e609dc69c3841d55f`. Its COSE key, 77 bytes: `a5010203262001215820dfedf86ccc691db998f6cdbf98ebb4d6bd50e60b1199fee843d4f7b771b0163b225820510ee626749d2a90cc6657b38724f40824bfaeeb02d8f99e609dc69c3841d55f`. `passkeyOfCose` reads it as `ES256`, named `did:kash:DnaexjQo6otPxwSgb6zCoxubCmccL4d8QhwV8GhBbTYpEWrv`.
- The place: origin `https://acme.example`, rpId `acme.example`, establishment `est_0123456789abcdef01234567`. `SHA-256(UTF-8("acme.example"))` is `54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a`.
- The host's secret is `SHA-256(UTF-8("seat@2 worked example host secret"))`, and the other part's is `SHA-256(UTF-8("seat@2 worked example other part secret"))`.
- The nonces are the base64url of `SHA-256(UTF-8("seat@2 worked example nonce A"))`, and likewise with `B` and, for the registration, `R`.

### 10.2 Two parts' challenges

The ledger's own part (`P` is the origin) gives challenge A:

```json
{
  "v": "challenge/2",
  "purpose": "sign-in",
  "part": "https://acme.example",
  "establishment": "est_0123456789abcdef01234567",
  "origin": "https://acme.example",
  "nonce": "NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y",
  "issuedAt": "2027-02-28T09:00:00.000Z",
  "until": "2027-02-28T09:05:00.000Z",
  "code": "idnCmZ6cQFJgViE47Puz80lQxFFAnrg95Lke9D5QVro"
}
```

Its code is the base64url of HMAC-SHA256 under the host's secret, over the UTF-8 of:

```
{"establishment":"est_0123456789abcdef01234567","issuedAt":"2027-02-28T09:00:00.000Z","nonce":"NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y","origin":"https://acme.example","part":"https://acme.example","purpose":"sign-in","until":"2027-02-28T09:05:00.000Z","v":"challenge/2"}
```

Another part, asked at `https://sign.other.example`, gives challenge B, made with its own secret, for its own establishment. Its `origin` is this page's address, so `namesItsPart` accepts it:

```json
{
  "v": "challenge/2",
  "purpose": "sign-in",
  "part": "https://sign.other.example",
  "establishment": "est_fedcba9876543210fedcba98",
  "origin": "https://acme.example",
  "nonce": "8cK_iuvVv2n-kFRbeTpON7HLU6XnT8Xll8BaR-Y6yu0",
  "issuedAt": "2027-02-28T09:00:01.000Z",
  "until": "2027-02-28T09:05:01.000Z",
  "code": "idQFzOqa5EKtm_9PjzaZjb28zRzN_pZU4K5xpMVLoHs"
}
```

### 10.3 The statement

Part A's hash is `TH("kash-seat-part-v1\n", …)` over these canonical bytes:

```
{"challenge":{"code":"idnCmZ6cQFJgViE47Puz80lQxFFAnrg95Lke9D5QVro","establishment":"est_0123456789abcdef01234567","issuedAt":"2027-02-28T09:00:00.000Z","nonce":"NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y","origin":"https://acme.example","part":"https://acme.example","purpose":"sign-in","until":"2027-02-28T09:05:00.000Z","v":"challenge/2"},"part":"https://acme.example"}
```

which gives `2552e1ec2a52f1a97104bf2c03fc91b4765fe845552c38d0d8f50e4ab9043d8c`. Part B's, over its own `{ part, challenge }`, is `7e50450baf028205bcbfec6e1e75a56a90586ed36d75127f0a09e9e04e5e260c`.

The device's statement, canonical:

```
{"carrier":"did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV","origin":"https://acme.example","parts":["2552e1ec2a52f1a97104bf2c03fc91b4765fe845552c38d0d8f50e4ab9043d8c","7e50450baf028205bcbfec6e1e75a56a90586ed36d75127f0a09e9e04e5e260c"],"v":"seat-sign-in/2"}
```

Its passkey challenge, `base64url(TH("kash-seat-statement-v1\n", statement))`, is `u1LC7PArSZCQ6TIePjcK03J0nKskCwXVnIW-uJi81Lw`.

### 10.4 The passkey's signature (EdDSA)

- `authenticatorData`: the rpIdHash, flags `05` (UP and UV), and signCount `00000001`: `54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a0500000001`, in base64url `VGZ8x75iZfakzf4lucidUq6ngXxOVwy2eP7sV8I_SmoFAAAAAQ`.
- `clientDataJSON`, its exact bytes:

```
{"type":"webauthn.get","challenge":"u1LC7PArSZCQ6TIePjcK03J0nKskCwXVnIW-uJi81Lw","origin":"https://acme.example","crossOrigin":false}
```

- The signed message, `authenticatorData ‖ SHA-256(clientDataJSON)`: `54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a05000000011c894db066fbda602776b315f9f08ce7c26e8bb3554c84353d6b860d16a5268a`.
- The signature, Ed25519, in base64url: `83LIPVQ7r17JHSElTjur20wBTRGYY_QRhwxhy1YYcDCfK2O26LXIbEyuaYTg2Gs0Uen58hGPB7X2cQvPQ9q0AA`. The credential id is `Yty4NvCNVZNXJQRNHP90yA`.
- `checkAssertion(assertion, passkey, u1LC7PArSZCQ6TIePjcK03J0nKskCwXVnIW-uJi81Lw, place)` gives `{"ok": true}`.

### 10.5 The registration

The registration's challenge, from the same host and secret:

```json
{
  "v": "challenge/2",
  "purpose": "register",
  "part": "https://acme.example",
  "establishment": "est_0123456789abcdef01234567",
  "origin": "https://acme.example",
  "nonce": "G7cW_dzYyhCqa2gVzVOJEnPUvg61zHxwapTn19zvNIw",
  "issuedAt": "2027-02-28T09:00:00.000Z",
  "until": "2027-02-28T09:05:00.000Z",
  "invitation": "inv_00000000000000000000b001",
  "code": "rI9J_AjC2QuKPP9GKib9AL-Q6ypst4kDtQ0by6NxZp4"
}
```

The registration statement is `{"v":"seat-register/2","carrier":"did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV","origin":"https://acme.example","parts":["8e23461d9cc46a950ff1642691075531d4727bd79df0088cc6b6480c3fafbed7"]}` (shown in creation order; its canonical form sorts the keys). Its one part hash is `8e23461d9cc46a950ff1642691075531d4727bd79df0088cc6b6480c3fafbed7`, and its passkey challenge is `VRT8LqXCMywydwtdrCWwAHlbCmz7ZplslEtCbo9s-RA`.

- `authenticatorData`: the rpIdHash, flags `45` (UP, UV and AT), signCount `00000000`, an AAGUID of 16 zero bytes, the credential id's length `0010`, the credential id, and the COSE key: `54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a450000000000000000000000000000000000000000001062dcb836f08d55935725044d1cff74c8a40101032720062158201582f989c704e9aa2d88966d68b4488cc8cf02f1088a9fb4d6c1c632fa13c800`.
- `clientDataJSON`: `{"type":"webauthn.create","challenge":"VRT8LqXCMywydwtdrCWwAHlbCmz7ZplslEtCbo9s-RA","origin":"https://acme.example","crossOrigin":false}`.
- `checkRegistration` gives the passkey `{"credentialId":"Yty4NvCNVZNXJQRNHP90yA","alg":"EdDSA","cose":"pAEBAycgBiFYIBWC-YnHBOmqLYiWbWi0SIzIzwLxCIqftNbBxjL6E8gA","did":"did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR"}`.

### 10.6 Three rows, their tree and a head

The host signs three entries of its own (Ed25519, so their envelopes are reproducible) into the chain `ledger:est_0123456789abcdef01234567`. Each envelope's `payload` is the standard base64 of the body shown.

**Row 0.**

- Body: `{"act":{"name":"example.open","version":1},"actor":{"key":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","kind":"host"},"establishment":"est_0123456789abcdef01234567","mandate":null,"objects":[],"principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","rule":null,"v":"ledger-entry/2"}`
- DSSE signature, `keyid` `did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT`: `0KaG1FjXXHUK/gfpKIiXdDE4f8LDytur3XmfL7bzBiKxKIYn9/qaIYQtZseNA/VoDegA9Mn0RaQ41ihycp+qCA==`
- Entry id: `f6dd08e47b3ed1deff7a913d88023dffacf5bc79bf5e8c6970ef19984843c510`
- `claimedAt` `2027-02-28T08:00:00.000Z`; previous hash `0000000000000000000000000000000000000000000000000000000000000000`
- The host's signature on the row (only hashed): `ed25519:8c21e071c4f6c9c521d1dac9d05b4b7e288669d8ba25440eeaf31afdbe922af2423156467150e2369413c2d917b5b41db539d6a92a2d723d3ef13516b324d001`
- Row hash: `7f87c3a726a3fc7f2abe0c2b8c677cb4a6e5d7b224e38f17d78beb13375ba1c1`; leaf: `45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd`

**Row 1.**

- Body: `{"act":{"name":"example.note","version":1},"actor":{"key":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","kind":"host"},"after":{"rootHash":"45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd","treeSize":1},"establishment":"est_0123456789abcdef01234567","mandate":null,"objects":[{"id":"obj_1","kind":"example"}],"principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","rule":null,"text":"first","v":"ledger-entry/2"}`
- DSSE signature, `keyid` `did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT`: `yaqKVxPAuWAbCVwePXGMsVhiMXeyqE/k3r8Zdn+lwBmoeQbSO6amBZBL/CEB8BW0lmkngp3Oey02TUCTBdc+Dg==`
- Entry id: `b56f41884b906b1b9c8dcfba0ee253705157afdd0a471b0a91bdf4c9b32c236d`
- `claimedAt` `2027-02-28T08:10:00.000Z`; previous hash `7f87c3a726a3fc7f2abe0c2b8c677cb4a6e5d7b224e38f17d78beb13375ba1c1`
- The host's signature on the row (only hashed): `ed25519:ce1419c02fee8fde189bec859cdf200d0ced4ff21b78af44b0f51e8ef4b77519c650258dd0aacb5037ef081daffd38df5d375a786b0dae80a6ff8f5ea8609e0c`
- Row hash: `15772961659e902490a5739b31b220240556c17036890ac947932645ec3277c4`; leaf: `0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9`

**Row 2.**

- Body: `{"act":{"name":"example.note","version":1},"actor":{"key":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","kind":"host"},"after":{"rootHash":"aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9","treeSize":2},"establishment":"est_0123456789abcdef01234567","mandate":null,"objects":[{"id":"obj_1","kind":"example"}],"principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","rule":null,"text":"second","v":"ledger-entry/2"}`
- DSSE signature, `keyid` `did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT`: `LdYBDqjQPcXJFcHigNso4CLqhWFJgP7aUF5/yUrHXGgAPoMgiF+eNZGVL4qH/6y5lc4nhHrR8k+OITwmU65KDw==`
- Entry id: `c389f25b2c7f9fef2644be202fd76ba4443818d287bd186b6296d8ae83a618c1`
- `claimedAt` `2027-02-28T08:20:00.000Z`; previous hash `15772961659e902490a5739b31b220240556c17036890ac947932645ec3277c4`
- The host's signature on the row (only hashed): `ed25519:ff381703ca93c5a124f0f80e0d26950adc244b2bf9a3c1ad9c7cd23322e8ef88d7326762bff08f04ebfa5d95bbbfe350911053e6f2f5a3ac212cbf8321df060c`
- Row hash: `aeab06f9c6c1a748888fa023727548c8152fa79d62abab40fc40e7b710263a82`; leaf: `296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7`

Row 0 as its hash reads it, canonical, before the previous hash is appended:

```
{"actorDid":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","payloadMutation":{"claimedAt":"2027-02-28T08:00:00.000Z","entry":{"payload":"eyJhY3QiOnsibmFtZSI6ImV4YW1wbGUub3BlbiIsInZlcnNpb24iOjF9LCJhY3RvciI6eyJrZXkiOiJkaWQ6a2FzaDpCZDdybVdRcG9LOFp3eFhNeFdQcmNWc3NVbko2SlJLWEpTVWZNY1UzWFJuVCIsImtpbmQiOiJob3N0In0sImVzdGFibGlzaG1lbnQiOiJlc3RfMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3IiwibWFuZGF0ZSI6bnVsbCwib2JqZWN0cyI6W10sInByaW5jaXBhbCI6ImRpZDprYXNoOjhLQkZNaG1wRGhxSFZESm1jS25XRlk1Vk1WcUpMM1NtSHp4U3hMMXZ0Sm1EIiwicnVsZSI6bnVsbCwidiI6ImxlZGdlci1lbnRyeS8yIn0=","payloadType":"application/vnd.kash.ledger-entry+json","signatures":[{"keyid":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","sig":"0KaG1FjXXHUK/gfpKIiXdDE4f8LDytur3XmfL7bzBiKxKIYn9/qaIYQtZseNA/VoDegA9Mn0RaQ41ihycp+qCA=="}]}},"sessionId":"ledger:est_0123456789abcdef01234567","signature":"ed25519:8c21e071c4f6c9c521d1dac9d05b4b7e288669d8ba25440eeaf31afdbe922af2423156467150e2369413c2d917b5b41db539d6a92a2d723d3ef13516b324d001","stepIndex":0}
```

| Size | Root |
|---|---|
| 1 | `45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd` |
| 2 | `aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9` |
| 3 | `acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18` |

In the head of 3 rows:

- the path of row 0 is `["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"]`;
- the path of row 1 is `["45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"]`;
- the path of row 2 is `["aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9"]`;
- the extension from 1 row to 2 is `["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9"]`, from 1 to 3 is `["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"]`, and from 2 to 3 is `["296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"]`.

`rowInHead` accepts row 1's hash at index 1 with its path (`true`), and `headExtends` accepts the extension from 1 to 3 (`true`).

The head of 3 rows, its payload canonical:

```
{"format":"kashscript-log-checkpoint/1","logId":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT/log/ledger","previous":{"rootHash":"aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9","treeSize":2},"rootHash":"acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18","timestampUnix":0,"treeSize":3}
```

- Its DSSE signature, `keyid` the host's key, in base64: `G8uva4r1GOizW01Es2EQNWAqcdcVD6zF1dNE868I2bVyqdf4axqs5fKOOq3LXLR9ADwhCMAWBcZxlPPq5e6JCQ==`.
- `readHead` gives `{"ok":true,"head":{"treeSize":3,"rootHash":"acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18"},"payloadSha256":"8417eed77ebd32473c9e993f52ca5968b709d7d97526807cd35c617ebaea06bf","signatureChecked":true}`.
- Its leaf in a witness batch, `LEAF("kash-ledger-head-v1\n", payloadSha256)`: `dc796181147d1736d31205a0ecb126c654863ef940980bf963c19e90085cd7d3`.

### 10.7 The seat's entry

Seat `seat_00000000000000000000a001` acts once, with the passkey of §10.1 and the sign-in of §10.3 and §10.4, naming the head of 3 rows. Its body, canonical (1616 bytes):

```
{"act":{"name":"example.act","version":1},"actor":{"device":"did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV","key":"did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR","kind":"seat","seat":"seat_00000000000000000000a001"},"after":{"rootHash":"acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18","treeSize":3},"ceremony":{"signIn":{"assertion":{"authenticatorData":"VGZ8x75iZfakzf4lucidUq6ngXxOVwy2eP7sV8I_SmoFAAAAAQ","clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoidTFMQzdQQXJTWkNRNlRJZVBqY0swM0owbktza0N3WFZuSVctdUppODFMdyIsIm9yaWdpbiI6Imh0dHBzOi8vYWNtZS5leGFtcGxlIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ","credentialId":"Yty4NvCNVZNXJQRNHP90yA","signature":"83LIPVQ7r17JHSElTjur20wBTRGYY_QRhwxhy1YYcDCfK2O26LXIbEyuaYTg2Gs0Uen58hGPB7X2cQvPQ9q0AA"},"challenge":{"code":"idnCmZ6cQFJgViE47Puz80lQxFFAnrg95Lke9D5QVro","establishment":"est_0123456789abcdef01234567","issuedAt":"2027-02-28T09:00:00.000Z","nonce":"NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y","origin":"https://acme.example","part":"https://acme.example","purpose":"sign-in","until":"2027-02-28T09:05:00.000Z","v":"challenge/2"},"statement":{"carrier":"did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV","origin":"https://acme.example","parts":["2552e1ec2a52f1a97104bf2c03fc91b4765fe845552c38d0d8f50e4ab9043d8c","7e50450baf028205bcbfec6e1e75a56a90586ed36d75127f0a09e9e04e5e260c"],"v":"seat-sign-in/2"}}},"establishment":"est_0123456789abcdef01234567","mandate":null,"objects":[{"id":"obj_1","kind":"example"}],"principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","rule":null,"v":"ledger-entry/2"}
```

Its id, the SHA-256 of those bytes, is `df19ff7e487bb2bcee95ce93860d636858e73c2a381318e8bd0437789ddbfb7e`. The device signs it with ECDSA, which takes a random nonce, so the envelope's signature is not repeated here; the id does not depend on it.

### 10.8 A work mandate

Canonical:

```
{"dates":{"from":"2027-02-28T09:00:00.000Z","until":"2028-02-29T09:00:00.000Z"},"delegate":{"key":"did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR","kind":"seat","role":"member"},"id":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD/mandate/m-00000000000000000000c001","principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","scope":{"acts":["example.act"]},"v":"work-mandate/1"}
```

Its hash, what an entry cites it by, is `5431b6e077fbd164da255956c9cfb3ae0c9c9cdac12a840ad06ab5679d9d936c`.

### 10.9 Days

| Zone | Day | `dayEndsAt` | `dayStartsAt` |
|---|---|---|---|
| `Asia/Kathmandu` | `2027-02-28` | `2027-02-28T18:14:59.999Z` | `2027-02-27T18:15:00.000Z` |
| `Asia/Kolkata` | `2027-02-28` | `2027-02-28T18:29:59.999Z` | `2027-02-27T18:30:00.000Z` |
| `Asia/Karachi` | `2027-02-28` | `2027-02-28T18:59:59.999Z` | `2027-02-27T19:00:00.000Z` |
| `Pacific/Chatham` | `2027-02-28` | `2027-02-28T10:14:59.999Z` | `2027-02-27T10:15:00.000Z` |
| `Pacific/Chatham` | `2027-07-15` | `2027-07-15T11:14:59.999Z` | `2027-07-14T11:15:00.000Z` |
| `America/St_Johns` | `2027-02-28` | `2027-03-01T03:29:59.999Z` | `2027-02-28T03:30:00.000Z` |
| `Europe/London` | `2027-03-28` | `2027-03-28T22:59:59.999Z` | `2027-03-28T00:00:00.000Z` |
| `Europe/London` | `2027-10-31` | `2027-10-31T23:59:59.999Z` | `2027-10-30T23:00:00.000Z` |
| `Pacific/Kiritimati` | `2027-02-28` | `2027-02-28T09:59:59.999Z` | `2027-02-27T10:00:00.000Z` |
| `Pacific/Pago_Pago` | `2027-02-28` | `2027-03-01T10:59:59.999Z` | `2027-02-28T11:00:00.000Z` |
| `UTC` | `2027-02-28` | `2027-02-28T23:59:59.999Z` | `2027-02-28T00:00:00.000Z` |

- `isDayEnd("2027-02-28T18:14:59.999Z")` is `true`.
- `isDayEnd("2027-02-28T18:14:59.998Z")` is `false`.
- `isDayEnd("2027-02-28T18:13:59.999Z")` is `false`.
- `endsADayIn("2027-02-28T18:14:59.999Z", "Asia/Kathmandu")` is `true`, and with `"Asia/Kolkata"` it is `false`.
- With the history `[{ zone: "Asia/Kathmandu", from: "2026-12-01T00:00:00.000Z" }, { zone: "Asia/Tokyo", from: "2027-01-15T00:00:00.000Z" }]`: `readDay("2027-02-28T18:14:59.999Z")` is `2027-02-28` (Tokyo, the latest, does not end a day then; Kathmandu does); `readDay("2027-02-28T23:59:59.999Z")` is `2027-02-28` (UTC); and `readDay("2027-02-28T20:00:00.000Z")`, which ends no day, is `2027-03-01`, read in Tokyo, the zone now.
- `zoneAt` over the same history gives `UTC` at `2026-11-30T00:00:00.000Z`, `Asia/Kathmandu` at `2027-01-01T00:00:00.000Z`, and `Asia/Tokyo` at `2027-02-28T00:00:00.000Z`.
- `dayEndsAt("2027-02-29", "UTC")` is refused with `DAY_SHAPE`.

### 10.10 The first form, and a user handle

`firstPasskeyChallengeFor({ v: "seat-sign-in/1", establishment: "est_0123456789abcdef01234567", seat: "seat_1", carrier: "did:kash:x", origin: "https://acme.example", nonce: "n", issuedAt: "2027-02-28T09:00:00.000Z", until: "2027-02-28T09:05:00.000Z", code: "c" })` is `keGCYxVAgERnUkL_tR2Kan_DJHsxbaWI_r7ruo3cfM0`: the bare SHA-256 of that statement's canonical bytes, in base64url.

The user handle `ZXN0XzAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Ny5BQUFBQUFBQUFBQUFBQUFB` is the base64url of `est_0123456789abcdef01234567.AAAAAAAAAAAAAAAA`, and `establishmentOfUserHandle` reads `est_0123456789abcdef01234567` from it.

## 11. Conformance cases

The cases are in `specs/tck/seat@2/`: `make-cases.mjs`, which writes them, and `cases.json`, which it writes. A runner reads `cases.json` and calls the package's functions as each kind below says.

### 11.1 The generator

- `make-cases.mjs` runs under Node 22 or later, with Node's built-ins alone (`node:crypto`, `node:fs`, `node:path`, `node:url`). It imports nothing of this repository's code: it is written from this text.
- `node make-cases.mjs` writes `cases.json` beside itself, as `JSON.stringify(document, null, 2)` and a line feed. It reads no clock and no random bytes, so it writes the same bytes on every run.
- **Keys come from public labels.** An Ed25519 seed is `SHA-256(UTF-8(label))`; its public key is the JWK `x` of `createPrivateKey` over the PKCS#8 bytes `302e020100300506032b657004220420` followed by the seed. A P-256 scalar `d` is `SHA-256(UTF-8(label))` read big-endian (a label whose `d` is 0 or not below n is not used); its public key is `createECDH("prime256v1").setPrivateKey(d).getPublicKey()`, 65 bytes. Labels are written `seat@2 tck <role>`.
- **No case holds a private key, a seed or a scalar.** A case holds public keys, names, signatures, and, for a host's challenge code only, `secretLabel`: the runner's HMAC key is `SHA-256(UTF-8(secretLabel))`, a test secret named in the open.
- **Signatures are reproducible.** Ed25519 is deterministic: `crypto.sign(null, message, privateKey)`. Node's ECDSA takes a random nonce, so the generator signs ES256 by hand, with BigInt:

  ```
  n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
  z = SHA-256(message), read big-endian
  k = (HMAC-SHA256(key: d as 32 bytes, message: SHA-256(message)), read big-endian, mod (n − 1)) + 1
  r = x(k·G) mod n         where k·G is createECDH("prime256v1").setPrivateKey(k as 32 bytes).getPublicKey(), x its bytes 1 to 32
  s = k⁻¹ · (z + r·d) mod n,  then n − s when s > (n − 1) / 2
  ```

  A DER signature is `30 L 02 Lr r 02 Ls s`, each integer big-endian and minimal: no leading `00` unless the next byte is `80` or more. The message is the PAE bytes for a DSSE signature, and `authenticatorData ‖ SHA-256(clientDataJSON)` for a passkey's.
- Under Bun 1.2.5, `createPublicKey(privateKey)` exports the wrong bytes for an Ed25519 key. Read the public key from the private key's JWK (`x`), as above, or run under Node.
- Every string that a row's hash covers is printable ASCII (§6.1). Every year is between 2000 and 2099. Every zone is an IANA name that Node's `Intl` knows.
- The worked example's values (§10) appear in the cases as they are, where a kind can hold them.

### 11.2 The file, and how a runner reads a case

```
{ "format": "seat@2", "cases": [ { "name", "kind", "input", "expect"?, "valid", "faults", "at"? }, … ] }
```

- `name` is unique, written `<kind>/<slug>`.
- `kind` is one of the kinds in §11.3. A runner fails a case of a kind it does not know.
- `input` is the kind's input.
- `expect` is the kind's output, compared by the equality of JSON values: objects member by member in any order, arrays in order. It is absent for a refusal, and for a kind with no output.
- `valid` is a boolean, whose meaning each kind states.
- `faults` is a list. For a refusal it holds exactly one code, as `refusalCodeOf` reads it from the error thrown, or as the `code` of the refusal returned; the codes are those of §9. It is empty when `valid` is true, and empty for the kinds whose refusals carry no code. It never holds words.
- `at` is an instant, the device's clock when an answer arrives. Only `admitted` reads it (the runner passes `Date.parse(at)` as `atMs`); every other kind leaves it out.

Byte fields are in their wire form: base64url in WebAuthn's fields, base64 in DSSE, hex where a kind says so. A runner that needs a device makes one with `SeatDeviceBase.make(stub, ledger)`, where the stub authenticator's `get` resolves `null` and its `create` throws `PASSKEY_MISSING`, and fills any member of `ledger` a case does not give with any string. A device that must have a given key (`sign-in-with`) is restored instead, `SeatDeviceBase.restore({ privateKey, publicKeyRaw }, stub, ledger)`, with the case's public key and the private half of any P-256 key: that kind signs nothing. A head case needs a runtime with Ed25519: where `readHead` gives `signatureChecked: false`, the case fails.

### 11.3 The kinds

**Vectors.** These have one right output.

| Kind | Input | The runner calls | `expect` | `valid` |
|---|---|---|---|---|
| `part-hash` | `{ part, challenge }` | `JCS({ part, challenge })`, `partHashOf(part, challenge)` | `{ canonical, hash }` | true |
| `statement-build` | `{ v, carrier, origin, asked: [ { part, challenge } ] }` | `statementOf(v, carrier, origin, asked)`; then `JCS` and `passkeyChallengeFor` of the statement | `{ statement, canonical, passkeyChallenge }` | false when `statementOf` throws (no entry, more than 8, two equal hashes); `faults` stays empty |
| `passkey-challenge` | `{ form: "second" or "first", statement }` | `passkeyChallengeFor` or `firstPasskeyChallengeFor` | `{ challenge }` | true |
| `challenge-code` | `{ secretLabel, form: "second", challenge }` or `{ secretLabel, form: "first", statement }` | second: `challengeCode(key, challenge without code)` and `challengeIsHosts(key, challenge)`; first: `firstStatementCodeIsHosts(key, statement)` | second: `{ code }`; first: none | the code check's result |
| `entry-id` | `{ envelope }` | `entryIdOf(envelope)`, `bodyOf(envelope)` | `{ id, body }`, `body` null when it does not read | `bodyOf` is not null |
| `mandate-hash` | `{ mandate }` | `JCS(mandate)`, `mandateHashOf(mandate)` | `{ canonical, hash }` | true |
| `row-hash` | `{ entry, establishment, stepIndex, hostKey, claimedAt, previousHash, signature }` | `JCS` of the row (§6.1); `rowHashOf(entry, { sessionId: ledgerChainOf(establishment), stepIndex, hostKey, claimedAt, previousHash, signature })` | `{ canonical, hash }` | `rowHashOf` is not null; when null, `expect` is absent |
| `row-leaf` | `{ rowHash }` | `rowLeafOf(rowHash)`, as hex | `{ leaf }` | true |
| `head-leaf` | `{ payloadSha256 }` | `headLeafOf(payloadSha256)`, as hex | `{ leaf }` | true |
| `tree` | `{ rowHashes, paths: [ { index, treeSize } ], extensions: [ { from, to } ] }` | a `LedgerTree`, grown with `(await t.grow(await rowLeafOf(h), 0)).commit()` for each hash in order; `t.headAt(k).rootHash` for each size k from 1; `t.path(index, treeSize)`; `t.extension(from, to)` | `{ roots, paths: [ { index, treeSize, path } ], extensions: [ { from, to, proof } ] }`, `roots[k − 1]` being the root of k rows | true |
| `head-payload` | `{ hostKey, rowHashes, treeSize }` | the tree as above; `headPayloadOf(t, hostKey, treeSize)`; its `JCS`; the hex SHA-256 of that text's UTF-8; `headLeafOf` of that hash | `{ payload, canonical, payloadSha256, headLeaf }` | true |
| `seat-key` | `{ credentialId, cose }` | `passkeyOfCose(credentialId, cose)` | `{ alg, did }` | the passkey reads; else `faults` holds its code |
| `device-key` | `{ publicKey }`, 65 bytes in hex | `didOfDeviceKey(bytes)` | `{ did }` | true |
| `user-handle` | `{ handle }` | `establishmentOfUserHandle(handle)` | `{ establishment }`, null for none | it is not null |
| `day-end` | `{ day, zone }` | `dayEndsAt(day, zone)`, `dayStartsAt(day, zone)` | `{ end, start }` | the day is a day; else `faults` is `["DAY_SHAPE"]` |
| `is-day-end` | `{ value }` | `isDayEnd(value)` | none | its result |
| `ends-a-day-in` | `{ value, zone }` | `endsADayIn(value, zone)` | none | its result |
| `read-day` | `{ value, zones: [ { zone, from } ] }` | `readDay(value, zones)` | `{ day }` | true |
| `zone-at` | `{ zones, instant }` | `zoneAt(zones, instant)` | `{ zone }` | true |
| `refusal` | `{ code }` | `SEAT_REFUSALS[code]` when it is an own member, else null; `seatRefusalWords(code, "en")` | `{ key, en }`, both null for a code that is not the device's | `key` is not null |
| `signed-by` | `{ envelope, key }` | `signedBy(envelope, key)` (§0) | none | its result; `faults` stays empty |

**Checks.** These accept or refuse.

| Kind | Input | The runner calls | `expect` when valid | `valid`, and `faults` |
|---|---|---|---|---|
| `challenge` | `{ ledger: { establishment, origin, part? }, purpose, challenge, others: [ { part, challenge } ] }` | the device's checks, §2 steps 1, 2 and 5, made with `readChallenge` and `namesItsPart`, `P` being `ledger.part` or else `ledger.origin`. A runner may run a sign-in case through `signIn(challenge, { others })` on a device with the stub: it then rejects with `PASSKEY_MISSING` exactly when the checks pass | none | the checks pass; else `faults` holds `CHALLENGE_SHAPE` or `CHALLENGE_NOT_FOR_PART` |
| `sign-in-read` | `{ statement, challenge, carrier, origin, establishment }` | a recorded sign-in, as evidence (§7, step 9.5) and `rememberSignIn` (§5.7, step 7) read it: `readStatement(statement, "seat-sign-in/2")`, `readChallenge(challenge, "sign-in")`, `statement.carrier === carrier`, `statement.origin === origin`, `challenge.origin === origin`, `challenge.establishment === establishment`, and `statement.parts` includes `partHashOf(challenge.part, challenge)` | none | all of these hold; `faults` stays empty |
| `sign-in-with` | `{ ledger: { establishment, origin, part? }, device: { publicKey }, touch: { statement, assertion }, challenge }`, `publicKey` 65 bytes in hex | a device whose key is `publicKey` (§11.2); `signInWith(touch, challenge)` | `{ signedIn }`: the sign-in it gives, which the device then holds | it resolves; else `faults` holds the code, and the device holds no sign-in |
| `registration` | `{ registration, challenge, origin, rpId }` | `checkRegistration(registration, challenge, { origin, rpId })` | `{ passkey }` | it gives `ok`; else `faults` holds its `code` |
| `assertion` | `{ assertion, passkey, challenge, origin, rpId }` | `checkAssertion(assertion, passkey, challenge, { origin, rpId })` | none | it gives `ok`; else `faults` holds its `code` |
| `head` | `{ envelope, hostKey }` | `readHead(envelope, hostKey)` | `{ head, payloadSha256 }` | it gives `ok`; else `faults` is `["HEAD_NOT_THIS_LEDGERS"]` |
| `consistency` | `{ earlier, later, proof }` | `headExtends(earlier, later, proof)` | none | its result; `faults` stays empty |
| `inclusion` | `{ rowHash, index, head, path }` | `rowInHead(rowHash, index, head, path)` | none | its result; `faults` stays empty |
| `see` | `{ ledger: { establishment, orgDid, origin, rpId, hostKey }, held: [ head envelopes ], seen: [ heads ], answer }` | a device with the stub; `rememberHeads(held)`; `see(seen, answer)` | `{ after, held, letGo }`: the device's `after`, and the lengths of `heldHeads` and `letGo` | it resolves; else `faults` holds the `LedgerNotAsSeen` code, whose `answered` is false |
| `admitted` | `{ ledger, held, entry, answer }`, with `at` | a device with the stub; `rememberHeads(held)`; `admitted(entry, answer, Date.parse(at))` | `{ clocksDiffer, after, held }`: its result's `clocksDiffer`, the device's `after`, and the length of `heldHeads` | it resolves; else `faults` holds the code, whose `answered` is true |
| `evidence` | `{ ctx: { establishment, orgDid, origin, rpId, hostKey }, held, shown, madeBy, declared?, evidence }` | `checkEvidence(evidence, shown, madeBy, ctx, held, declared ?? {})`, then `evidenceSays` | `{ checked: true, signatures, signers, put, says }`, or `{ checked: false, says: null }` when not checked | `checked`; `faults` stays empty, because a verdict that is not checked carries words and no code, and the words are not compared. `expect` is present for both |
| `placed` | `{ ledger: { establishment, orgDid, origin, rpId, hostKey }, held: [ head envelopes ], seat: { id, passkey } or null, answer }` | a device with the stub; `rememberHeads(held)`; `remember(seat)` when `seat` is not null; `placedIn(answer)` (§6.7) | `{ opening, zones, takes }`, each row as `{ stepIndex, body }` | it resolves; else `faults` holds the code: a `LedgerNotAsSeen`'s, whose `answered` is false, or `HEAD_NOT_HELD`, from a plain error |

Notes on the inputs:

- In `challenge` cases, `others` holds at most 7 entries and no two equal ones: those faults are `statement-build`'s. A sibling's challenge is the host's own, for the sibling establishment of §11.4.
- In `sign-in-with` cases, the assertion is the passkey's over the touch's statement as made, before any case changed it. It is not read (§2).
- In `placed` cases, every envelope in `held` is one that `readHead` accepts.
- In `see` cases, every envelope in `held` is one that `readHead` accepts (`rememberHeads` drops others without a word), and `seen` is the heads of `held`, in order.
- In `admitted` cases, the entry's signature is not checked, so the entry may be signed by the host's key, which is deterministic.
- The tree kinds take any 32-byte values as row hashes. The cases use `SHA-256(UTF-8("seat@2 tck row <i>"))` for the main ledger of 7 rows, and, for a fork, the same first 3 rows followed by `SHA-256(UTF-8("seat@2 tck fork <i>"))`.
- A host's signature on a row, in a case, is `ed25519:` followed by the hex of `SHA-512(UTF-8("seat@2 tck row signature <i>"))`: 128 characters that are plainly not a signature. The device never checks it.

### 11.4 Building evidence

A case's evidence is a small ledger of its own. What follows is the ledger of the case `evidence/two-seats`; the other evidence cases change it as their names say.

- Place: origin `https://acme.example`, rpId `acme.example`, establishment `est_0123456789abcdef01234567`. Host key: Ed25519, `seat@2 tck host`. Organisation: the name of the Ed25519 key `seat@2 tck organisation`. The host's secret: `seat@2 tck host secret`.
- Seat A: id `seat_000000000000000000000a01`, device key P-256 `seat@2 tck device a`, passkey EdDSA `seat@2 tck passkey a`, its credential id the first 16 bytes of `SHA-256(UTF-8("seat@2 tck credential a"))`. Seat B: the same with `b`, its passkey ES256, label `seat@2 tck passkey b`.
- A seat's sign-in: a `challenge/2` for sign-in, with `part` and `origin` the origin, the establishment, `nonce` the base64url of `SHA-256(UTF-8("seat@2 tck nonce <seat>"))`, `issuedAt`, `until` five minutes later, and the code; a statement `{ v: "seat-sign-in/2", carrier: the device key's name, origin, parts: [ partHashOf(origin, challenge) ] }`; and an assertion by the seat's passkey, its authenticator data `SHA-256(UTF-8(rpId)) ‖ 05 ‖ 00000001`, its client data the UTF-8 of `{"type":"webauthn.get","challenge":"<passkey challenge>","origin":"https://acme.example","crossOrigin":false}`. One sign-in serves all of a seat's entries.
- Rows, each claimed one minute after the one before, from `2027-03-01T08:00:00.000Z`. Every entry has `v` `"ledger-entry/2"`, the establishment, the organisation as `principal`, and `rule` null; each but the opening names `after`, the head of the rows before it:
  0. the opening: act `example.open`, version 1; actor `{ kind: "host", key: the host's key }`; `mandate` null; `objects` empty; signed by the host's key;
  1. seat A's take: act `example.take`; actor seat A; `mandate` null; `objects` empty; `data` `{ invitation: "inv_000000000000000000000a01", role: "owner", passkey: { credentialId, alg: "EdDSA", cose, did } }`; `ceremony` `{ signIn: A's sign-in }`; signed by A's device key;
  2. seat B's take, the same for B, with role `member` and its ES256 passkey;
  3. a grant by seat A: act `example.grant`; `data` `{ mandate: M }`, where M is a `work-mandate/1` with id `<organisation>/mandate/m-000000000000000000000c01`, the organisation as principal, delegate `{ key: B's passkey's name, kind: "seat", role: "member" }`, scope `{ acts: ["example.sign-second"] }`, and dates from A's challenge's `issuedAt` to 366 days later; `ceremony` `{ signIn: A's }`; signed by A's device key;
  4. act `example.sign-first` by seat A: `mandate` null, `objects` `[ { kind: "example", id: "obj_1" } ]`, `ceremony` `{ signIn: A's }`;
  5. act `example.sign-second` by seat B: `mandate` `{ id: M's id, hash: mandateHashOf(M) }`, the same `objects`, `ceremony` `{ signIn: B's }`.
- `within` and `held` are the head of the 6 rows. Each placed entry's `at` holds its row's `stepIndex`, `claimedAt`, previous hash, row signature, and its path in that head.
- `shown` is `{ view: "example.list", id: "obj_1", object: "example", state: "signed", fields: {} }`; `madeBy` is `["example.sign-first", "example.sign-second"]`.
- The evidence is `{ v: "seat-evidence/2", row: { view, id, object, state }, madeBy, entries: [ row 4, row 5 ], seats: { A: { take: row 1, grant: null }, B: { take: row 2, grant: row 3 } }, opening: row 0, within, limit: EVIDENCE_LIMIT }`.

A later passkey is a link and the take on it, both rows: a link by a seat is an act whose `data` is `{ seat, invitation: { id, tokenSha256, expiresAt }, replaces }`; a recovery is an entry by the host whose `data` is `{ claim: { id } }`; and the take on either is a take whose `data` is `{ invitation: the link's id, passkey }`, by the new device key and passkey.

**A sibling establishment** is `est_0123456789abcdef89abcdef`. Its challenges are the host's own, with the host's secret, its `part` and `origin` the origin, issued at `2027-03-01T08:00:30.000Z` until five minutes later, each `nonce` the base64url of `SHA-256(UTF-8("seat@2 tck nonce <x>"))`, and a registration's `invitation` `inv_000000000000000000000c01`.

**The one touch** (the `sign-in-with` cases): two sign-in challenges by the host, issued at `2027-03-01T09:00:00.000Z` until five minutes later, one for the establishment (nonce label `seat@2 tck nonce touch`) and one for the sibling (`seat@2 tck nonce touch sibling`), each with the origin as its `part`; the statement over both, its `carrier` seat A's device key; and seat A's passkey's assertion over it. The sibling's device has seat A's device key.

**The placed rows' ledger** (the `placed` cases): §11.4's opening, seat A's take and seat B's take, and the host's own entries of act `example.zone`, whose `data` is `{ zone }`, signed by the host's key, in this order:

  0. the opening;
  1. seat A's take;
  2. a zone, `Asia/Karachi`;
  3. seat B's take;
  4. a zone, `Asia/Kathmandu`;
  5. a zone naming the establishment `est_fedcba9876543210fedcba98`;
  6. a zone naming as its `principal` the name of the Ed25519 key `seat@2 tck other host`;
  7. a zone in DSSE type `application/vnd.kash.seat-request+json`.

Rows are claimed, and name `after`, as above. Unless a case's name says otherwise, the device holds the head of the 8 rows and seat A (`{ id, passkey }`), and the answer places the opening, the zones of rows 2 and 4 and seat A's take, each with its path in that head. The cases on the opening use a ledger of two rows of their own: the row 0 the name gives, then a zone.

### 11.5 The cases that must exist

Each name below must be in `cases.json`. A refusal's code is in brackets. A generator may add cases.

- `part-hash`: `worked-a`, `worked-b` (§10's two parts), `other-part-object`.
- `statement-build`: `worked`, `one-part`, `eight-parts`, `register`; refusals: `no-parts`, `nine-parts`, `same-challenge-twice`.
- `passkey-challenge`: `worked`, `register`, `first-form` (§10.10).
- `challenge-code`: `worked-a`, `register`, `field-changed` (not valid), `other-secret` (not valid), `first-form`, `first-form-changed` (not valid).
- `entry-id`: `opening`, `seat-act` (§10.7), `not-canonical` (a space added), `keys-unsorted`, `not-an-object`, `not-utf8`, the last four with `body` null.
- `mandate-hash`: `worked`, `practice`, `helper`.
- `row-hash`: `row-0`, `row-1`, `row-2` (§10.6); `previous-not-64` (not valid).
- `row-leaf`: `row-0`. `head-leaf`: `worked`.
- `tree`: `one`; `three` (§10.6); `seven`, with a path for every `0 ≤ index < treeSize ≤ 7` and an extension for every `1 ≤ from ≤ to ≤ 7`.
- `head-payload`: `one` (`previous` null), `three` (§10.6).
- `seat-key`: `eddsa`, `es256`, `extra-label`; refusals: `rs256` [`PASSKEY_ALG_REFUSED`]; `ec2-not-p256`, `short-x`, `okp-not-ed25519`, `alg-kty-mismatch`, `not-a-map`, `cbor-tag`, `not-base64url` [`PASSKEY_UNREADABLE`].
- `device-key`: `worked`, `even-y`, `odd-y`.
- `user-handle`: `made`; not valid: `short-random`, `not-an-establishment`, `padded`, `too-long`, `not-utf8`.
- `day-end`: `kathmandu`, `kolkata`, `karachi`, `chatham-summer`, `chatham-winter`, `st-johns`, `london-spring`, `london-autumn`, `kiritimati`, `pago-pago`, `utc` (§10.9); refusals: `not-a-date` (2027-02-29), `month-13`, `short-year` [`DAY_SHAPE`].
- `is-day-end`: `kathmandu`, `utc-midnight`; not valid: `second-58`, `ms-998`, `minute-13`, `offset-written`, `no-ms`, `feb-30`.
- `ends-a-day-in`: `kathmandu`, `london-spring`; not valid: `kathmandu-as-kolkata`.
- `read-day`: `latest-first`, `utc-fallback`, `no-zone-fits`, `unknown-zone`.
- `zone-at`: `none`, `before-first`, `between`, `after-last`.
- `refusal`: one for each of the 25 codes of §9, named by the code (`refusal/CHALLENGE_SHAPE`); not valid: `not-the-devices` (`DAY_NOT_IN_ZONE`, a host's code), `inherited-name` (`toString`).
- `signed-by` (2026-12-14): `host`, `device`, `both-did-key` (a `keyid` in `did:key`, asked as that very string); not valid: `two-signatures` (each verifying), `other-keyid`, `does-not-verify` (the host's `keyid`, another key's signature), `keyid-did-key` (the `keyid` in `did:key`, asked in `did:kash`), `key-did-key` (the reverse), `not-an-entry` (a head's type).
- `challenge`: `sign-in`, `register`, `with-other-part`, `other-part-minimal` (another part's challenge of `part` and `origin` alone), `own-part-set`; refusals [`CHALLENGE_SHAPE`]: `extra-member`, `missing-member`, `number-member`, `first-form`, `register-as-sign-in`, `sign-in-as-register`; refusals [`CHALLENGE_NOT_FOR_PART`]: `other-part`, `other-origin`, `other-establishment`, `part-set-but-origin`, `own-part-asked-twice` (this establishment's own, again), `other-not-naming-its-part`, `other-other-origin`, `other-not-an-object`.
- `challenge`, a sibling establishment's (2026-12-14): `sibling`, `sibling-register`, `sibling-and-other-part`; refusals [`CHALLENGE_NOT_FOR_PART`]: `sibling-other-purpose` (a registration's, beside a sign-in), `sibling-other-origin`, `sibling-other-part` (asked of this part, naming another), `sibling-minimal` (`part` and `origin` alone: enough for another part, not for this one).
- `sign-in-read`: `worked`; not valid: `register-statement`, `parts-unsorted`, `parts-uppercase`, `parts-repeated`, `nine-parts`, `extra-member`, `other-carrier`, `other-origin`, `other-establishment`, `part-hash-missing`.
- `sign-in-with` (2026-12-14): `sibling`, `with-other-part`; refusals: `register-challenge` [`CHALLENGE_SHAPE`]; `challenge-for-another-ledger` (the first establishment's, on the sibling's device) and `challenge-not-in-statement` [`CHALLENGE_NOT_FOR_PART`]; `register-statement`, `parts-unsorted`, `extra-member` [`STATEMENT_SHAPE`]; `other-device` and `other-origin` [`STATEMENT_NOT_THIS_DEVICE`].
- `registration`: `eddsa` (§10.5), `es256`, `allowed-extension`; refusals: `wrong-ceremony` [`PASSKEY_WRONG_CEREMONY`], `other-challenge` [`PASSKEY_CHALLENGE`], `other-origin` and `cross-origin` [`PASSKEY_ORIGIN`], `other-rp` [`PASSKEY_RP`], `not-verified` and `not-present` [`PASSKEY_NOT_VERIFIED`], `no-credential` [`PASSKEY_NO_CREDENTIAL`], `other-credential-id` [`PASSKEY_CREDENTIAL`], `other-key` [`PASSKEY_KEY`], `rs256` [`PASSKEY_ALG_REFUSED`], `trailing-bytes`, `refused-extension`, `client-data-location`, `client-data-coordinates` and `padded-base64url` [`PASSKEY_UNREADABLE`].
- `assertion`: `eddsa` (§10.4), `es256`, `es256-high-s`; refusals: `other-credential` [`PASSKEY_CREDENTIAL`], `wrong-ceremony` [`PASSKEY_WRONG_CEREMONY`], `other-challenge` [`PASSKEY_CHALLENGE`], `other-origin` and `cross-origin` [`PASSKEY_ORIGIN`], `other-rp` [`PASSKEY_RP`], `not-verified` [`PASSKEY_NOT_VERIFIED`], `bad-signature` and `es256-raw-signature` (`r ‖ s` given in place of DER, its first byte not `30`) [`PASSKEY_SIGNATURE`], `passkey-rs256` and `client-data-too-large` [`PASSKEY_UNREADABLE`].
- `head`: `worked` (§10.6), `size-one`, `junk-sibling-signature`; refusals [`HEAD_NOT_THIS_LEDGERS`]: `other-host`, `signed-by-another-key`, `keyid-did-key`, `host-key-did-key`, `other-type`, `extra-member`, `root-uppercase`, `previous-larger`, `size-zero`.
- `consistency`, over the main ledger of 7 rows: `1-7`, `3-7`, `4-7`, `6-7`, `same-size`; not valid: `same-size-non-empty`, `shrinks`, `wrong-proof`, `fork` (the main ledger's head of 5, the fork's head of 6, and the fork's extension from 5 to 6), `uppercase`, `too-long`, `not-a-list`, `empty-for-growth`.
- `inclusion`: `row-0-of-7` to `row-6-of-7`; not valid: `wrong-index`, `index-at-size`, `uppercase-row`, `short-path`, `long-path`.
- `see`: `extends` (held 3, shown 5), `same-head`, `two-held-both-shown` (held 2 and 3, shown 6); refusals: `shorter` [`LEDGER_SHORTER`], `fork` and `no-proof` [`LEDGER_CHANGED`], `other-host` and `unsigned-head` [`HEAD_NOT_THIS_LEDGERS`].
- `admitted`: `ok`, `clocks-differ` (10 minutes and 1 ms), `clocks-at-limit` (10 minutes exactly, not different), `no-after` (an entry naming no head: both heads stay held); refusals: `other-hash`, `uppercase-hash`, `other-claimed-at` and `not-in-head` [`ROW_NOT_WHAT_WAS_SIGNED`], `no-extension` [`LEDGER_CHANGED`], `unsigned-head` [`HEAD_NOT_THIS_LEDGERS`].
- `evidence`, required: `two-seats` (`every-signature`), `one-seat-twice` (`one-seat`), `one-key` (`one-key`), `another-key`, `another-row-shown`, `another-row-objects`, `another-head-within` (the head held is the ledger's head of one row fewer), `another-head-path`, `take-another-passkey-names-first`, `take-another-passkey-names-second`, `take-names-another-key` (2026-12-07), the last eight not checked.
- `evidence`, recommended (2026-12-10, H1; each not checked): `put-take-shown-as-first`, `put-beside-maker-take-shown-as-first`, `recovery-take-shown-as-first`, `first-take-names-no-role`, `later-take-names-a-role`.
- `evidence`, recommended: `put-before-wait`, `put-after-wait`, `put-beside-maker`, `own-new-passkey`, `recovery-after-wait`, `mandate-not-granted`, `first-form`, `state-changed`, `helper-signed`, `odd-passkeys`, `no-head-held`, `made-by-differs`, `field-differs`, `time-field-differs`.
- `placed` (2026-12-14): `opening-alone` (no zone, no take, no seat held), `opening-zones-takes`, `takes-no-seat-held` (both seats' takes); refusals: `other-host` [`HEAD_NOT_THIS_LEDGERS`]; `head-not-held` (the device holds the head of one row fewer) [`HEAD_NOT_HELD`]; and [`ROW_NOT_WHAT_WAS_SIGNED`]: `extra-member` and `missing-member` (of `placed`), `zone-path-does-not-prove` (row 3's path), `zone-step-moved` (row 2 placed at 3), `zone-past-head` (row 4, under a held head of 4 rows), `zone-other-establishment`, `zone-other-principal`, `zone-not-an-entry` (rows 5, 6 and 7), `opening-not-row-0` (row 2 as the opening), `opening-a-seats` (a ledger whose row 0 is seat A's take), `opening-another-host-key` (row 0 the opening of another host's key, signed by it), `opening-not-signed-by-host` (row 0 naming the host, signed by another key under the host's `keyid`), `take-by-the-host` (row 2 as a take), `take-by-another-seat` (seat B's take, on seat A's device). Since 2026-12-14 (OS-11t), on a second ledger of rows that each prove their place and name seat A (the opening; A's take signed by the host's key as itself; the same under A's device's `keyid`; signed by seat B's device; A's take under seat B's sign-in; A's take carrying B's passkey; a zone), each take placed alone, [`ROW_NOT_WHAT_WAS_SIGNED`]: `take-signed-by-the-host`, `take-signed-by-the-host-as-the-device`, `take-signed-by-another-seats-device`, `take-statement-names-another-key`, `take-passkey-names-another-key`; and valid, on a third (the opening, A's take, a zone, the host's `example.recover` claim, and A's second passkey's take on it): `take-on-the-owners-recovery`, both of A's takes.

## 12. Changelog

| Date | Change |
|---|---|
| 2026-12-27 | **KS-B3.** No format, no code and no conformance case changes, and nothing a device signs. §0, §4.7, §5.7, §6.7 and §7 say what a check does where the runtime cannot run a key's algorithm, or has no memory: it throws, and refuses nothing. Until then a browser without Ed25519 was told `PASSKEY_SIGNATURE`, `SIGN_IN_SEAT`, *not checked* or `ROW_NOT_WHAT_WAS_SIGNED` for a genuine passkey, take or row. `readHead` is unchanged: it always said that it could not check the signature. The reference's line names no version that falls behind. The reference is 0.1.0-alpha.5. |
| 2026-12-14 | **OS-11t.** §6.7 step 7: a placed take counts only as evidence counts a take (§7, step 6): signed by the device key its actor names, its passkey the key it names, read from its COSE key, and its own sign-in vouching for that device at this address. The limit that read a take as its seat's whoever signed it is gone from "what it does not check". §11.5: six `placed` cases, five refusals and the take on the owner's recovery. 370 cases; the 364 before them are unchanged, each in its name, input, output and verdict. The reference is 0.1.0-alpha.3. |
| 2026-12-15 | **OS-11t, after its fresh read: the claim narrowed, no rule or case moved.** §6.7 step 7 said a take "the host signed" is refused; it is the ledger's host key that is refused. A device key and a passkey the host made itself pass, as they pass evidence's own check (§7's limit), so "what it does not check" now says so, and that a caller holding a sign-in's seat to a placed take matches the take's `key` to its own passkey. |
| 2026-12-14 | **OS-11s.** The device as the host product runs it, which `@kashscript/seat` 0.1.0-alpha.2 carries. §2: step 5 admits a sibling establishment's challenge asked of this part (the same part, purpose and address, another establishment), and `signInWith` lets a sibling's device adopt the one touch. §6.7: `placedIn`, the rows a head answer places under a head the device holds. §0: "signed by K" names the entry's type, as `signedBy`, now exported, checks it. §9: three codes, `HEAD_NOT_HELD` (key `refusal.head-first`), `STATEMENT_SHAPE` and `STATEMENT_NOT_THIS_DEVICE` (`refusal.sign-in-again`): 25 in all. §11: the kinds `signed-by`, `sign-in-with` and `placed`, and the sibling's `challenge` cases. 364 cases; the 302 before them are unchanged, each in its name, input, output and verdict. |
| 2026-12-10 | OS-11 (2/2)h and i. §7: a seat's first take is the take that names a role (H1); what a host that chooses the rows can and cannot do (H2, H3); the limit's full clause. |
| 2026-12-07 | §7: a take's key is its COSE key's own, the founder's ruling. The reference became 0.1.0-alpha.1. |
| 2026-12-06 | Built, with the package (OS-11 (2/2), ADR-0041). |
