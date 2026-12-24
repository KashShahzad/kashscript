#!/usr/bin/env node
/**
 * Writes `cases.json`, beside this file: SD-JWTs a reader must take, and SD-JWTs it must refuse, for how they nest, for
 * a digest named twice, for a claim that is never disclosed, for a member of a header that is no text, and for a part
 * written in another spelling than its own (`specs/presentation.md` §3, §3.1 and §3.2; ADR-0050's notes *KS-A1c*,
 * *KS-A1d* and *KS-A1e* of 2026-12-24).
 *
 * It uses Node's built-ins and none of our packages, so what a reader must say comes from the specification and never
 * from the reader under test.
 *
 * **A case is written once, and never made again.** The keys are made here and thrown away: only public keys and signed
 * tokens are written. So a run leaves every case the file has as it is, and adds those it has not, under an issuer of
 * its own. Every party is SAMPLE.
 *
 *   node make-cases.mjs        # refuses where there is nothing to add
 */

import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const OUT = fileURLToPath(new URL("./cases.json", import.meta.url));
const written = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : { keys: {}, cases: [] };

/** The most levels a reader takes (§3.1). A level is one object or list open inside another, and the outermost is the first. */
const DEEPEST = 64;
/** The time every case is read at: 2026-12-24T00:00:00Z. */
const AT = 1_798_070_400;
const DAY = 86_400;
/** Each run's own, since each run's key is thrown away: `issuer.example` for the first, `issuer-2.example` for the second. */
const run = Object.keys(written.keys).length + 1;
const ISSUER = `did:web:issuer${run === 1 ? "" : `-${run}`}.example`;
const AUDIENCE = "did:web:verifier.example";
const NONCE = "presentation-cases-0001";

const b64u = (x) => Buffer.from(x).toString("base64url");
const digestOf = (text) => createHash("sha256").update(text).digest("base64url");
function party() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const { x } = publicKey.export({ format: "jwk" });
  return { privateKey, jwk: { kty: "OKP", crv: "Ed25519", x }, hex: Buffer.from(x, "base64url").toString("hex") };
}
const [issuer, holder] = [party(), party()];

// Headers, payloads and values are JSON texts, so that a deep one is written as deep as it is meant to be.
function jws(header, payload, key) {
  const head = `${b64u(header)}.${b64u(payload)}`;
  return `${head}.${b64u(sign(null, Buffer.from(head), key.privateKey))}`;
}
const text = (members) => `{${Object.entries(members).flatMap(([name, value]) => (value === undefined ? [] : [`${JSON.stringify(name)}:${value}`])).join(",")}}`;
/** The credential's own claims in the clear, each a JSON text. */
const OWN = {
  iss: JSON.stringify(ISSUER),
  iat: String(AT - DAY),
  nbf: String(AT - DAY),
  exp: String(AT + 30 * DAY),
  vct: '"https://issuer.example/vct/sample/1"',
  "vct#integrity": '"sha256-c2FtcGxl"',
  aka_vcts: '["https://issuer.example/vct/sample/0"]',
  cnf: JSON.stringify({ jwk: holder.jwk }),
  status: '{"status_list":{"idx":7,"uri":"https://issuer.example/status/1"}}',
};
const without = (name) => Object.fromEntries(Object.entries(OWN).filter(([k]) => k !== name));
function credential(claims, disclosures = [], header = {}) {
  const jwt = jws(text({ alg: '"EdDSA"', typ: '"dc+sd-jwt"', ...header }), text({ ...claims, _sd_alg: '"sha-256"' }), issuer);
  return `${jwt}~${disclosures.map((d) => `${d}~`).join("")}`;
}
/** A disclosure of a claim, or of a list's element where `name` is null. */
const disclosure = (name, value) => b64u(`[${JSON.stringify(randomBytes(16).toString("base64url"))},${name === null ? "" : `${JSON.stringify(name)},`}${value}]`);
const digests = (...disclosures) => JSON.stringify(disclosures.map(digestOf).sort());
const element = (d) => `{"...":"${digestOf(d)}"}`;
function presentation(token, { header = {}, payload = {} } = {}) {
  const claims = { iat: String(AT), aud: JSON.stringify(AUDIENCE), nonce: JSON.stringify(NONCE), sd_hash: JSON.stringify(digestOf(token)) };
  return token + jws(text({ alg: '"EdDSA"', typ: '"kb+jwt"', ...header }), text({ ...claims, ...payload }), holder);
}

const cases = [];
const add = (name, token, reason) => {
  if (!written.cases.some((c) => c.name === name)) cases.push({ name, presented: !token.endsWith("~"), ok: reason === null, reason, token });
};

// ── 1. Nesting (§3.1): in each part of a token, objects and lists, at the bound and one level past it ───────────────

const SHAPES = { objects: (n) => `${'{"a":'.repeat(n)}1${"}".repeat(n)}`, lists: (n) => `${"[".repeat(n)}1${"]".repeat(n)}` };
/** Each place, given how many levels it must reach with its own surroundings counted. */
const PLACES = {
  "issuer-header": (n, nest) => credential(OWN, [], { deep: nest(n - 1) }),
  "issuer-payload": (n, nest) => credential({ ...OWN, deep: nest(n - 1) }),
  "disclosed-claim": (n, nest) => {
    const d = disclosure("deep", nest(n - 1));
    return credential({ ...OWN, _sd: digests(d) }, [d]);
  },
  "disclosed-element": (n, nest) => {
    const d = disclosure(null, nest(n - 2));
    return credential({ ...OWN, deep: `[${element(d)}]` }, [d]);
  },
  "key-binding-header": (n, nest) => presentation(credential(OWN), { header: { deep: nest(n - 1) } }),
  "key-binding-payload": (n, nest) => presentation(credential(OWN), { payload: { deep: nest(n - 1) } }),
};
for (const [place, make] of Object.entries(PLACES)) {
  for (const [shape, nest] of Object.entries(SHAPES)) {
    add(`nesting/${place}/${shape}/at-the-bound`, make(DEEPEST, nest), null);
    add(`nesting/${place}/${shape}/past-the-bound`, make(DEEPEST + 1, nest), "MALFORMED_SD_JWT");
  }
}
/** Disclosures that each hold the next: the payload and its list are two levels, and each but the last, a plain value, one more. */
function chain(levels) {
  const made = [disclosure(null, "1")];
  while (made.length < levels - 1) made.unshift(disclosure(null, `[${element(made[0])}]`));
  return credential({ ...OWN, deep: `[${element(made[0])}]` }, made);
}
add("nesting/disclosures-in-disclosures/at-the-bound", chain(DEEPEST), null);
add("nesting/disclosures-in-disclosures/past-the-bound", chain(DEEPEST + 1), "MALFORMED_SD_JWT");

// ── 2. A digest named twice (RFC 9901 §7.1 step 4) ──────────────────────────────────────────────────────────────────

{
  const d = disclosure(null, '"once"');
  add("digest-twice/in-the-payload", credential({ ...OWN, list: `[${element(d)},${element(d)}]` }, [d]), "DUPLICATE_DIGEST");
  const inner = disclosure(null, '"once"');
  const outer = disclosure(null, `[${element(inner)}]`);
  add("digest-twice/through-a-disclosure", credential({ ...OWN, list: `[${element(outer)},${element(inner)}]` }, [outer, inner]), "DUPLICATE_DIGEST");
  add("digest-twice/once-each", credential({ ...OWN, list: `[${element(outer)}]` }, [outer, inner]), null);
}

// ── 3. The claims never disclosed (SD-JWT VC §2.2.2.3) ──────────────────────────────────────────────────────────────

for (const name of Object.keys(OWN).filter((n) => n !== "iss" && n !== "iat")) {
  const d = disclosure(name, OWN[name]);
  add(`never-disclosed/${name}`, credential({ ...without(name), _sd: digests(d) }, [d]), "VALIDITY_CLAIM_DISCLOSED");
}
{
  // With no issuer in the clear, there is no key to check the signature by.
  const iss = disclosure("iss", OWN.iss);
  add("never-disclosed/iss", credential({ ...without("iss"), _sd: digests(iss) }, [iss]), "ISSUER_KEY_UNRESOLVED");
  const jwk = disclosure("jwk", JSON.stringify(holder.jwk));
  add("never-disclosed/part-of-cnf", credential({ ...OWN, cnf: `{"_sd":${digests(jwk)}}` }, [jwk]), "VALIDITY_CLAIM_DISCLOSED");
  const x = disclosure("x", JSON.stringify(holder.jwk.x));
  add("never-disclosed/part-of-cnf-deeper", credential({ ...OWN, cnf: `{"jwk":{"kty":"OKP","crv":"Ed25519","_sd":${digests(x)}}}` }, [x]), "VALIDITY_CLAIM_DISCLOSED");
  const uri = disclosure("uri", '"https://issuer.example/status/1"');
  add("never-disclosed/part-of-status", credential({ ...OWN, status: `{"status_list":{"idx":7,"_sd":${digests(uri)}}}` }, [uri]), "VALIDITY_CLAIM_DISCLOSED");
  const aka = disclosure(null, '"https://issuer.example/vct/sample/0"');
  add("never-disclosed/element-of-aka_vcts", credential({ ...OWN, aka_vcts: `[${element(aka)}]` }, [aka]), "VALIDITY_CLAIM_DISCLOSED");
  add("never-disclosed/a-digest-with-no-disclosure-is-no-disclosure", credential({ ...OWN, cnf: `{"jwk":${JSON.stringify(holder.jwk)},"_sd":${digests(jwk)}}` }), null);
  const inside = ["vct", "cnf", "status", "exp"].map((name) => disclosure(name, '"another claim\'s own"'));
  add("never-disclosed/the-same-names-inside-another-claim-are-its-own", credential({ ...OWN, detail: `{"_sd":${digests(...inside)}}` }, inside), null);
  for (const [name, value] of [["sub", '"a subject"'], ["iat", OWN.iat]]) {
    const d = disclosure(name, value);
    add(`may-be-disclosed/${name}`, credential({ ...without(name), _sd: digests(d) }, [d]), null);
  }
}

// ── 4. A member of a header that is no text (RFC 7515 §4.1.1 and §4.1.4: an `alg` and a `kid` are each a string) ────

{
  // Each token is signed as it stands, so its member's kind is all there is to refuse. A list of the right text becomes
  // that text in a reader that only turns it into one.
  const noText = (right) => Object.entries({ "a-list-of-the-right-text": JSON.stringify([right]), "an-object": '{"toString":1}', "a-number": "1", "a-boolean": "true", "a-null": "null" });
  for (const [kind, alg] of noText("EdDSA")) {
    add(`no-text/alg/${kind}`, credential(OWN, [], { alg }), "MALFORMED_SD_JWT");
    add(`no-text/key-binding-alg/${kind}`, presentation(credential(OWN), { header: { alg } }), "KEY_BINDING_INVALID");
  }
  for (const [kind, kid] of noText(ISSUER)) add(`no-text/kid/${kind}`, credential(OWN, [], { kid }), "MALFORMED_SD_JWT");
  add("no-text/typ/a-list-of-the-right-text", credential(OWN, [], { typ: '["dc+sd-jwt"]' }), "TYP_MISMATCH");
  add("no-text/key-binding-typ/a-list-of-the-right-text", presentation(credential(OWN), { header: { typ: '["kb+jwt"]' } }), "KEY_BINDING_INVALID");
  // Beside them: an `alg` that is not there at all, and a `kid` that is a text and names the issuer.
  add("text/alg/not-there", credential(OWN, [], { alg: undefined }), "ALG_UNSUPPORTED");
  add("text/kid/the-issuer", credential(OWN, [], { kid: JSON.stringify(ISSUER) }), null);
  add("text/kid/a-key-of-the-issuer", credential(OWN, [], { kid: JSON.stringify(`${ISSUER}#key-1`) }), null);
}

// ── 5. A part written another way (§3.2; RFC 7515 §2: base64url with no padding, no white space, and one alphabet) ───

{
  // Each token is signed over its text as that stands, so its spelling is all there is to refuse. A forgiving decoder
  // reads the same bytes from every one of them, and then one token has as many names as it has spellings.
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const SPELLINGS = {
    padded: (one) => one + "=".repeat((4 - (one.length % 4)) % 4),
    "spare-bits-set": (one) => (one.length % 4 === 0 ? one : one.slice(0, -1) + ALPHABET[ALPHABET.indexOf(one.at(-1)) ^ 1]),
    "the-other-alphabet": (one) => one.replace(/-/g, "+").replace(/_/g, "/"),
    // Four of each, so that the padding a decoder adds by the text's length still comes out right.
    "spaces-in-it": (one) => `${one.slice(0, 2)}    ${one.slice(2)}`,
    "line-breaks-in-it": (one) => `${one.slice(0, 2)}\n\n\n\n${one.slice(2)}`,
  };
  const asIs = (one) => one;
  const inEveryWay = (one) => Object.values(SPELLINGS).every((how) => how(one) !== one && Buffer.from(how(one), "base64").equals(Buffer.from(one, "base64url")));
  /** The text of a JSON part that holds four `?`, which give it a `_` wherever they stand. White space at its end gives the last character spare bits. */
  function part(json) {
    const one = b64u(json + " ".repeat((4 - (Buffer.byteLength(json) % 3)) % 3));
    if (!inEveryWay(one)) throw new Error(`a part cannot be written in every way: ${json}`);
    return one;
  }
  /** A compact JWS whose parts are written as `how` gives them. It is signed again, over another `n`, until its signature can be written in every way too. */
  function written(header, payload, key, how) {
    for (let n = 0; ; n++) {
      const head = `${how("header")(part(text({ ...header, note: '"????"' })))}.${how("payload")(part(text({ ...payload, note: '"????"', n: String(n) })))}`;
      const signature = b64u(sign(null, Buffer.from(head), key.privateKey));
      if (inEveryWay(signature)) return `${head}.${how("signature")(signature)}`;
    }
  }
  function spelled(where, how) {
    const at = (name) => (name === where ? how : asIs);
    const d = at("disclosure")(part(`[${JSON.stringify(randomBytes(16).toString("base64url"))},"sample","????"]`));
    const jwt = written({ alg: '"EdDSA"', typ: '"dc+sd-jwt"' }, { ...OWN, _sd: digests(d), _sd_alg: '"sha-256"' }, issuer, (p) => at(`issuer-${p}`));
    const token = `${jwt}~${d}~`;
    if (!where.startsWith("key-binding")) return token;
    const binding = { iat: String(AT), aud: JSON.stringify(AUDIENCE), nonce: JSON.stringify(NONCE), sd_hash: JSON.stringify(digestOf(token)) };
    return token + written({ alg: '"EdDSA"', typ: '"kb+jwt"' }, binding, holder, (p) => at(`key-binding-${p}`));
  }
  for (const [where, reason] of Object.entries({
    "issuer-header": "MALFORMED_SD_JWT",
    "issuer-payload": "MALFORMED_SD_JWT",
    "issuer-signature": "MALFORMED_SD_JWT",
    disclosure: "INVALID_DISCLOSURE",
    "key-binding-header": "KEY_BINDING_INVALID",
    "key-binding-payload": "KEY_BINDING_INVALID",
    "key-binding-signature": "KEY_BINDING_INVALID",
  })) {
    for (const [kind, how] of Object.entries(SPELLINGS)) add(`spelling/${where}/${kind}`, spelled(where, how), reason);
  }
  add("spelling/as-it-is/held", spelled("", asIs), null);
  add("spelling/as-it-is/presented", spelled("key-binding", asIs), null);
}

if (cases.length === 0) throw new Error(`${OUT} has every case already: a case is written once and never made again`);
const about =
  "Conformance cases for reading an SD-JWT VC, held or presented (specs/presentation.md §3, §3.1 and §3.2): how deep it may nest, a digest named twice, the claims never disclosed, a member of a header that is no text, and a part written in another spelling than its own. " +
  "Each case is read at `at`, in Unix seconds, with the issuer's Ed25519 key from `keys`, in hex, by the token's own `iss`. A `presented` one carries a key binding for `audience` and `nonce`; the others are held, and need none. " +
  "A reader must take exactly those with `ok` true. `reason` is @kashscript/attest's code, and another reader may name a refusal otherwise. " +
  "Each case was written once, by make-cases.mjs, which uses none of our packages. Every party is SAMPLE, and the keys were made for this file and thrown away.";
const all = [...written.cases, ...cases];
writeFileSync(OUT, `${JSON.stringify({ about, at: AT, audience: AUDIENCE, nonce: NONCE, keys: { ...written.keys, [ISSUER]: issuer.hex }, cases: all }, null, 2)}\n`);
console.log(`${cases.length} cases added: ${all.length} in all, ${all.filter((c) => c.ok).length} to be taken`);
