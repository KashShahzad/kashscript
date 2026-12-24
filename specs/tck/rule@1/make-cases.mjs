#!/usr/bin/env node
/**
 * Writes `cases.json`, beside this file: rules a reader must take or refuse for how they count receipts, and what counts
 * as one receipt under the rules it takes (`specs/rule.md` §2.1, §4.1 and §7; ADR-0050's note *KS-A1e* of 2026-12-24).
 *
 * It uses Node's built-ins and none of our packages, so what a reader must say comes from the specification and never
 * from the reader under test.
 *
 * **A case is written once, and never made again.** The keys are made here and thrown away: only public keys, inside
 * the names of the parties, and what they signed are written. So a run leaves every case the file has as it is, and
 * adds those it has not. Every party is SAMPLE, and every rule is marked `practice`.
 *
 *   node make-cases.mjs        # refuses where there is nothing to add
 */

import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const OUT = fileURLToPath(new URL("./cases.json", import.meta.url));
const written = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : { cases: [] };

/** The time every case is read at. */
const AS_OF = "2026-12-24T00:00:00Z";
const AT = Date.parse(AS_OF) / 1000;
const DAY = 86_400;

const b64 = (x) => Buffer.from(x).toString("base64");
const b64u = (x) => Buffer.from(x).toString("base64url");
/** RFC 8785 for what is written here: text, whole numbers, booleans, lists and objects. */
const jcs = (v) =>
  Array.isArray(v)
    ? `[${v.map(jcs).join(",")}]`
    : v !== null && typeof v === "object"
      ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`
      : JSON.stringify(v);

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let n = BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
  let text = "";
  for (; n > 0n; n /= 58n) text = BASE58[Number(n % 58n)] + text;
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = `1${text}`;
  }
  return text;
}
/** A party named by its own Ed25519 key: `did:kash:` and the key's 32 bytes in base58. */
function party() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const { x } = publicKey.export({ format: "jwk" });
  return { privateKey, did: `did:kash:${base58(Buffer.from(x, "base64url"))}`, jwk: { kty: "OKP", crv: "Ed25519", x } };
}
const [author, host] = [party(), party()];

/** A DSSE envelope over the canonical form of `body`. */
function envelope(payloadType, body, by) {
  const payload = Buffer.from(jcs(body));
  const signed = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `), payload]);
  return { payloadType, payload: b64(payload), signatures: [{ keyid: by.did, sig: b64(sign(null, signed, by.privateKey)) }] };
}

// ── The rules ───────────────────────────────────────────────────────────────────────────────────────────────────────

const [HOURS, VISIT, TALK] = ["hours", "visit", "talk"].map((name) => `https://host.example/vct/${name}/1`);
const ATTESTATION = "https://kashscript.com/vct/attestation/1";

const ISS = { id: "iss", path: ["iss"] };
const RECORD = { id: "record", path: ["record"] };
const query = (id, types, claims = [ISS], more = {}) => ({ id, format: "dc+sd-jwt", meta: { vct_values: types }, claims, ...more });
const criterion = (id, feel, ...queries) => ({
  id,
  label: `Delivered to you: ${id}`,
  purpose: "Only someone the host delivered to may ask, and the host's own receipts say so.",
  answer: { by: "receipts", query: queries },
  condition: { feel, types: {} },
});
const rule = (slug, criteria) => ({
  id: `${author.did}/rule/${slug}`,
  version: 1,
  author: author.did,
  title: "SAMPLE: what a host delivered to you",
  purpose: "A conformance case. It opens nothing, and nobody is decided about under it.",
  visibility: "public",
  parameters: {},
  dates: { published: "2026-12-01T00:00:00Z", renewBy: "2027-11-30T00:00:00Z", endsAt: "2029-11-30T00:00:00Z" },
  decider: { role: "SAMPLE desk" },
  outcome: { grants: "Nothing: this is a conformance case.", binds: false, sensitive: false, automaticYes: true },
  reasons: [
    { code: "delivered", outcome: "yes", text: "The host's receipts say what was delivered." },
    { code: "not-shown", outcome: "not-yet", text: "The receipts shown do not say it yet." },
  ],
  contest: { windowDays: 30, answerDays: 14, how: "Reply to the decision receipt. A person who did not make the first decision answers." },
  anotherWay: "Ask the desk to read the host's paper receipts with you.",
  criteria,
  practice: true,
});

const cases = [];
const missing = (name) => !written.cases.some((c) => c.name === name);
/** `refusals` is the codes a reader answers with, each once; none for a rule it must take. */
const addRule = (name, criteria, refusals = []) => {
  if (missing(name)) cases.push({ name, kind: "rule", ok: refusals.length === 0, refusals, rule: envelope("application/vnd.kash.rule+json", rule(name.replace(/[^a-z0-9]+/g, "-"), criteria), author) });
};

const TWO = "count(receipts) >= 2";
const ONE = "count(receipts) >= 1";
const SEVERAL = { multiple: true };
const ACCEPTED = { id: "outcome", path: ["attestation", "outcome"], values: ["accepted"] };

addRule("one-type-twice/neither-reads-the-record-id", [criterion("booked", TWO, query("booked", [HOURS]), query("booked_2", [HOURS]))], ["COUNTS_COPIES"]);
addRule("one-type-twice/one-of-them-reads-it", [criterion("booked", TWO, query("booked", [HOURS], [ISS, RECORD]), query("booked_2", [HOURS]))], ["COUNTS_COPIES"]);
addRule("one-type-twice/whatever-the-condition-says", [criterion("booked", ONE, query("booked", [HOURS]), query("booked_2", [HOURS]))], ["COUNTS_COPIES"]);
addRule("one-type-twice/in-two-lists-that-share-it", [criterion("booked", TWO, query("booked", [HOURS, VISIT]), query("booked_2", [VISIT, TALK]))], ["COUNTS_COPIES"]);
addRule(
  "one-type-twice/a-choice-leaves-the-record-id-out",
  [criterion("booked", TWO, query("booked", [HOURS], [ISS, RECORD], { claim_sets: [["iss", "record"], ["iss"]] }), query("booked_2", [HOURS], [ISS, RECORD]))],
  ["DISCLOSURE_GAP"],
);
addRule("one-type-twice/both-read-it", [criterion("booked", TWO, query("booked", [HOURS], [ISS, RECORD]), query("booked_2", [HOURS], [ISS, RECORD]))]);
addRule("several-of-one-type/without-the-record-id", [criterion("booked", TWO, query("booked", [HOURS], [ISS], SEVERAL))], ["COUNTS_COPIES"]);
addRule("several-of-one-type/with-it", [criterion("booked", TWO, query("booked", [HOURS], [ISS, RECORD], SEVERAL))]);
addRule(
  "several-attestation-copies/another-claim-named-record",
  [criterion("booked", TWO, query("booked", [ATTESTATION], [ACCEPTED, { id: "record", path: ["attestation", "kind"] }], SEVERAL))],
  ["COUNTS_COPIES"],
);
addRule("several-attestation-copies/the-claim-record", [criterion("booked", TWO, query("booked", [ATTESTATION], [ACCEPTED, RECORD], SEVERAL))]);
addRule("two-types/one-query-each", [criterion("booked", TWO, query("booked", [HOURS]), query("booked_2", [VISIT]))]);
// Not refused: to ask for the record id here would have a person show, for nothing, what links their copies. So what
// these two count is held where receipts are counted, below.
addRule("two-criteria/one-query-each", [criterion("booked", TWO, query("booked", [HOURS])), criterion("again", ONE, query("again", [HOURS]))]);
addRule("two-criteria/each-reads-the-record-id", [criterion("booked", TWO, query("booked", [HOURS], [ISS, RECORD])), criterion("again", ONE, query("again", [HOURS], [ISS, RECORD]))]);

// ── What counts as one ──────────────────────────────────────────────────────────────────────────────────────────────

/** A record's id, as its issuer names it. */
const recordId = (name) => createHash("sha256").update(`SAMPLE record ${name}`).digest("hex");
/** One copy of a record: its own holder key and its own time, so that only `record` says which other copy is of the same one. */
let copies = 0;
function copyOf(name, type = HOURS) {
  const head = `${b64u(JSON.stringify({ alg: "EdDSA", typ: "dc+sd-jwt" }))}.${b64u(
    JSON.stringify({ iss: host.did, iat: AT - DAY - ++copies, exp: AT + 365 * DAY, vct: type, cnf: { jwk: party().jwk }, record: recordId(name) }),
  )}`;
  return `${head}.${b64u(sign(null, Buffer.from(head), host.privateKey))}~`;
}
/** `answered` says of each criterion whether these receipts answer it. */
const addCount = (name, under, receipts, answered) => {
  if (missing(name)) cases.push({ name, kind: "count", under, receipts, answered });
};

const [a, aAgain, b, visit] = [copyOf("A"), copyOf("A"), copyOf("B"), copyOf("C", VISIT)];
/** The same token with its signature padded, as a forgiving decoder reads it. RFC 7515 §2 gives it one spelling. */
const aPadded = `${a.slice(0, -1)}==~`;

for (const under of ["one-type-twice/both-read-it", "several-of-one-type/with-it"]) {
  addCount(`${under}: two copies of one record are one`, under, [a, aAgain], { booked: false });
  addCount(`${under}: two records are two`, under, [a, b], { booked: true });
}
addCount("several-of-one-type/with-it: one token written two ways is one", "several-of-one-type/with-it", [a, aPadded], { booked: false });
addCount("two-types/one-query-each: two copies of one record are one", "two-types/one-query-each", [a, aAgain], { booked: false });
addCount("two-types/one-query-each: a receipt of each is two", "two-types/one-query-each", [a, visit], { booked: true });
addCount("two-criteria/one-query-each: the copy shown for the other is no second receipt", "two-criteria/one-query-each", [a, aAgain], { booked: false, again: true });
addCount("two-criteria/one-query-each: two records nothing tells apart are not yet two", "two-criteria/one-query-each", [a, b], { booked: false, again: true });
addCount("two-criteria/one-query-each: one token written two ways is one", "two-criteria/one-query-each", [a, aPadded], { booked: false, again: true });
addCount("two-criteria/each-reads-the-record-id: two copies of one record are one", "two-criteria/each-reads-the-record-id", [a, aAgain], { booked: false, again: true });
addCount("two-criteria/each-reads-the-record-id: two records are two", "two-criteria/each-reads-the-record-id", [a, b], { booked: true, again: true });

if (cases.length === 0) throw new Error(`${OUT} has every case already: a case is written once and never made again`);
const about =
  "Conformance cases for a rule that counts receipts (specs/rule.md §2.1, §4.1 and §7). " +
  "A `rule` case is a rule its author signed (DSSE, payloadType application/vnd.kash.rule+json): a reader must take exactly those with `ok` true, and answers another with the codes in `refusals`. " +
  "A `count` case gives receipts one person holds, each an SD-JWT VC its issuer signed, and the rule they are read under, by the name of its case: `answered` says of each criterion whether they answer it at `asOf`. " +
  "Each party is named by its own Ed25519 key (`did:kash:` and the key's 32 bytes in base58). " +
  "Each case was written once, by make-cases.mjs, which uses none of our packages. Every party is SAMPLE, and the keys were made for this file and thrown away.";
const all = [...written.cases, ...cases];
writeFileSync(OUT, `${JSON.stringify({ about, asOf: AS_OF, cases: all }, null, 2)}\n`);
console.log(`${cases.length} cases added: ${all.length} in all, ${all.filter((c) => c.kind === "rule").length} rules (${all.filter((c) => c.ok === true).length} to be taken) and ${all.filter((c) => c.kind === "count").length} counts`);
