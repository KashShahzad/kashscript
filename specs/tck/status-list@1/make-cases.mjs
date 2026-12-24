#!/usr/bin/env node
/**
 * Writes `cases.json`, beside this file: signed status lists a reader must take, and those it must refuse, for their
 * size and for how `encodedList` is written (`specs/holder-contract.md` §4; ADR-0050's note *KS-A1e* of 2026-12-24).
 *
 * It uses Node's built-ins and none of our packages, so what a reader must say comes from the specification and never
 * from the reader under test.
 *
 * **A case is written once, and never made again.** The key is made here and thrown away: only the public key and
 * signed lists are written. So a run leaves every case the file has as it is, and adds those it has not, under an
 * issuer of its own. Every party is SAMPLE.
 *
 *   node make-cases.mjs        # refuses where there is nothing to add
 */

import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const OUT = fileURLToPath(new URL("./cases.json", import.meta.url));
const written = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : { keys: {}, cases: [] };

/** The time every case is read at: 2026-12-24T00:00:00Z. */
const AT = 1_798_070_400;
/** In bytes, unpacked: the W3C Bitstring Status List's own least size, and the most this project's reader takes. */
const [LEAST, MOST] = [16_384, 1_048_576];
/** Each run's own, since each run's key is thrown away. */
const run = Object.keys(written.keys).length + 1;
const ISSUER = `did:web:issuer${run === 1 ? "" : `-${run}`}.example`;
const TYPE = "application/vnd.kash.status-list+json";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const hex = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("hex");

/** A DSSE envelope over the list's payload in its canonical form: RFC 8785, for the text, whole numbers and null it holds. */
function signed(encodedList) {
  const body = { format: "kashscript-status-list/1", type: "BitstringStatusList", id: "https://issuer.example/status/1", issuer: ISSUER, statusPurpose: "revocation", encodedList, issuedAtUnix: AT - 86_400, validUntilUnix: null };
  const payload = Buffer.from(JSON.stringify(body, Object.keys(body).sort()));
  const text = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(TYPE)} ${TYPE} ${payload.length} `), payload]);
  return { payloadType: TYPE, payload: payload.toString("base64"), signatures: [{ keyid: ISSUER, sig: sign(null, text, privateKey).toString("base64") }] };
}
const multibase = (gz) => `u${gz.toString("base64url")}`;
const zeros = (bytes) => gzipSync(Buffer.alloc(bytes));
/** Packed, and saying at its end, where gzip writes how long it was (RFC 1952 §2.3.1), that it was `length` bytes. */
function saying(gz, length) {
  gz.writeUInt32LE(length, gz.length - 4);
  return gz;
}

const cases = [];
const add = (name, encodedList, bytes, reason = null) => {
  if (!written.cases.some((c) => c.name === name)) cases.push({ name, ok: reason === null, reason, entries: reason === null ? bytes * 8 : null, list: signed(encodedList) });
};

// ── 1. How long a list may be ───────────────────────────────────────────────────────────────────────────────────────

add("size/the-least", multibase(zeros(LEAST)), LEAST);
add("size/below-the-least", multibase(zeros(LEAST - 1)), null, "STATUS_LIST_TOO_SMALL");
add("size/the-greatest", multibase(zeros(MOST)), MOST);
add("size/one-byte-past-the-greatest", multibase(zeros(MOST + 1)), null, "STATUS_LIST_UNDECODABLE");
add("size/eight-times-the-greatest", multibase(zeros(8 * MOST)), null, "STATUS_LIST_UNDECODABLE");
// What a list says of its own length is not what it comes to: the first says that it is of the least size, and the
// second is two gzip members, one after the other, of which the last says only its own.
add("size/eight-times-the-greatest-and-says-it-is-short", multibase(saying(zeros(8 * MOST), LEAST)), null, "STATUS_LIST_UNDECODABLE");
add("size/two-members-of-the-greatest", multibase(Buffer.concat([zeros(MOST), zeros(MOST)])), null, "STATUS_LIST_UNDECODABLE");

// ── 2. How it is written (RFC 7515 §2: base64url with no padding, no white space, and one alphabet) ─────────────────

{
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const SPELLINGS = {
    padded: (one) => one + "=".repeat((4 - (one.length % 4)) % 4),
    "spare-bits-set": (one) => (one.length % 4 === 0 ? one : one.slice(0, -1) + ALPHABET[ALPHABET.indexOf(one.at(-1)) ^ 1]),
    "the-other-alphabet": (one) => one.replace(/-/g, "+").replace(/_/g, "/"),
    // Four of each, so that the padding a decoder adds by the text's length still comes out right.
    "spaces-in-it": (one) => `${one.slice(0, 2)}    ${one.slice(2)}`,
    "line-breaks-in-it": (one) => `${one.slice(0, 2)}\n\n\n\n${one.slice(2)}`,
  };
  // A list with a few entries set, made again until its text can be written in every way.
  let one;
  do {
    const bits = Buffer.alloc(LEAST);
    randomBytes(16).copy(bits);
    one = gzipSync(bits).toString("base64url");
  } while (Object.values(SPELLINGS).some((how) => how(one) === one));
  add("spelling/as-it-is", `u${one}`, LEAST);
  for (const [kind, how] of Object.entries(SPELLINGS)) add(`spelling/${kind}`, `u${how(one)}`, null, "STATUS_LIST_UNDECODABLE");
}

if (cases.length === 0) throw new Error(`${OUT} has every case already: a case is written once and never made again`);
const about =
  "Conformance cases for reading a status list (specs/holder-contract.md §4): how long it may be, and how its encodedList is written. " +
  "Each case is read at `at`, in Unix seconds, with the issuer's Ed25519 key from `keys`, in hex, by the list's own `issuer`. " +
  "A reader must take exactly those with `ok` true, and find `entries` entries in them. `reason` is @kashscript/attest's code, and another reader may name a refusal otherwise. " +
  "The greatest size, 1,048,576 bytes unpacked, is this project's reader's bound and not the format's: another reader may set its own, and then answers the cases past it by that one. " +
  "Each case was written once, by make-cases.mjs, which uses none of our packages. Every party is SAMPLE, and the keys were made for this file and thrown away.";
const all = [...written.cases, ...cases];
writeFileSync(OUT, `${JSON.stringify({ about, at: AT, keys: { ...written.keys, [ISSUER]: hex }, cases: all }, null, 2)}\n`);
console.log(`${cases.length} cases added: ${all.length} in all, ${all.filter((c) => c.ok).length} to be taken`);
