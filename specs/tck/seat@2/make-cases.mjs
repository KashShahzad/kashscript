// specs/tck/seat@2/make-cases.mjs — the conformance cases of specs/seat.md §11.
//
// Written from specs/seat.md, the files it links and the public standards it
// names, and from nothing else. It runs under Node 22 or later with Node's
// built-ins alone, reads no clock and no random bytes, and holds no private
// key: every key is the SHA-256 of a public label (§11.1). Run it with Node,
// not Bun (§11.1):
//
//     node make-cases.mjs        → writes cases.json beside this file
//
// Layout: 1 bytes and JSON · 2 keys and signatures · 3 the seat's formats ·
// 4 the passkey · 5 the ledger · 6 the day · 7 refusals · 8 the worked example
// of §10, checked as it is built · 9 the tck's own material (§11.3, §11.4) ·
// 10 the cases, kind by kind, in §11.5's order (`placed` last: its ledger
// reuses the evidence cases' rows) · 11 the file.

import {
  createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  sign as nodeSign, verify as nodeVerify,
} from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

function assert(ok, what) { if (!ok) throw new Error(`make-cases: ${what}`); }
/** The worked example's values are checked, never pasted in: a mismatch stops the run. */
function same(actual, expected, what) { assert(actual === expected, `${what}: made ${actual}, §10 says ${expected}`); }

// ── 1. Bytes and JSON (§0) ──────────────────────────────────────────────────

/** Strings (as UTF-8), arrays of byte values and buffers, joined. */
const bytes = (...parts) => Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p, "utf8") : Buffer.from(p))));
const sha256 = (...parts) => createHash("sha256").update(bytes(...parts)).digest();
const sha512 = (...parts) => createHash("sha512").update(bytes(...parts)).digest();
const hmacSha256 = (key, message) => createHmac("sha256", key).update(message).digest();
const hex = (b) => Buffer.from(b).toString("hex");
const fromHex = (h) => Buffer.from(h, "hex");
const b64 = (b) => Buffer.from(b).toString("base64"); //       RFC 4648 §4, padded: DSSE
const b64url = (b) => Buffer.from(b).toString("base64url"); // RFC 4648 §5, unpadded: WebAuthn, codes
const be = (n, length) => { const b = Buffer.alloc(length); b.writeUIntBE(n, 0, length); return b; };

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const plusMs = (instant, ms) => new Date(Date.parse(instant) + ms).toISOString();

/** RFC 8785 (§0): keys sorted by UTF-16 code units, strings and numbers as ECMAScript writes them. */
function jcs(v) {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean": return v ? "true" : "false";
    case "number": assert(Number.isFinite(v), "JCS: a number that is not finite"); return JSON.stringify(v);
    case "string": return JSON.stringify(v);
    case "object":
      if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
      return `{${Object.keys(v).sort().map((k) => {
        assert(v[k] !== undefined, `JCS: undefined at ${k}`);
        return `${JSON.stringify(k)}:${jcs(v[k])}`;
      }).join(",")}}`;
    default: throw new Error(`make-cases: JCS: ${typeof v} is not JSON`);
  }
}
const jcsBytes = (v) => Buffer.from(jcs(v), "utf8");

// ── 2. Keys and signatures (§0, §11.1) ──────────────────────────────────────

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58btc(b) {
  let n = BigInt(`0x${hex(b) || "0"}`);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const byte of b) { if (byte !== 0) break; s = `1${s}`; }
  return s;
}

/** An Ed25519 key: seed SHA-256(label), public key the JWK `x` of the PKCS#8 key (§11.1). */
const ED25519_PKCS8_PREFIX = fromHex("302e020100300506032b657004220420");
function ed25519Key(label) {
  const privateKey = createPrivateKey({ key: bytes(ED25519_PKCS8_PREFIX, sha256(label)), format: "der", type: "pkcs8" });
  const pub = Buffer.from(privateKey.export({ format: "jwk" }).x, "base64url");
  return {
    label, type: "Ed25519", privateKey, pub,
    did: `did:kash:${base58btc(pub)}`,
    didKey: `did:key:z${base58btc(bytes([0xed, 0x01], pub))}`, // did-kash.md §3
  };
}

/** A P-256 key: scalar SHA-256(label), read big-endian; public key from createECDH (§11.1). */
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const big = (b) => BigInt(`0x${hex(b) || "0"}`);
const be32 = (n) => fromHex(n.toString(16).padStart(64, "0"));
function p256Point(scalar32) { const ecdh = createECDH("prime256v1"); ecdh.setPrivateKey(scalar32); return ecdh.getPublicKey(); }
function p256Key(label) {
  const dBytes = sha256(label);
  const d = big(dBytes);
  assert(d > 0n && d < P256_N, `${label} gives no P-256 scalar`);
  const pub = p256Point(dBytes); // 65 bytes: 04 ‖ x ‖ y
  const compressed = bytes([pub[64] & 1 ? 0x03 : 0x02], pub.subarray(1, 33));
  const body = bytes([0x80, 0x24], compressed); // §0: a P-256 key's name
  return {
    label, type: "P-256", d, dBytes, pub, x: pub.subarray(1, 33), y: pub.subarray(33, 65),
    did: `did:kash:${base58btc(body)}`, didKey: `did:key:z${base58btc(body)}`,
  };
}

function modPow(base, e, m) {
  let r = 1n; base %= m;
  while (e > 0n) { if (e & 1n) r = (r * base) % m; base = (base * base) % m; e >>= 1n; }
  return r;
}
/** ES256 by hand, exactly as §11.1 writes it: the nonce from an HMAC, so it repeats; low-S. */
function es256(key, message) {
  const h = sha256(message);
  const z = big(h);
  const k = (big(hmacSha256(key.dBytes, h)) % (P256_N - 1n)) + 1n;
  const r = big(p256Point(be32(k)).subarray(1, 33)) % P256_N;
  let s = (modPow(k, P256_N - 2n, P256_N) * ((z + r * key.d) % P256_N)) % P256_N;
  if (s > (P256_N - 1n) / 2n) s = P256_N - s;
  assert(r !== 0n && s !== 0n, "ES256: r or s is 0");
  return { r, s };
}
/** A DER integer, big-endian and minimal: a leading 00 only before a byte of 80 or more. */
function derInteger(n) {
  let h = n.toString(16); if (h.length % 2) h = `0${h}`;
  let b = fromHex(h); if (b[0] & 0x80) b = bytes([0x00], b);
  return bytes([0x02, b.length], b);
}
const der = ({ r, s }) => { const body = bytes(derInteger(r), derInteger(s)); return bytes([0x30, body.length], body); };
const rawRS = ({ r, s }) => bytes(be32(r), be32(s));
const highS = ({ r, s }) => ({ r, s: P256_N - s });

function publicKeyObject(key) {
  return key.type === "Ed25519"
    ? createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64url(key.pub) }, format: "jwk" })
    : createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64url(key.x), y: b64url(key.y) }, format: "jwk" });
}
function verifies(key, message, signature) {
  return key.type === "Ed25519"
    ? nodeVerify(null, message, publicKeyObject(key), signature)
    : nodeVerify("sha256", message, { key: publicKeyObject(key), dsaEncoding: "der" }, signature);
}
/** Ed25519 (deterministic) or ES256 in DER; every signature is checked by Node before it is used. */
function signBytes(key, message, form = der) {
  const signature = key.type === "Ed25519" ? nodeSign(null, message, key.privateKey) : form(es256(key, message));
  const ok = key.type === "P-256" && form === rawRS
    ? nodeVerify("sha256", message, { key: publicKeyObject(key), dsaEncoding: "ieee-p1363" }, signature)
    : verifies(key, message, signature);
  assert(ok, `a signature by ${key.label} does not verify`);
  return signature;
}

/** DSSE v1 (§0): the PAE, and an envelope signed over JCS(body). */
function pae(type, body) {
  const t = Buffer.from(type, "utf8");
  return bytes(`DSSEv1 ${t.length} `, t, ` ${body.length} `, body);
}
function envelopeOfBytes(type, payload, key, keyid = key.did) {
  return { payloadType: type, payload: b64(payload), signatures: [{ keyid, sig: b64(signBytes(key, pae(type, payload))) }] };
}
const envelopeOf = (type, body, key, keyid) => envelopeOfBytes(type, jcsBytes(body), key, keyid);

// ── 3. The seat's formats (§1, §2, §3, §5) ──────────────────────────────────

const TYPE = {
  entry: "application/vnd.kash.ledger-entry+json",
  head: "application/vnd.kash.log-checkpoint+json",
};
const TAG = {
  part: "kash-seat-part-v1\n",
  statement: "kash-seat-statement-v1\n",
  row: "kash-ledger-row-v1\n",
  head: "kash-ledger-head-v1\n",
};
const taggedHash = (tag, v) => sha256(tag, jcs(v)); //                 TH(tag, v)
const leafHash = (tag, h32) => sha256([0x00], tag, h32); //            LEAF(tag, h)
const nodeHash = (left, right) => sha256([0x01], left, right); //      NODE(l, r)

/** §2: the code is HMAC-SHA256 under SHA-256(secretLabel) (§11.1) over every other member. */
const challengeCode = (secretLabel, fields) => b64url(hmacSha256(sha256(secretLabel), jcsBytes(fields)));
const challenge = (fields, secretLabel) => ({ ...fields, code: challengeCode(secretLabel, fields) });
const withoutCode = ({ code, ...rest }) => rest;

/** §1, challenge/1: the first form's code, over the statement's fields, never its carrier. */
function firstStatementCode(secretLabel, s) {
  const purpose = s.v === "seat-register/1" ? "register" : "sign-in";
  const input = { v: "challenge/1", purpose, establishment: s.establishment, seat: s.seat, origin: s.origin, nonce: s.nonce, issuedAt: s.issuedAt, until: s.until };
  if (purpose === "register") input.invitation = s.invitation;
  return b64url(hmacSha256(sha256(secretLabel), jcsBytes(input)));
}

/** §3. */
const partHashOf = (part, given) => hex(taggedHash(TAG.part, { part, challenge: given }));
function statementOrNull(v, carrier, origin, asked) {
  if (asked.length < 1 || asked.length > 8) return null; //             "A sign-in names between one and 8 parts."
  const parts = asked.map((a) => partHashOf(a.part, a.challenge)).sort();
  if (parts.some((h, i) => i > 0 && h === parts[i - 1])) return null; // "Two parts gave the same challenge."
  return { v, carrier, origin, parts };
}
function statementOf(v, carrier, origin, asked) {
  const s = statementOrNull(v, carrier, origin, asked);
  assert(s !== null, "statementOf refused a statement the generator needs");
  return s;
}
const passkeyChallengeFor = (s) => b64url(taggedHash(TAG.statement, s));
const firstPasskeyChallengeFor = (s) => b64url(sha256(jcs(s)));

/** §5.5. */
const mandateHashOf = (m) => hex(sha256(jcs(m)));
const entryIdOf = (envelope) => hex(sha256(Buffer.from(envelope.payload, "base64")));

/** §4.1: the user handle, from the establishment and 12 bytes (here given, never random). */
const userHandleFor = (establishment, twelve) => b64url(bytes(`${establishment}.${b64url(twelve)}`));

// ── 4. The passkey (§4) ─────────────────────────────────────────────────────

/** CBOR (RFC 8949), only what a COSE key or authenticator data needs. Maps are Maps, to keep the order written. */
function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
  return bytes([(major << 5) | 26], be(n, 4));
}
function cbor(v) {
  if (typeof v === "number") return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  if (typeof v === "string") { const b = Buffer.from(v, "utf8"); return bytes(cborHead(3, b.length), b); }
  if (Buffer.isBuffer(v)) return bytes(cborHead(2, v.length), v);
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  if (Array.isArray(v)) return bytes(cborHead(4, v.length), ...v.map(cbor));
  if (v instanceof Map) return bytes(cborHead(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
  throw new Error("make-cases: CBOR: unsupported value");
}
const cborTag = (tag, item) => bytes(cborHead(6, tag), item);

/** §4.5: COSE keys as an authenticator writes them. */
const coseEdDSA = (x) => cbor(new Map([[1, 1], [3, -8], [-1, 6], [-2, x]]));
const coseES256 = (x, y) => cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]));
/** RS256 is recognised and refused; this modulus is plainly not a key: 256 bytes from a label. */
const RSA_N = bytes(...[0, 1, 2, 3, 4, 5, 6, 7].map((i) => sha256(`seat@2 tck rsa modulus ${i}`)));
const coseRS256 = cbor(new Map([[1, 3], [3, -257], [-1, RSA_N], [-2, Buffer.from([0x01, 0x00, 0x01])]]));

/** A passkey: its key, credential id and COSE key, and the record a registration gives (§4.6). */
function passkeyOf(key, credentialIdBytes) {
  const alg = key.type === "Ed25519" ? "EdDSA" : "ES256";
  const coseBytes = alg === "EdDSA" ? coseEdDSA(key.pub) : coseES256(key.x, key.y);
  return { key, alg, credentialIdBytes, coseBytes, record: { credentialId: b64url(credentialIdBytes), alg, cose: b64url(coseBytes), did: key.did } };
}

const FLAG = { UP: 0x01, UV: 0x04, AT: 0x40, ED: 0x80 };
/** §4.3: rpIdHash ‖ flags ‖ signCount ‖ [AAGUID ‖ length ‖ credential id ‖ COSE key] ‖ [extensions]. */
function authenticatorData({ rpId, flags, signCount, credential, extensions, trailing }) {
  const parts = [sha256(rpId), [flags], be(signCount, 4)];
  if (credential) parts.push(Buffer.alloc(16), be(credential.id.length, 2), credential.id, credential.cose);
  if (extensions) parts.push(extensions);
  if (trailing) parts.push(trailing);
  return bytes(...parts);
}
/** Client data's exact bytes, in the order a browser writes the members. */
const clientData = (fields) => Buffer.from(JSON.stringify(fields), "utf8");

/** §4.7: an assertion by a passkey, over authenticatorData ‖ SHA-256(clientDataJSON). */
function assertionBy(pk, passkeyChallenge, o = {}) {
  const ad = authenticatorData({ rpId: o.rpId ?? RP_ID, flags: o.flags ?? (FLAG.UP | FLAG.UV), signCount: 1 });
  const cd = clientData({ type: o.type ?? "webauthn.get", challenge: o.clientChallenge ?? passkeyChallenge, origin: o.origin ?? ORIGIN, crossOrigin: o.crossOrigin ?? false, ...o.extra });
  const signature = signBytes(pk.key, bytes(ad, sha256(cd)), o.form);
  return { credentialId: o.credentialId ?? pk.record.credentialId, authenticatorData: b64url(ad), clientDataJSON: b64url(cd), signature: b64url(o.tamper ? o.tamper(signature) : signature) };
}
/** §4.6: a registration, attestation "none": nothing is signed. */
function registrationBy(pk, passkeyChallenge, o = {}) {
  const cose = o.authCose ?? pk.coseBytes;
  const ad = authenticatorData({
    rpId: o.rpId ?? RP_ID, flags: o.flags ?? (FLAG.UP | FLAG.UV | FLAG.AT), signCount: 0,
    credential: o.noCredential ? null : { id: pk.credentialIdBytes, cose }, extensions: o.extensions, trailing: o.trailing,
  });
  const cd = clientData({ type: o.type ?? "webauthn.create", challenge: o.clientChallenge ?? passkeyChallenge, origin: o.origin ?? ORIGIN, crossOrigin: o.crossOrigin ?? false, ...o.extra });
  return {
    credentialId: o.credentialId ?? pk.record.credentialId,
    publicKeyCose: o.publicKeyCose ?? b64url(cose),
    alg: o.alg ?? (pk.alg === "EdDSA" ? -8 : -7),
    authenticatorData: o.padAuthenticatorData ? b64url(ad) + "=".repeat((3 - (ad.length % 3)) % 3) : b64url(ad),
    clientDataJSON: o.padClientData ? b64url(cd) + "=".repeat((3 - (cd.length % 3)) % 3) : b64url(cd),
  };
}

// ── 5. The ledger (§6) ──────────────────────────────────────────────────────

const ZERO64 = "0".repeat(64);
/** §11.3: a host's signature on a row, in a case: 128 hex characters that are plainly not a signature. */
const rowSignature = (i) => `ed25519:${hex(sha512(`seat@2 tck row signature ${i}`))}`;
const rowOf = ({ entry, establishment, stepIndex, hostKey, claimedAt, signature }) =>
  ({ sessionId: `ledger:${establishment}`, stepIndex, actorDid: hostKey, payloadMutation: { entry, claimedAt }, signature });
/** §6.1: SHA-256(UTF-8(JCS(row)) ‖ UTF-8(previousHash)); every row here is printable ASCII. */
function rowHashOf(row, previousHash) {
  const text = jcs(row);
  assert(/^[\x20-\x7e]*$/.test(text), "a row that is not printable ASCII");
  return hex(sha256(text, previousHash));
}
const rowLeafOf = (rowHash) => leafHash(TAG.row, fromHex(rowHash));
const headLeafOf = (payloadSha256) => leafHash(TAG.head, fromHex(payloadSha256));

/** RFC 9162 §2.1: the tree's hash, a path, and a consistency proof. */
function splitOf(n) { let k = 1; while (k * 2 < n) k *= 2; return k; } // the largest power of two below n
function mth(leaves) {
  if (leaves.length === 1) return leaves[0];
  const k = splitOf(leaves.length);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
function auditPath(m, leaves) {
  if (leaves.length === 1) return [];
  const k = splitOf(leaves.length);
  return m < k
    ? [...auditPath(m, leaves.slice(0, k)), mth(leaves.slice(k))]
    : [...auditPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}
function subproof(m, leaves, whole) {
  if (m === leaves.length) return whole ? [] : [mth(leaves)];
  const k = splitOf(leaves.length);
  return m <= k
    ? [...subproof(m, leaves.slice(0, k), whole), mth(leaves.slice(k))]
    : [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
}
const consistencyProof = (m, leaves) => (m === leaves.length ? [] : subproof(m, leaves, true));

/** A ledger's tree over its rows' hashes (§6.2). */
class Tree {
  constructor(rowHashes) { this.rowHashes = rowHashes; this.leaves = rowHashes.map(rowLeafOf); }
  root(n) { return hex(mth(this.leaves.slice(0, n))); }
  head(n) { return { treeSize: n, rootHash: this.root(n) }; }
  path(index, n) { return auditPath(index, this.leaves.slice(0, n)).map(hex); }
  extension(from, to) { return consistencyProof(from, this.leaves.slice(0, to)).map(hex); }
}
/** §6.3: the head of n rows, every member fixed by the rows. */
const headPayloadOf = (tree, hostDid, n) => ({
  format: "kashscript-log-checkpoint/1",
  logId: `${hostDid}/log/ledger`,
  treeSize: n,
  rootHash: tree.root(n),
  timestampUnix: 0,
  previous: n === 1 ? null : tree.head(n - 1),
});
const headEnvelope = (tree, hostKey, n) => envelopeOf(TYPE.head, headPayloadOf(tree, hostKey.did, n), hostKey);
const payloadSha256Of = (envelope) => hex(sha256(Buffer.from(envelope.payload, "base64")));

/**
 * A ledger of real entries (§6.1, §11.4). Each row is a spec { body, signer, keyid?, noAfter?,
 * claimedAt?, signature? }; every row but the first names `after`, the head of the rows before it,
 * unless `noAfter`. Rows are claimed one minute apart from `start` unless a row says otherwise.
 */
function buildLedger({ hostKey, establishment, start, rows: specs }) {
  const rows = [];
  let t = Date.parse(start);
  for (const [i, spec] of specs.entries()) {
    const body = { ...spec.body };
    if (i > 0 && !spec.noAfter) body.after = new Tree(rows.map((r) => r.hash)).head(i);
    const envelope = envelopeOf(spec.payloadType ?? TYPE.entry, body, spec.signer, spec.keyid);
    if (i > 0) t = spec.claimedAt ? Date.parse(spec.claimedAt) : t + MIN;
    const claimedAt = new Date(t).toISOString();
    const previousHash = i === 0 ? ZERO64 : rows[i - 1].hash;
    const signature = spec.signature ?? rowSignature(i);
    const hash = rowHashOf(rowOf({ entry: envelope, establishment, stepIndex: i, hostKey: hostKey.did, claimedAt, signature }), previousHash);
    rows.push({ body, envelope, claimedAt, previousHash, signature, hash });
  }
  const tree = new Tree(rows.map((r) => r.hash));
  return {
    rows, tree,
    head: (n = rows.length) => tree.head(n),
    headEnvelope: (n) => headEnvelope(tree, hostKey, n),
    /** §7: a placed entry, its path in the head of n rows. */
    placed: (i, n = rows.length) => ({
      entry: rows[i].envelope,
      at: { stepIndex: i, claimedAt: rows[i].claimedAt, previousHash: rows[i].previousHash, signature: rows[i].signature, path: tree.path(i, n) },
    }),
  };
}

// ── 6. The day (§8) ─────────────────────────────────────────────────────────

const dayFormats = new Map();
function dayFormat(zone) {
  if (!dayFormats.has(zone)) {
    dayFormats.set(zone, new Intl.DateTimeFormat("en-US", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit", hourCycle: "h23" }));
  }
  return dayFormats.get(zone);
}
function zoneKnown(zone) { try { dayFormat(zone); return true; } catch { return false; } }
function dayOf(ms, zone) {
  const p = Object.fromEntries(dayFormat(zone).formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}`;
}
function isDay(day) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  return !!m && new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).toISOString().slice(0, 10) === day;
}
function dayEndsAt(day, zone) {
  if (!isDay(day)) return null; // DAY_SHAPE
  const [y, m, d] = day.split("-").map(Number);
  const t0 = Date.UTC(y, m - 1, d);
  let lo = t0 + 9 * HOUR; //  never past the day there
  let hi = t0 + 37 * HOUR; // always past it
  while (hi - lo > 1) { const mid = Math.floor((lo + hi) / 2); if (dayOf(mid, zone) <= day) lo = mid; else hi = mid; }
  return new Date(lo).toISOString();
}
function dayStartsAt(day, zone) {
  if (!isDay(day)) return null;
  const [y, m, d] = day.split("-").map(Number);
  const before = new Date(Date.UTC(y, m - 1, d - 1)).toISOString().slice(0, 10);
  return plusMs(dayEndsAt(before, zone), 1);
}
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
function isDayEnd(v) {
  if (typeof v !== "string" || !ISO_INSTANT.test(v)) return false;
  const ms = Date.parse(v);
  if (Number.isNaN(ms) || new Date(ms).toISOString() !== v) return false;
  const t = new Date(ms);
  return t.getUTCMilliseconds() === 999 && t.getUTCSeconds() === 59 && [14, 29, 44, 59].includes(t.getUTCMinutes());
}
const endsADayIn = (v, zone) => isDayEnd(v) && dayEndsAt(dayOf(Date.parse(v), zone), zone) === v;
const zoneNow = (zones) => (zones.length ? zones[zones.length - 1].zone : "UTC");
function zoneAt(zones, at) {
  let zone = "UTC";
  for (const s of zones) if (Date.parse(s.from) <= Date.parse(at)) zone = s.zone;
  return zone;
}
function readDay(v, zones) {
  const tried = new Set();
  for (const zone of [...zones.map((s) => s.zone).reverse(), "UTC"]) {
    if (tried.has(zone) || !zoneKnown(zone)) continue;
    tried.add(zone);
    if (endsADayIn(v, zone)) return dayOf(Date.parse(v), zone);
  }
  const now = zoneKnown(zoneNow(zones)) ? zoneNow(zones) : "UTC";
  return dayOf(Date.parse(v), now);
}

// ── 7. Refusals (§9) and what evidence cannot show (§7) ─────────────────────

const SEAT_REFUSALS = {
  CHALLENGE_NOT_FOR_PART: "refusal.passkey-elsewhere",
  CHALLENGE_SHAPE: "refusal.sign-in-again",
  DAY_SHAPE: "refusal.day",
  HEAD_NOT_HELD: "refusal.head-first",
  HEAD_NOT_THIS_LEDGERS: "refusal.ledger-not-as-seen",
  LEDGER_CHANGED: "refusal.ledger-not-as-seen",
  LEDGER_SHORTER: "refusal.ledger-not-as-seen",
  PASSKEY_ALG_REFUSED: "refusal.passkey-kind",
  PASSKEY_CHALLENGE: "refusal.passkey-elsewhere",
  PASSKEY_CREDENTIAL: "refusal.passkey-kind",
  PASSKEY_KEY: "refusal.passkey-kind",
  PASSKEY_MISSING: "refusal.passkey-missing",
  PASSKEY_NOT_VERIFIED: "refusal.not-signed",
  PASSKEY_NO_CREDENTIAL: "refusal.passkey-kind",
  PASSKEY_ORIGIN: "refusal.passkey-elsewhere",
  PASSKEY_OTHER: "refusal.passkey-other",
  PASSKEY_RP: "refusal.passkey-elsewhere",
  PASSKEY_SIGNATURE: "refusal.not-signed",
  PASSKEY_UNREADABLE: "refusal.passkey-kind",
  PASSKEY_WRONG_CEREMONY: "refusal.passkey-elsewhere",
  ROW_NOT_WHAT_WAS_SIGNED: "refusal.ledger-not-as-seen",
  SIGN_IN_NOT_FRESH: "refusal.sign-in-again",
  SIGN_IN_SEAT: "refusal.passkey-other",
  STATEMENT_NOT_THIS_DEVICE: "refusal.sign-in-again",
  STATEMENT_SHAPE: "refusal.sign-in-again",
};
const WORDS_EN = {
  "refusal.passkey-elsewhere": "This passkey was asked for somewhere other than this business's own address. Open the business's address and use the passkey made there.",
  "refusal.passkey-kind": "This passkey is of a kind this system cannot check. Make a new one on this device, or use another device.",
  "refusal.passkey-missing": "The passkey gave nothing back: the request was cancelled or ran out of time. Try again.",
  "refusal.passkey-other": "Another passkey answered than this seat's. Use the passkey this seat was made with.",
  "refusal.not-signed": "The passkey's signature does not check, so nothing was recorded. Try again.",
  "refusal.sign-in-again": "Your sign-in is over, or too old for this. Sign in again with your passkey.",
  "refusal.ledger-not-as-seen": "This business's ledger is not what this device saw before: something in it is missing or changed. Keep this device's copy and tell the owner. A stop is still taken.",
  "refusal.day": "That is not a day, as 2027-02-28.",
  "refusal.head-first": "This screen fell out of step with the ledger. Try again.",
};
const EVIDENCE_LIMIT = "Each signature is checked here, by the key that made it, back to the seat it was taken with, each passkey it took since, and the mandate it was granted, and each is a row of the ledger this device holds its host to. A passkey another seat put in a seat's place counts as that seat's, and signs only after its wait; one the owner's recovery put in place, which the host signs itself, counts as the owner's after its wait. Either is marked for good. What evidence cannot show is that nothing ended the seat or its mandate, or halted or replaced a passkey, before or after the signature: a host chooses the rows it shows, and can hide a row that would show it; and the device checks placement and signatures, never admission, so a row the ledger refused — a take, a link, a grant or a signature — may be shown as if admitted, passing only if the host wrote it into the ledger, where it is for good, for anyone checking it to refuse. Leaving rows out never changes whom a row the ledger admitted is answered by. The chain ends at the ledger's opening, signed by its host's key on the organisation's mandate: the organisation's own key is not in the ledger.";

// ── 8. The worked example (§10), built and checked ──────────────────────────

const ORIGIN = "https://acme.example";
const RP_ID = "acme.example";
const EST = "est_0123456789abcdef01234567";
const OTHER_PART = "https://sign.other.example";
const OTHER_EST = "est_fedcba9876543210fedcba98";

const W = {
  host: ed25519Key("seat@2 worked example host"),
  org: ed25519Key("seat@2 worked example organisation"),
  device: p256Key("seat@2 worked example device"),
  hostSecret: "seat@2 worked example host secret",
  otherSecret: "seat@2 worked example other part secret",
};
W.passkey = passkeyOf(ed25519Key("seat@2 worked example passkey"), sha256("seat@2 worked example credential").subarray(0, 16));
// §10.1 names no credential id for the second passkey; its COSE key is all a case reads.
W.passkeyEs = passkeyOf(p256Key("seat@2 worked example passkey es256"), W.passkey.credentialIdBytes);

same(W.host.did, "did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT", "§10.1 host");
same(W.org.did, "did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD", "§10.1 organisation");
same(W.device.did, "did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV", "§10.1 device");
same(hex(W.device.pub), "0444a75470afc694c09fa35ed9213a1a66bf798f62ed3bbc38f6f619e0ff42fcd6d542d94b689b2b6a122449b325440a210e9ef49d85c45f5c8cf971709a25c741", "§10.1 device key");
same(W.passkey.record.did, "did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR", "§10.1 passkey");
same(W.passkey.record.cose, "pAEBAycgBiFYIBWC-YnHBOmqLYiWbWi0SIzIzwLxCIqftNbBxjL6E8gA", "§10.1 passkey COSE");
same(W.passkey.record.credentialId, "Yty4NvCNVZNXJQRNHP90yA", "§10.1 credential id");
same(hex(W.passkeyEs.key.pub), "04dfedf86ccc691db998f6cdbf98ebb4d6bd50e60b1199fee843d4f7b771b0163b510ee626749d2a90cc6657b38724f40824bfaeeb02d8f99e609dc69c3841d55f", "§10.1 second passkey key");
same(hex(W.passkeyEs.coseBytes), "a5010203262001215820dfedf86ccc691db998f6cdbf98ebb4d6bd50e60b1199fee843d4f7b771b0163b225820510ee626749d2a90cc6657b38724f40824bfaeeb02d8f99e609dc69c3841d55f", "§10.1 second passkey COSE");
same(W.passkeyEs.record.did, "did:kash:DnaexjQo6otPxwSgb6zCoxubCmccL4d8QhwV8GhBbTYpEWrv", "§10.1 second passkey");
same(hex(sha256(RP_ID)), "54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a", "§10.1 rpIdHash");

// §10.2: two parts' challenges.
W.A = challenge({
  v: "challenge/2", purpose: "sign-in", part: ORIGIN, establishment: EST, origin: ORIGIN,
  nonce: b64url(sha256("seat@2 worked example nonce A")), issuedAt: "2027-02-28T09:00:00.000Z", until: "2027-02-28T09:05:00.000Z",
}, W.hostSecret);
W.B = challenge({
  v: "challenge/2", purpose: "sign-in", part: OTHER_PART, establishment: OTHER_EST, origin: ORIGIN,
  nonce: b64url(sha256("seat@2 worked example nonce B")), issuedAt: "2027-02-28T09:00:01.000Z", until: "2027-02-28T09:05:01.000Z",
}, W.otherSecret);
same(W.A.nonce, "NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y", "§10.2 nonce A");
same(jcs(withoutCode(W.A)), `{"establishment":"est_0123456789abcdef01234567","issuedAt":"2027-02-28T09:00:00.000Z","nonce":"NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y","origin":"https://acme.example","part":"https://acme.example","purpose":"sign-in","until":"2027-02-28T09:05:00.000Z","v":"challenge/2"}`, "§10.2 code input");
same(W.A.code, "idnCmZ6cQFJgViE47Puz80lQxFFAnrg95Lke9D5QVro", "§10.2 code A");
same(W.B.nonce, "8cK_iuvVv2n-kFRbeTpON7HLU6XnT8Xll8BaR-Y6yu0", "§10.2 nonce B");
same(W.B.code, "idQFzOqa5EKtm_9PjzaZjb28zRzN_pZU4K5xpMVLoHs", "§10.2 code B");

// §10.3: the statement.
W.asked = [{ part: ORIGIN, challenge: W.A }, { part: OTHER_PART, challenge: W.B }];
same(jcs({ part: ORIGIN, challenge: W.A }), `{"challenge":{"code":"idnCmZ6cQFJgViE47Puz80lQxFFAnrg95Lke9D5QVro","establishment":"est_0123456789abcdef01234567","issuedAt":"2027-02-28T09:00:00.000Z","nonce":"NwYAFBK-AxaiUEvuk0tzvSeemonKU9hSPSFd1peP26Y","origin":"https://acme.example","part":"https://acme.example","purpose":"sign-in","until":"2027-02-28T09:05:00.000Z","v":"challenge/2"},"part":"https://acme.example"}`, "§10.3 part A's bytes");
same(partHashOf(ORIGIN, W.A), "2552e1ec2a52f1a97104bf2c03fc91b4765fe845552c38d0d8f50e4ab9043d8c", "§10.3 part hash A");
same(partHashOf(OTHER_PART, W.B), "7e50450baf028205bcbfec6e1e75a56a90586ed36d75127f0a09e9e04e5e260c", "§10.3 part hash B");
W.statement = statementOf("seat-sign-in/2", W.device.did, ORIGIN, W.asked);
same(jcs(W.statement), `{"carrier":"did:kash:DnaenHH8MZjFeuqRoB4Vrx7ZYMoAsrbbZgpZwPivSyCNFRaV","origin":"https://acme.example","parts":["2552e1ec2a52f1a97104bf2c03fc91b4765fe845552c38d0d8f50e4ab9043d8c","7e50450baf028205bcbfec6e1e75a56a90586ed36d75127f0a09e9e04e5e260c"],"v":"seat-sign-in/2"}`, "§10.3 statement");
W.passkeyChallenge = passkeyChallengeFor(W.statement);
same(W.passkeyChallenge, "u1LC7PArSZCQ6TIePjcK03J0nKskCwXVnIW-uJi81Lw", "§10.3 passkey challenge");

// §10.4: the passkey's signature.
W.assertion = assertionBy(W.passkey, W.passkeyChallenge);
same(hex(Buffer.from(W.assertion.authenticatorData, "base64url")), "54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a0500000001", "§10.4 authenticatorData");
same(W.assertion.authenticatorData, "VGZ8x75iZfakzf4lucidUq6ngXxOVwy2eP7sV8I_SmoFAAAAAQ", "§10.4 authenticatorData, base64url");
same(Buffer.from(W.assertion.clientDataJSON, "base64url").toString("utf8"), `{"type":"webauthn.get","challenge":"u1LC7PArSZCQ6TIePjcK03J0nKskCwXVnIW-uJi81Lw","origin":"https://acme.example","crossOrigin":false}`, "§10.4 clientDataJSON");
same(hex(bytes(Buffer.from(W.assertion.authenticatorData, "base64url"), sha256(Buffer.from(W.assertion.clientDataJSON, "base64url")))), "54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a05000000011c894db066fbda602776b315f9f08ce7c26e8bb3554c84353d6b860d16a5268a", "§10.4 signed message");
same(W.assertion.signature, "83LIPVQ7r17JHSElTjur20wBTRGYY_QRhwxhy1YYcDCfK2O26LXIbEyuaYTg2Gs0Uen58hGPB7X2cQvPQ9q0AA", "§10.4 signature");

// §10.5: the registration.
W.R = challenge({
  v: "challenge/2", purpose: "register", part: ORIGIN, establishment: EST, origin: ORIGIN,
  nonce: b64url(sha256("seat@2 worked example nonce R")), issuedAt: "2027-02-28T09:00:00.000Z", until: "2027-02-28T09:05:00.000Z",
  invitation: "inv_00000000000000000000b001",
}, W.hostSecret);
same(W.R.nonce, "G7cW_dzYyhCqa2gVzVOJEnPUvg61zHxwapTn19zvNIw", "§10.5 nonce R");
same(W.R.code, "rI9J_AjC2QuKPP9GKib9AL-Q6ypst4kDtQ0by6NxZp4", "§10.5 code");
W.registerStatement = statementOf("seat-register/2", W.device.did, ORIGIN, [{ part: ORIGIN, challenge: W.R }]);
same(W.registerStatement.parts[0], "8e23461d9cc46a950ff1642691075531d4727bd79df0088cc6b6480c3fafbed7", "§10.5 part hash");
W.registerChallenge = passkeyChallengeFor(W.registerStatement);
same(W.registerChallenge, "VRT8LqXCMywydwtdrCWwAHlbCmz7ZplslEtCbo9s-RA", "§10.5 passkey challenge");
W.registration = registrationBy(W.passkey, W.registerChallenge);
same(hex(Buffer.from(W.registration.authenticatorData, "base64url")), "54667cc7be6265f6a4cdfe25b9c89d52aea7817c4e570cb678feec57c23f4a6a450000000000000000000000000000000000000000001062dcb836f08d55935725044d1cff74c8a40101032720062158201582f989c704e9aa2d88966d68b4488cc8cf02f1088a9fb4d6c1c632fa13c800", "§10.5 authenticatorData");
same(Buffer.from(W.registration.clientDataJSON, "base64url").toString("utf8"), `{"type":"webauthn.create","challenge":"VRT8LqXCMywydwtdrCWwAHlbCmz7ZplslEtCbo9s-RA","origin":"https://acme.example","crossOrigin":false}`, "§10.5 clientDataJSON");

// §10.6: three rows, their tree and a head. The host's signatures on the rows are the host's own
// (§1, §6.1): §10.6 gives them, and the device only hashes them, so they are inputs here.
const W_ROW_SIGNATURES = [
  "ed25519:8c21e071c4f6c9c521d1dac9d05b4b7e288669d8ba25440eeaf31afdbe922af2423156467150e2369413c2d917b5b41db539d6a92a2d723d3ef13516b324d001",
  "ed25519:ce1419c02fee8fde189bec859cdf200d0ced4ff21b78af44b0f51e8ef4b77519c650258dd0aacb5037ef081daffd38df5d375a786b0dae80a6ff8f5ea8609e0c",
  "ed25519:ff381703ca93c5a124f0f80e0d26950adc244b2bf9a3c1ad9c7cd23322e8ef88d7326762bff08f04ebfa5d95bbbfe350911053e6f2f5a3ac212cbf8321df060c",
];
const W_OBJ = { kind: "example", id: "obj_1" };
const wHostBody = (act, more = {}) => ({
  v: "ledger-entry/2", establishment: EST, act: { name: act, version: 1 }, actor: { kind: "host", key: W.host.did },
  principal: W.org.did, mandate: null, rule: null, objects: [], ...more,
});
W.ledger = buildLedger({
  hostKey: W.host, establishment: EST, start: "2027-02-28T08:00:00.000Z",
  rows: [
    { body: wHostBody("example.open"), signer: W.host, signature: W_ROW_SIGNATURES[0] },
    { body: wHostBody("example.note", { objects: [W_OBJ], text: "first" }), signer: W.host, claimedAt: "2027-02-28T08:10:00.000Z", signature: W_ROW_SIGNATURES[1] },
    { body: wHostBody("example.note", { objects: [W_OBJ], text: "second" }), signer: W.host, claimedAt: "2027-02-28T08:20:00.000Z", signature: W_ROW_SIGNATURES[2] },
  ],
});
{
  const L = W.ledger;
  same(Buffer.from(L.rows[0].envelope.payload, "base64").toString("utf8"), `{"act":{"name":"example.open","version":1},"actor":{"key":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","kind":"host"},"establishment":"est_0123456789abcdef01234567","mandate":null,"objects":[],"principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","rule":null,"v":"ledger-entry/2"}`, "§10.6 row 0 body");
  same(L.rows[0].envelope.signatures[0].sig, "0KaG1FjXXHUK/gfpKIiXdDE4f8LDytur3XmfL7bzBiKxKIYn9/qaIYQtZseNA/VoDegA9Mn0RaQ41ihycp+qCA==", "§10.6 row 0 DSSE signature");
  same(L.rows[1].envelope.signatures[0].sig, "yaqKVxPAuWAbCVwePXGMsVhiMXeyqE/k3r8Zdn+lwBmoeQbSO6amBZBL/CEB8BW0lmkngp3Oey02TUCTBdc+Dg==", "§10.6 row 1 DSSE signature");
  same(L.rows[2].envelope.signatures[0].sig, "LdYBDqjQPcXJFcHigNso4CLqhWFJgP7aUF5/yUrHXGgAPoMgiF+eNZGVL4qH/6y5lc4nhHrR8k+OITwmU65KDw==", "§10.6 row 2 DSSE signature");
  same(entryIdOf(L.rows[0].envelope), "f6dd08e47b3ed1deff7a913d88023dffacf5bc79bf5e8c6970ef19984843c510", "§10.6 row 0 entry id");
  same(entryIdOf(L.rows[1].envelope), "b56f41884b906b1b9c8dcfba0ee253705157afdd0a471b0a91bdf4c9b32c236d", "§10.6 row 1 entry id");
  same(entryIdOf(L.rows[2].envelope), "c389f25b2c7f9fef2644be202fd76ba4443818d287bd186b6296d8ae83a618c1", "§10.6 row 2 entry id");
  same(L.rows.map((r) => r.hash).join(" "), "7f87c3a726a3fc7f2abe0c2b8c677cb4a6e5d7b224e38f17d78beb13375ba1c1 15772961659e902490a5739b31b220240556c17036890ac947932645ec3277c4 aeab06f9c6c1a748888fa023727548c8152fa79d62abab40fc40e7b710263a82", "§10.6 row hashes");
  same(L.tree.leaves.map(hex).join(" "), "45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd 0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9 296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7", "§10.6 leaves");
  same([1, 2, 3].map((n) => L.tree.root(n)).join(" "), "45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9 acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18", "§10.6 roots");
  same(JSON.stringify([0, 1, 2].map((i) => L.tree.path(i, 3))), JSON.stringify([
    ["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"],
    ["45a54dad031a5acb6fc7d2f319ec5a6e5a2b5d9f2946fddedfd939b228a9a3cd", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"],
    ["aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9"],
  ]), "§10.6 paths");
  same(JSON.stringify([L.tree.extension(1, 2), L.tree.extension(1, 3), L.tree.extension(2, 3)]), JSON.stringify([
    ["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9"],
    ["0f2bf9a954fc8459c3d4b020487774298c436e9b750cdeac09c06810db391ab9", "296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"],
    ["296a4f44b5843d973d7e944eb648c086637e1039749709bdf484cbc98c2c44b7"],
  ]), "§10.6 extensions");
  W.head3 = L.headEnvelope(3);
  same(Buffer.from(W.head3.payload, "base64").toString("utf8"), `{"format":"kashscript-log-checkpoint/1","logId":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT/log/ledger","previous":{"rootHash":"aa351b51e0dde94a9901098c19a392f0f1dc191664c9584e09fec836a7753ce9","treeSize":2},"rootHash":"acb6849fd702e7bb8de5074bbc13c2a04a554ab969e3ed8c7cb7940415005e18","timestampUnix":0,"treeSize":3}`, "§10.6 head payload");
  same(W.head3.signatures[0].sig, "G8uva4r1GOizW01Es2EQNWAqcdcVD6zF1dNE868I2bVyqdf4axqs5fKOOq3LXLR9ADwhCMAWBcZxlPPq5e6JCQ==", "§10.6 head signature");
  same(payloadSha256Of(W.head3), "8417eed77ebd32473c9e993f52ca5968b709d7d97526807cd35c617ebaea06bf", "§10.6 payloadSha256");
  same(hex(headLeafOf(payloadSha256Of(W.head3))), "dc796181147d1736d31205a0ecb126c654863ef940980bf963c19e90085cd7d3", "§10.6 head leaf");
}

// §10.7: the seat's entry. Its envelope is signed here by the deterministic ES256 of §11.1.
W.seatActBody = {
  v: "ledger-entry/2", establishment: EST, act: { name: "example.act", version: 1 },
  actor: { kind: "seat", seat: "seat_00000000000000000000a001", key: W.passkey.record.did, device: W.device.did },
  principal: W.org.did, mandate: null, rule: null, objects: [W_OBJ], after: W.ledger.head(3),
  ceremony: { signIn: { statement: W.statement, assertion: W.assertion, challenge: W.A } },
};
same(jcsBytes(W.seatActBody).length, 1616, "§10.7 body length");
W.seatAct = envelopeOf(TYPE.entry, W.seatActBody, W.device);
same(entryIdOf(W.seatAct), "df19ff7e487bb2bcee95ce93860d636858e73c2a381318e8bd0437789ddbfb7e", "§10.7 entry id");

// §10.8: a work mandate.
W.mandate = {
  v: "work-mandate/1", id: `${W.org.did}/mandate/m-00000000000000000000c001`, principal: W.org.did,
  delegate: { key: W.passkey.record.did, kind: "seat", role: "member" }, scope: { acts: ["example.act"] },
  dates: { from: "2027-02-28T09:00:00.000Z", until: plusMs("2027-02-28T09:00:00.000Z", 366 * DAY) },
};
same(jcs(W.mandate), `{"dates":{"from":"2027-02-28T09:00:00.000Z","until":"2028-02-29T09:00:00.000Z"},"delegate":{"key":"did:kash:2SyPzU7bAnZ52qDvDdfDpBwxJYbRB7LzPfkRyRo5NvFR","kind":"seat","role":"member"},"id":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD/mandate/m-00000000000000000000c001","principal":"did:kash:8KBFMhmpDhqHVDJmcKnWFY5VMVqJL3SmHzxSxL1vtJmD","scope":{"acts":["example.act"]},"v":"work-mandate/1"}`, "§10.8 mandate");
same(mandateHashOf(W.mandate), "5431b6e077fbd164da255956c9cfb3ae0c9c9cdac12a840ad06ab5679d9d936c", "§10.8 mandate hash");

// §10.9: days, as the table gives them (zone, day, slug); checked when the day-end cases are made.
const W_DAYS = [
  ["kathmandu", "Asia/Kathmandu", "2027-02-28", "2027-02-28T18:14:59.999Z", "2027-02-27T18:15:00.000Z"],
  ["kolkata", "Asia/Kolkata", "2027-02-28", "2027-02-28T18:29:59.999Z", "2027-02-27T18:30:00.000Z"],
  ["karachi", "Asia/Karachi", "2027-02-28", "2027-02-28T18:59:59.999Z", "2027-02-27T19:00:00.000Z"],
  ["chatham-summer", "Pacific/Chatham", "2027-02-28", "2027-02-28T10:14:59.999Z", "2027-02-27T10:15:00.000Z"],
  ["chatham-winter", "Pacific/Chatham", "2027-07-15", "2027-07-15T11:14:59.999Z", "2027-07-14T11:15:00.000Z"],
  ["st-johns", "America/St_Johns", "2027-02-28", "2027-03-01T03:29:59.999Z", "2027-02-28T03:30:00.000Z"],
  ["london-spring", "Europe/London", "2027-03-28", "2027-03-28T22:59:59.999Z", "2027-03-28T00:00:00.000Z"],
  ["london-autumn", "Europe/London", "2027-10-31", "2027-10-31T23:59:59.999Z", "2027-10-30T23:00:00.000Z"],
  ["kiritimati", "Pacific/Kiritimati", "2027-02-28", "2027-02-28T09:59:59.999Z", "2027-02-27T10:00:00.000Z"],
  ["pago-pago", "Pacific/Pago_Pago", "2027-02-28", "2027-03-01T10:59:59.999Z", "2027-02-28T11:00:00.000Z"],
  ["utc", "UTC", "2027-02-28", "2027-02-28T23:59:59.999Z", "2027-02-28T00:00:00.000Z"],
];
const W_ZONES = [{ zone: "Asia/Kathmandu", from: "2026-12-01T00:00:00.000Z" }, { zone: "Asia/Tokyo", from: "2027-01-15T00:00:00.000Z" }];

// §10.10: the first form, and a user handle.
W.firstStatement = {
  v: "seat-sign-in/1", establishment: EST, seat: "seat_1", carrier: "did:kash:x", origin: ORIGIN,
  nonce: "n", issuedAt: "2027-02-28T09:00:00.000Z", until: "2027-02-28T09:05:00.000Z", code: "c",
};
same(firstPasskeyChallengeFor(W.firstStatement), "keGCYxVAgERnUkL_tR2Kan_DJHsxbaWI_r7ruo3cfM0", "§10.10 first form");
W.userHandle = userHandleFor(EST, Buffer.alloc(12));
same(W.userHandle, "ZXN0XzAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Ny5BQUFBQUFBQUFBQUFBQUFB", "§10.10 user handle");

// ── 9. The tck's own material (§11.3, §11.4) ────────────────────────────────

const TCK = {
  host: ed25519Key("seat@2 tck host"),
  org: ed25519Key("seat@2 tck organisation"),
  otherHost: ed25519Key("seat@2 tck other host"),
  helper: ed25519Key("seat@2 tck helper"),
  hostSecret: "seat@2 tck host secret",
  otherSecret: "seat@2 tck other part secret",
};
const CTX = { establishment: EST, orgDid: TCK.org.did, origin: ORIGIN, rpId: RP_ID, hostKey: TCK.host.did };

/** A seat's device key and passkey, named by x: `seat@2 tck device x`, `… passkey x`, `… credential x`. */
function keysOf(seat, x, passkeyType) {
  const pkKey = passkeyType === "EdDSA" ? ed25519Key(`seat@2 tck passkey ${x}`) : p256Key(`seat@2 tck passkey ${x}`);
  return { seat, x, device: p256Key(`seat@2 tck device ${x}`), passkey: passkeyOf(pkKey, sha256(`seat@2 tck credential ${x}`).subarray(0, 16)) };
}
const A = keysOf("seat_000000000000000000000a01", "a", "EdDSA"); // §11.4, seat A
const B = keysOf("seat_000000000000000000000b01", "b", "ES256"); // §11.4, seat B
const A2 = keysOf(A.seat, "a2", "EdDSA"); // a later device and passkey of seat A
const A3 = keysOf(A.seat, "a3", "EdDSA"); // a third device and passkey of seat A
const B2 = keysOf(B.seat, "b2", "EdDSA"); // a later device and passkey of seat B
const B3 = keysOf(B.seat, "b3", "EdDSA"); // a third device and passkey of seat B
const GHOST = keysOf("seat_00000000000000000000g001", "ghost", "EdDSA"); // an unrecorded ghost seat for F2

/** §11.4: a seat's sign-in, a challenge/2 for sign-in, its statement and its passkey's assertion. */
function signInOf(keys, issuedAt) {
  const ch = challenge({
    v: "challenge/2", purpose: "sign-in", part: ORIGIN, establishment: EST, origin: ORIGIN,
    nonce: b64url(sha256(`seat@2 tck nonce ${keys.x}`)), issuedAt, until: plusMs(issuedAt, 5 * MIN),
  }, TCK.hostSecret);
  const statement = statementOf("seat-sign-in/2", keys.device.did, ORIGIN, [{ part: ORIGIN, challenge: ch }]);
  return { statement, assertion: assertionBy(keys.passkey, passkeyChallengeFor(statement)), challenge: ch };
}
// §11.4 leaves the sign-in's time to the generator: each is half a minute before the row it serves first.
const SIGN_IN = {
  a: signInOf(A, "2027-03-01T08:00:30.000Z"),
  b: signInOf(B, "2027-03-01T08:01:30.000Z"),
  a2: signInOf(A2, "2027-03-01T08:03:30.000Z"),
  a3: signInOf(A3, "2027-03-01T08:04:30.000Z"),
  b2: signInOf(B2, "2027-03-01T08:03:30.000Z"),
  b3: signInOf(B3, "2027-03-01T08:04:30.000Z"),
};
/** A registration challenge for a seat's take, and its statement (the tck's, not the worked example's). */
function registerOf(keys, invitation, issuedAt) {
  const ch = challenge({
    v: "challenge/2", purpose: "register", part: ORIGIN, establishment: EST, origin: ORIGIN, invitation,
    nonce: b64url(sha256(`seat@2 tck nonce register ${keys.x}`)), issuedAt, until: plusMs(issuedAt, 5 * MIN),
  }, TCK.hostSecret);
  const statement = statementOf("seat-register/2", keys.device.did, ORIGIN, [{ part: ORIGIN, challenge: ch }]);
  return { challenge: ch, statement, passkeyChallenge: passkeyChallengeFor(statement) };
}
const REGISTER = { a: registerOf(A, "inv_000000000000000000000a01", "2027-03-01T08:00:30.000Z"), b: registerOf(B, "inv_000000000000000000000b01", "2027-03-01T08:01:30.000Z") };

/** Another part's challenge/2, made with that part's own secret, for its own establishment. */
const otherPartChallenge = (part, x, more = {}) => challenge({
  v: "challenge/2", purpose: "sign-in", part, establishment: OTHER_EST, origin: ORIGIN,
  nonce: b64url(sha256(`seat@2 tck nonce ${x}`)), issuedAt: "2027-03-01T08:00:31.000Z", until: "2027-03-01T08:05:31.000Z", ...more,
}, TCK.otherSecret);

/**
 * A sibling establishment's own challenge (§2, step 5; §11.4): the same part, at the same address, made with the same
 * host's secret, for another establishment of the organisation. A registration's names an invitation.
 */
const SIBLING_EST = "est_0123456789abcdef89abcdef";
const siblingChallenge = (purpose, x, more = {}) => challenge({
  v: "challenge/2", purpose, part: ORIGIN, establishment: SIBLING_EST, origin: ORIGIN,
  ...(purpose === "register" ? { invitation: "inv_000000000000000000000c01" } : {}),
  nonce: b64url(sha256(`seat@2 tck nonce ${x}`)), issuedAt: "2027-03-01T08:00:30.000Z", until: "2027-03-01T08:05:30.000Z", ...more,
}, TCK.hostSecret);

/** §11.3: the main ledger of 7 rows, and a fork that shares its first 3 (row i: `seat@2 tck row i`, `… fork i`). */
const MAIN = new Tree([0, 1, 2, 3, 4, 5, 6].map((i) => hex(sha256(`seat@2 tck row ${i}`))));
const FORK = new Tree([...MAIN.rowHashes.slice(0, 3), ...[3, 4, 5].map((i) => hex(sha256(`seat@2 tck fork ${i}`)))]);
const mainHead = (n) => headEnvelope(MAIN, TCK.host, n);

// Entries of the tck's ledgers (§11.4).
const LEDGER_START = "2027-03-01T08:00:00.000Z";
const OBJ_1 = { kind: "example", id: "obj_1" };
const entryBody = (act, actor, more = {}) => ({
  v: "ledger-entry/2", establishment: EST, act: { name: act, version: 1 }, actor,
  principal: TCK.org.did, mandate: null, rule: null, objects: [], ...more,
});
const seatActor = (k) => ({ kind: "seat", seat: k.seat, key: k.passkey.record.did, device: k.device.did });
const hostActor = { kind: "host", key: TCK.host.did };
const tckLedger = (rows) => buildLedger({ hostKey: TCK.host, establishment: EST, start: LEDGER_START, rows });

// ── 10. The cases ───────────────────────────────────────────────────────────

const cases = [];
function add(kind, slug, { input, expect, valid, faults = [], at }) {
  const c = { name: `${kind}/${slug}`, kind, input };
  if (expect !== undefined) c.expect = expect;
  c.valid = valid;
  c.faults = faults;
  if (at !== undefined) c.at = at;
  cases.push(c);
}

// part-hash ───────────────────────────────────────────────────────────────────
function addPartHash(slug, part, given) {
  add("part-hash", slug, { input: { part, challenge: given }, expect: { canonical: jcs({ part, challenge: given }), hash: partHashOf(part, given) }, valid: true });
}
addPartHash("worked-a", ORIGIN, W.A);
addPartHash("worked-b", OTHER_PART, W.B);
// Another part's challenge is any JSON value (§3): here an object of its own shape.
addPartHash("other-part-object", OTHER_PART, { part: OTHER_PART, origin: ORIGIN, ticket: "t-0001", round: 2, flags: [true, false, null], nested: { b: "2", a: "1" } });

// statement-build ─────────────────────────────────────────────────────────────
function addStatementBuild(slug, v, carrier, origin, asked) {
  const s = statementOrNull(v, carrier, origin, asked);
  const input = { v, carrier, origin, asked };
  if (s === null) add("statement-build", slug, { input, valid: false });
  else add("statement-build", slug, { input, expect: { statement: s, canonical: jcs(s), passkeyChallenge: passkeyChallengeFor(s) }, valid: true });
}
const ownA = { part: ORIGIN, challenge: SIGN_IN.a.challenge };
const sevenOthers = [1, 2, 3, 4, 5, 6, 7].map((i) => { const part = `https://p${i}.other.example`; return { part, challenge: otherPartChallenge(part, `p${i}`) }; });
const eightOthers = [...sevenOthers, { part: "https://p8.other.example", challenge: otherPartChallenge("https://p8.other.example", "p8") }];
addStatementBuild("worked", "seat-sign-in/2", W.device.did, ORIGIN, W.asked);
addStatementBuild("one-part", "seat-sign-in/2", A.device.did, ORIGIN, [ownA]);
addStatementBuild("eight-parts", "seat-sign-in/2", A.device.did, ORIGIN, [ownA, ...sevenOthers]);
addStatementBuild("register", "seat-register/2", W.device.did, ORIGIN, [{ part: ORIGIN, challenge: W.R }]);
addStatementBuild("no-parts", "seat-sign-in/2", A.device.did, ORIGIN, []);
addStatementBuild("nine-parts", "seat-sign-in/2", A.device.did, ORIGIN, [ownA, ...eightOthers]);
addStatementBuild("same-challenge-twice", "seat-sign-in/2", A.device.did, ORIGIN, [ownA, ownA]);

// passkey-challenge ───────────────────────────────────────────────────────────
add("passkey-challenge", "worked", { input: { form: "second", statement: W.statement }, expect: { challenge: passkeyChallengeFor(W.statement) }, valid: true });
add("passkey-challenge", "register", { input: { form: "second", statement: W.registerStatement }, expect: { challenge: passkeyChallengeFor(W.registerStatement) }, valid: true });
add("passkey-challenge", "first-form", { input: { form: "first", statement: W.firstStatement }, expect: { challenge: firstPasskeyChallengeFor(W.firstStatement) }, valid: true });

// challenge-code ──────────────────────────────────────────────────────────────
// The second form's output, the code worked over the challenge without its code, is given for
// every case; `valid` is challengeIsHosts's answer.
function addSecondCode(slug, secretLabel, given) {
  const code = challengeCode(secretLabel, withoutCode(given));
  add("challenge-code", slug, { input: { secretLabel, form: "second", challenge: given }, expect: { code }, valid: code === given.code });
}
addSecondCode("worked-a", W.hostSecret, W.A);
addSecondCode("register", W.hostSecret, W.R);
addSecondCode("field-changed", W.hostSecret, { ...W.A, until: "2027-02-28T09:15:00.000Z" });
addSecondCode("other-secret", W.otherSecret, W.A);
addSecondCode("worked-b", W.otherSecret, W.B); // §10.2's second code, under the other part's secret
const firstForm = {
  v: "seat-sign-in/1", establishment: EST, seat: A.seat, carrier: A.device.did, origin: ORIGIN,
  nonce: b64url(sha256("seat@2 tck nonce first form")), issuedAt: "2027-03-01T07:00:00.000Z", until: "2027-03-01T07:05:00.000Z",
};
firstForm.code = firstStatementCode(TCK.hostSecret, firstForm);
function addFirstCode(slug, statement) {
  add("challenge-code", slug, { input: { secretLabel: TCK.hostSecret, form: "first", statement }, valid: firstStatementCode(TCK.hostSecret, statement) === statement.code });
}
addFirstCode("first-form", firstForm);
addFirstCode("first-form-changed", { ...firstForm, seat: B.seat });

// entry-id ────────────────────────────────────────────────────────────────────
function addEntryId(slug, envelope, body) {
  add("entry-id", slug, { input: { envelope }, expect: { id: entryIdOf(envelope), body }, valid: body !== null });
}
addEntryId("opening", W.ledger.rows[0].envelope, W.ledger.rows[0].body);
addEntryId("seat-act", W.seatAct, W.seatActBody);
addEntryId("row-1", W.ledger.rows[1].envelope, W.ledger.rows[1].body);
addEntryId("row-2", W.ledger.rows[2].envelope, W.ledger.rows[2].body);
{
  // Payloads that do not read as a body (§5.5), each signed by the tck host over its bytes as they are.
  const body = entryBody("example.open", hostActor);
  const text = jcs(body);
  const signed = (payload) => envelopeOfBytes(TYPE.entry, payload, TCK.host);
  addEntryId("not-canonical", signed(Buffer.from(text.replace('{"act":', '{"act": '), "utf8")), null);
  const unsorted = JSON.stringify({ v: body.v, establishment: body.establishment, act: body.act, actor: body.actor, principal: body.principal, mandate: null, rule: null, objects: [] });
  assert(unsorted !== text && jcs(JSON.parse(unsorted)) === text, "keys-unsorted must differ from its canonical form only in order");
  addEntryId("keys-unsorted", signed(Buffer.from(unsorted, "utf8")), null);
  addEntryId("not-an-object", signed(Buffer.from(`[${text}]`, "utf8")), null);
  // A byte that is not UTF-8, inside a string: read leniently, it would come back as U+FFFD in a canonical text.
  const [before, after] = jcs({ ...body, text: "@@" }).split("@@");
  addEntryId("not-utf8", signed(bytes(before, [0xff], after)), null);
}

// mandate-hash ────────────────────────────────────────────────────────────────
function addMandateHash(slug, mandate) {
  add("mandate-hash", slug, { input: { mandate }, expect: { canonical: jcs(mandate), hash: mandateHashOf(mandate) }, valid: true });
}
addMandateHash("worked", W.mandate);
addMandateHash("practice", {
  v: "work-mandate/1", id: `${TCK.org.did}/mandate/m-000000000000000000000c02`, principal: TCK.org.did,
  delegate: { key: A.passkey.record.did, kind: "seat", role: "member" }, scope: { acts: ["example.sign-first"] },
  dates: { from: "2027-03-01T08:00:30.000Z", until: dayEndsAt("2027-03-01", "Asia/Karachi") }, practice: true,
});
addMandateHash("helper", {
  v: "work-mandate/1", id: `${TCK.org.did}/mandate/m-000000000000000000000c03`, principal: TCK.org.did,
  delegate: { key: TCK.helper.did, kind: "helper", role: "helper" }, scope: { acts: ["example.note"] },
  dates: { from: "2027-03-01T08:00:30.000Z", until: plusMs("2027-03-01T08:00:30.000Z", 30 * DAY) },
});

// row-hash ────────────────────────────────────────────────────────────────────
function rowHashInput(L, i, hostKey) {
  const r = L.rows[i];
  return { entry: r.envelope, establishment: EST, stepIndex: i, hostKey, claimedAt: r.claimedAt, previousHash: r.previousHash, signature: r.signature };
}
for (const i of [0, 1, 2]) {
  const input = rowHashInput(W.ledger, i, W.host.did);
  add("row-hash", `row-${i}`, { input, expect: { canonical: jcs(rowOf(input)), hash: rowHashOf(rowOf(input), input.previousHash) }, valid: true });
}
same(jcs(rowOf(rowHashInput(W.ledger, 0, W.host.did))), `{"actorDid":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","payloadMutation":{"claimedAt":"2027-02-28T08:00:00.000Z","entry":{"payload":"eyJhY3QiOnsibmFtZSI6ImV4YW1wbGUub3BlbiIsInZlcnNpb24iOjF9LCJhY3RvciI6eyJrZXkiOiJkaWQ6a2FzaDpCZDdybVdRcG9LOFp3eFhNeFdQcmNWc3NVbko2SlJLWEpTVWZNY1UzWFJuVCIsImtpbmQiOiJob3N0In0sImVzdGFibGlzaG1lbnQiOiJlc3RfMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3IiwibWFuZGF0ZSI6bnVsbCwib2JqZWN0cyI6W10sInByaW5jaXBhbCI6ImRpZDprYXNoOjhLQkZNaG1wRGhxSFZESm1jS25XRlk1Vk1WcUpMM1NtSHp4U3hMMXZ0Sm1EIiwicnVsZSI6bnVsbCwidiI6ImxlZGdlci1lbnRyeS8yIn0=","payloadType":"application/vnd.kash.ledger-entry+json","signatures":[{"keyid":"did:kash:Bd7rmWQpoK8ZwxXMxWPrcVssUnJ6JRKXJSUfMcU3XRnT","sig":"0KaG1FjXXHUK/gfpKIiXdDE4f8LDytur3XmfL7bzBiKxKIYn9/qaIYQtZseNA/VoDegA9Mn0RaQ41ihycp+qCA=="}]}},"sessionId":"ledger:est_0123456789abcdef01234567","signature":"ed25519:8c21e071c4f6c9c521d1dac9d05b4b7e288669d8ba25440eeaf31afdbe922af2423156467150e2369413c2d917b5b41db539d6a92a2d723d3ef13516b324d001","stepIndex":0}`, "§10.6 row 0 as its hash reads it");
add("row-hash", "previous-not-64", { input: { ...rowHashInput(W.ledger, 0, W.host.did), previousHash: ZERO64.slice(1) }, valid: false });

// row-leaf, head-leaf ─────────────────────────────────────────────────────────
for (const i of [0, 1, 2]) {
  add("row-leaf", `row-${i}`, { input: { rowHash: W.ledger.rows[i].hash }, expect: { leaf: hex(rowLeafOf(W.ledger.rows[i].hash)) }, valid: true });
}
add("head-leaf", "worked", { input: { payloadSha256: payloadSha256Of(W.head3) }, expect: { leaf: hex(headLeafOf(payloadSha256Of(W.head3))) }, valid: true });

// tree ────────────────────────────────────────────────────────────────────────
function addTree(slug, tree) {
  const n = tree.rowHashes.length;
  const sizes = Array.from({ length: n }, (_, i) => i + 1);
  const paths = sizes.flatMap((treeSize) => Array.from({ length: treeSize }, (_, index) => ({ index, treeSize })));
  const extensions = sizes.flatMap((to) => sizes.filter((from) => from <= to).map((from) => ({ from, to })));
  add("tree", slug, {
    input: { rowHashes: tree.rowHashes, paths, extensions },
    expect: {
      roots: sizes.map((k) => tree.root(k)),
      paths: paths.map(({ index, treeSize }) => ({ index, treeSize, path: tree.path(index, treeSize) })),
      extensions: extensions.map(({ from, to }) => ({ from, to, proof: tree.extension(from, to) })),
    },
    valid: true,
  });
}
addTree("one", new Tree(MAIN.rowHashes.slice(0, 1)));
addTree("three", W.ledger.tree);
addTree("seven", MAIN);

// head-payload ────────────────────────────────────────────────────────────────
function addHeadPayload(slug, tree, hostDid, treeSize) {
  const payload = headPayloadOf(tree, hostDid, treeSize);
  const payloadSha256 = hex(sha256(jcs(payload)));
  add("head-payload", slug, { input: { hostKey: hostDid, rowHashes: tree.rowHashes, treeSize }, expect: { payload, canonical: jcs(payload), payloadSha256, headLeaf: hex(headLeafOf(payloadSha256)) }, valid: true });
}
addHeadPayload("one", new Tree(MAIN.rowHashes.slice(0, 1)), TCK.host.did, 1);
addHeadPayload("three", W.ledger.tree, W.host.did, 3);

// seat-key ────────────────────────────────────────────────────────────────────
function addSeatKey(slug, credentialId, cose, outcome) {
  if (typeof outcome === "string") add("seat-key", slug, { input: { credentialId, cose }, valid: false, faults: [outcome] });
  else add("seat-key", slug, { input: { credentialId, cose }, expect: outcome, valid: true });
}
{
  const ed = A.passkey.key; // EdDSA, `seat@2 tck passkey a`
  const es = B.passkey.key; // ES256, `seat@2 tck passkey b`
  const cred = A.passkey.record.credentialId;
  addSeatKey("eddsa", W.passkey.record.credentialId, W.passkey.record.cose, { alg: "EdDSA", did: W.passkey.record.did });
  addSeatKey("es256", W.passkeyEs.record.credentialId, W.passkeyEs.record.cose, { alg: "ES256", did: W.passkeyEs.record.did });
  // Other labels are ignored (§4.5): here 2 (kid), after the key's own.
  addSeatKey("extra-label", B.passkey.record.credentialId, b64url(cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, es.x], [-3, es.y], [2, Buffer.from("kid-b")]]))), { alg: "ES256", did: es.did });
  addSeatKey("rs256", cred, b64url(coseRS256), "PASSKEY_ALG_REFUSED");
  addSeatKey("ec2-not-p256", cred, b64url(cbor(new Map([[1, 2], [3, -7], [-1, 2], [-2, es.x], [-3, es.y]]))), "PASSKEY_UNREADABLE");
  addSeatKey("short-x", cred, b64url(cbor(new Map([[1, 1], [3, -8], [-1, 6], [-2, ed.pub.subarray(1)]]))), "PASSKEY_UNREADABLE");
  addSeatKey("okp-not-ed25519", cred, b64url(cbor(new Map([[1, 1], [3, -8], [-1, 4], [-2, ed.pub]]))), "PASSKEY_UNREADABLE");
  addSeatKey("alg-kty-mismatch", cred, b64url(cbor(new Map([[1, 1], [3, -7], [-1, 6], [-2, ed.pub]]))), "PASSKEY_UNREADABLE");
  addSeatKey("not-a-map", cred, b64url(cbor([1, 1, 3, -8, -1, 6, -2, ed.pub])), "PASSKEY_UNREADABLE");
  addSeatKey("cbor-tag", cred, b64url(cborTag(55799, coseEdDSA(ed.pub))), "PASSKEY_UNREADABLE");
  // §10.1's COSE key in standard base64: its base64url holds a `-`, which becomes a `+`.
  const standard = b64(W.passkey.coseBytes);
  assert(/[+/=]/.test(standard), "not-base64url must hold a character outside base64url");
  addSeatKey("not-base64url", W.passkey.record.credentialId, standard, "PASSKEY_UNREADABLE");
  // F4: trailing bytes after a stored COSE key must be refused as PASSKEY_UNREADABLE.
  addSeatKey("trailing-bytes", W.passkey.record.credentialId, b64url(Buffer.concat([W.passkey.coseBytes, Buffer.from("TRACKING_PAYLOAD")])), "PASSKEY_UNREADABLE");
}

// device-key ──────────────────────────────────────────────────────────────────
add("device-key", "worked", { input: { publicKey: hex(W.device.pub) }, expect: { did: W.device.did }, valid: true });
for (const [slug, odd] of [["even-y", 0], ["odd-y", 1]]) {
  let i = 0; let key;
  do key = p256Key(`seat@2 tck device-key ${i++}`); while ((key.pub[64] & 1) !== odd); // the first label with that y
  add("device-key", slug, { input: { publicKey: hex(key.pub) }, expect: { did: key.did }, valid: true });
}

// user-handle ─────────────────────────────────────────────────────────────────
function addUserHandle(slug, handle, establishment) {
  add("user-handle", slug, { input: { handle }, expect: { establishment }, valid: establishment !== null });
}
addUserHandle("made", W.userHandle, EST);
addUserHandle("short-random", b64url(bytes(`${EST}.${"A".repeat(15)}`)), null);
addUserHandle("not-an-establishment", b64url(bytes(`seat_00000000000000000000a001.${"A".repeat(16)}`)), null);
addUserHandle("padded", `${W.userHandle}==`, null);
addUserHandle("too-long", b64url(bytes(`${EST}.${"A".repeat(68)}`)), null);
addUserHandle("not-utf8", b64url(bytes(`${EST}.${"A".repeat(15)}`, [0xff])), null);

// day-end ─────────────────────────────────────────────────────────────────────
for (const [slug, zone, day, end, start] of W_DAYS) {
  const made = { end: dayEndsAt(day, zone), start: dayStartsAt(day, zone) };
  same(made.end, end, `§10.9 dayEndsAt ${zone} ${day}`);
  same(made.start, start, `§10.9 dayStartsAt ${zone} ${day}`);
  add("day-end", slug, { input: { day, zone }, expect: made, valid: true });
}
for (const [slug, day, zone] of [["not-a-date", "2027-02-29", "UTC"], ["month-13", "2027-13-01", "Asia/Karachi"], ["short-year", "27-02-28", "Asia/Karachi"]]) {
  assert(dayEndsAt(day, zone) === null, `${day} must not be a day`);
  add("day-end", slug, { input: { day, zone }, valid: false, faults: ["DAY_SHAPE"] });
}

// is-day-end ──────────────────────────────────────────────────────────────────
for (const [slug, value] of [
  ["kathmandu", "2027-02-28T18:14:59.999Z"],
  ["utc-midnight", "2027-02-28T23:59:59.999Z"],
  ["second-58", "2027-02-28T18:14:58.999Z"],
  ["ms-998", "2027-02-28T18:14:59.998Z"],
  ["minute-13", "2027-02-28T18:13:59.999Z"],
  ["offset-written", "2027-02-28T18:14:59.999+00:00"],
  ["no-ms", "2027-02-28T18:14:59Z"],
  ["feb-30", "2027-02-30T18:14:59.999Z"],
]) add("is-day-end", slug, { input: { value }, valid: isDayEnd(value) });

// ends-a-day-in ───────────────────────────────────────────────────────────────
for (const [slug, value, zone] of [
  ["kathmandu", "2027-02-28T18:14:59.999Z", "Asia/Kathmandu"],
  ["london-spring", "2027-03-28T22:59:59.999Z", "Europe/London"],
  ["kathmandu-as-kolkata", "2027-02-28T18:14:59.999Z", "Asia/Kolkata"],
]) add("ends-a-day-in", slug, { input: { value, zone }, valid: endsADayIn(value, zone) });

// read-day ────────────────────────────────────────────────────────────────────
/** `day` is what §10.9 says, or what the text gives by hand; the case holds what readDay makes. */
function addReadDay(slug, value, zones, day) {
  const made = readDay(value, zones);
  same(made, day, `read-day/${slug}`);
  add("read-day", slug, { input: { value, zones }, expect: { day: made }, valid: true });
}
// The latest setting first: 09:59:59.999Z ends 2027-02-28 in Kiritimati (+14) and 2027-02-27 in Honolulu (-10).
addReadDay("latest-first", "2027-02-28T09:59:59.999Z", [{ zone: "Pacific/Honolulu", from: "2026-12-01T00:00:00.000Z" }, { zone: "Pacific/Kiritimati", from: "2027-01-15T00:00:00.000Z" }], "2027-02-28");
addReadDay("worked-kathmandu", "2027-02-28T18:14:59.999Z", W_ZONES, "2027-02-28"); // §10.9: Tokyo does not end a day then; Kathmandu does
addReadDay("utc-fallback", "2027-02-28T23:59:59.999Z", W_ZONES, "2027-02-28"); //      §10.9
addReadDay("no-zone-fits", "2027-02-28T20:00:00.000Z", W_ZONES, "2027-03-01"); //      §10.9: read in Tokyo, the zone now
// A zone the runtime does not know is skipped, and when it is the zone now, the day is read in UTC.
addReadDay("unknown-zone", "2027-02-28T20:00:00.000Z", [{ zone: "Asia/Tokyo", from: "2026-12-01T00:00:00.000Z" }, { zone: "Mars/Olympus_Mons", from: "2027-01-15T00:00:00.000Z" }], "2027-02-28");

// zone-at ─────────────────────────────────────────────────────────────────────
function addZoneAt(slug, zones, instant, zone) {
  const made = zoneAt(zones, instant);
  same(made, zone, `zone-at/${slug}`);
  add("zone-at", slug, { input: { zones, instant }, expect: { zone: made }, valid: true });
}
addZoneAt("none", [], "2027-02-28T00:00:00.000Z", "UTC");
addZoneAt("before-first", W_ZONES, "2026-11-30T00:00:00.000Z", "UTC"); //            §10.9
addZoneAt("between", W_ZONES, "2027-01-01T00:00:00.000Z", "Asia/Kathmandu"); //      §10.9
addZoneAt("after-last", W_ZONES, "2027-02-28T00:00:00.000Z", "Asia/Tokyo"); //       §10.9
addZoneAt("at-from", W_ZONES, "2027-01-15T00:00:00.000Z", "Asia/Tokyo"); //          a `from` that is not after the instant

// refusal ─────────────────────────────────────────────────────────────────────
for (const code of Object.keys(SEAT_REFUSALS)) {
  add("refusal", code, { input: { code }, expect: { key: SEAT_REFUSALS[code], en: WORDS_EN[SEAT_REFUSALS[code]] }, valid: true });
}
add("refusal", "not-the-devices", { input: { code: "DAY_NOT_IN_ZONE" }, expect: { key: null, en: null }, valid: false });
add("refusal", "inherited-name", { input: { code: "toString" }, expect: { key: null, en: null }, valid: false });

// signed-by ───────────────────────────────────────────────────────────────────
// §0: an entry's envelope, with exactly one signature, whose keyid is the very string asked, and which verifies.
function addSignedBy(slug, envelope, key, valid) {
  add("signed-by", slug, { input: { envelope, key }, valid });
}
{
  const body = entryBody("example.open", hostActor);
  const byHost = envelopeOf(TYPE.entry, body, TCK.host);
  const deviceBody = entryBody("example.note", seatActor(A), { objects: [OBJ_1] });
  const byDevice = envelopeOf(TYPE.entry, deviceBody, A.device);
  /** The same entry signed by the device key in another form than DSSE's strict DER and low S (§0): Node verifies each. */
  const byDeviceAs = (form) => {
    const payload = jcsBytes(deviceBody);
    return { payloadType: TYPE.entry, payload: b64(payload), signatures: [{ keyid: A.device.did, sig: b64(signBytes(A.device, pae(TYPE.entry, payload), form)) }] };
  };
  addSignedBy("host", byHost, TCK.host.did, true);
  addSignedBy("device", byDevice, A.device.did, true);
  addSignedBy("worked-row-0", W.ledger.rows[0].envelope, W.host.did, true); //                         §10.6
  // Both spellings resolve (§0), and names are compared as strings: a keyid in did:key is signed by that very string.
  addSignedBy("both-did-key", envelopeOf(TYPE.entry, body, TCK.host, TCK.host.didKey), TCK.host.didKey, true);
  // Not signed by K: two signatures, each verifying; another keyid; a signature that does not verify; the other spelling.
  addSignedBy("two-signatures", { ...byHost, signatures: [...byHost.signatures, ...envelopeOf(TYPE.entry, body, TCK.otherHost).signatures] }, TCK.host.did, false);
  addSignedBy("other-keyid", byHost, TCK.otherHost.did, false);
  addSignedBy("does-not-verify", envelopeOf(TYPE.entry, body, TCK.otherHost, TCK.host.did), TCK.host.did, false);
  addSignedBy("keyid-did-key", envelopeOf(TYPE.entry, body, TCK.host, TCK.host.didKey), TCK.host.did, false);
  addSignedBy("key-did-key", byHost, TCK.host.didKey, false);
  addSignedBy("no-signature", { ...byHost, signatures: [] }, TCK.host.did, false);
  addSignedBy("not-an-entry", envelopeOf(TYPE.head, body, TCK.host), TCK.host.did, false); // a head's type: not an entry
  addSignedBy("not-an-object", null, TCK.host.did, false);
  addSignedBy("device-high-s", byDeviceAs((rs) => der(highS(rs))), A.device.did, false);
  addSignedBy("device-raw-signature", byDeviceAs(rawRS), A.device.did, false);
}

// challenge ───────────────────────────────────────────────────────────────────
const LEDGER = { establishment: EST, origin: ORIGIN };
const PART_SET = "https://part.acme.example";
function addChallenge(slug, { ledger = LEDGER, purpose = "sign-in", given = SIGN_IN.a.challenge, others = [], fault }) {
  add("challenge", slug, { input: { ledger, purpose, challenge: given, others }, valid: !fault, faults: fault ? [fault] : [] });
}
{
  const own = SIGN_IN.a.challenge;
  const other = { part: OTHER_PART, challenge: otherPartChallenge(OTHER_PART, "other part") };
  const recode = (fields) => challenge(withoutCode(fields), TCK.hostSecret);
  addChallenge("sign-in", {});
  addChallenge("register", { purpose: "register", given: REGISTER.a.challenge });
  addChallenge("with-other-part", { others: [other] });
  addChallenge("other-part-minimal", { others: [{ part: OTHER_PART, challenge: { part: OTHER_PART, origin: ORIGIN } }] });
  addChallenge("own-part-set", { ledger: { ...LEDGER, part: PART_SET }, given: recode({ ...own, part: PART_SET }) });
  // CHALLENGE_SHAPE
  addChallenge("extra-member", { given: { ...own, seat: A.seat }, fault: "CHALLENGE_SHAPE" });
  const { nonce, ...noNonce } = own;
  addChallenge("missing-member", { given: noNonce, fault: "CHALLENGE_SHAPE" });
  addChallenge("number-member", { given: { ...own, issuedAt: Date.parse(own.issuedAt) }, fault: "CHALLENGE_SHAPE" });
  // The first form, as §1 lists challenge/1's members: a seat, and no part.
  const first = { v: "challenge/1", purpose: "sign-in", establishment: EST, seat: A.seat, origin: ORIGIN, nonce: own.nonce, issuedAt: own.issuedAt, until: own.until };
  addChallenge("first-form", { given: { ...first, code: challengeCode(TCK.hostSecret, first) }, fault: "CHALLENGE_SHAPE" });
  addChallenge("wrong-v", { given: recode({ ...own, v: "challenge/1" }), fault: "CHALLENGE_SHAPE" }); // challenge/2's members under the first form's v
  addChallenge("register-as-sign-in", { purpose: "sign-in", given: REGISTER.a.challenge, fault: "CHALLENGE_SHAPE" });
  addChallenge("sign-in-as-register", { purpose: "register", given: own, fault: "CHALLENGE_SHAPE" });
  // CHALLENGE_NOT_FOR_PART
  addChallenge("other-part", { given: recode({ ...own, part: "https://other.example" }), fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-origin", { given: recode({ ...own, origin: "https://other.example" }), fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-establishment", { given: recode({ ...own, establishment: OTHER_EST }), fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("part-set-but-origin", { ledger: { ...LEDGER, part: PART_SET }, given: own, fault: "CHALLENGE_NOT_FOR_PART" });
  const ownAgain = challenge({ ...withoutCode(own), nonce: b64url(sha256("seat@2 tck nonce a again")) }, TCK.hostSecret);
  addChallenge("own-part-asked-twice", { others: [{ part: ORIGIN, challenge: ownAgain }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-not-naming-its-part", { others: [{ part: OTHER_PART, challenge: otherPartChallenge("https://third.example", "third") }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-other-origin", { others: [{ part: OTHER_PART, challenge: otherPartChallenge(OTHER_PART, "other part", { origin: "https://other.example" }) }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-not-an-object", { others: [{ part: OTHER_PART, challenge: "an opaque token" }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("other-null", { others: [{ part: OTHER_PART, challenge: null }], fault: "CHALLENGE_NOT_FOR_PART" });
  // A sibling establishment's challenge rides the same touch (§2, step 5): asked of this part, it is this part's own, of the
  // same purpose, at this address, for another establishment. Anything else asked of this part is refused.
  const sibling = { part: ORIGIN, challenge: siblingChallenge("sign-in", "sibling") };
  addChallenge("sibling", { others: [sibling] });
  addChallenge("sibling-register", { purpose: "register", given: REGISTER.a.challenge, others: [{ part: ORIGIN, challenge: siblingChallenge("register", "sibling register") }] });
  addChallenge("sibling-and-other-part", { others: [other, sibling] });
  addChallenge("sibling-own-part-set", { ledger: { ...LEDGER, part: PART_SET }, given: recode({ ...own, part: PART_SET }), others: [{ part: PART_SET, challenge: siblingChallenge("sign-in", "sibling", { part: PART_SET }) }] });
  addChallenge("sibling-other-purpose", { others: [{ part: ORIGIN, challenge: siblingChallenge("register", "sibling register") }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("sibling-other-origin", { others: [{ part: ORIGIN, challenge: siblingChallenge("sign-in", "sibling", { origin: "https://other.example" }) }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("sibling-other-part", { others: [{ part: ORIGIN, challenge: siblingChallenge("sign-in", "sibling", { part: "https://other.example" }) }], fault: "CHALLENGE_NOT_FOR_PART" });
  addChallenge("sibling-extra-member", { others: [{ part: ORIGIN, challenge: { ...sibling.challenge, seat: A.seat } }], fault: "CHALLENGE_NOT_FOR_PART" }); // a sibling's shape fault is not CHALLENGE_SHAPE
  addChallenge("sibling-minimal", { others: [{ part: ORIGIN, challenge: { part: ORIGIN, origin: ORIGIN } }], fault: "CHALLENGE_NOT_FOR_PART" }); // enough for another part, not for this one
}

// sign-in-read ────────────────────────────────────────────────────────────────
function addSignInRead(slug, statement, given, { carrier = W.device.did, origin = ORIGIN, establishment = EST, valid = false } = {}) {
  add("sign-in-read", slug, { input: { statement, challenge: given, carrier, origin, establishment }, valid });
}
{
  const s = W.statement;
  const [hA, hB] = s.parts;
  addSignInRead("worked", s, W.A, { valid: true });
  addSignInRead("register-statement", { ...s, v: "seat-register/2" }, W.A);
  addSignInRead("parts-unsorted", { ...s, parts: [hB, hA] }, W.A);
  addSignInRead("parts-uppercase", { ...s, parts: [hA.toUpperCase(), hB] }, W.A);
  addSignInRead("parts-repeated", { ...s, parts: [hA, hA, hB] }, W.A);
  const nine = [hA, ...[1, 2, 3, 4, 5, 6, 7, 8].map((i) => hex(sha256(`seat@2 tck part ${i}`)))].sort();
  addSignInRead("nine-parts", { ...s, parts: nine }, W.A);
  addSignInRead("extra-member", { ...s, seat: "seat_00000000000000000000a001" }, W.A);
  addSignInRead("other-carrier", s, W.A, { carrier: A.device.did });
  addSignInRead("other-origin", { ...s, origin: "https://other.example" }, W.A);
  addSignInRead("other-establishment", s, W.A, { establishment: OTHER_EST });
  addSignInRead("part-hash-missing", { ...s, parts: [hB] }, W.A);
}

// sign-in-with ────────────────────────────────────────────────────────────────
// §2, `signInWith`: one touch signs a statement that holds this ledger's challenge and a sibling establishment's, both of
// this part at this address (§11.4, the one touch). The sibling's device, with the same device key, adopts the statement
// and the assertion with its own challenge: nothing is signed again.
{
  const touchAt = "2027-03-01T09:00:00.000Z";
  const touchChallenge = (establishment, x) => challenge({
    v: "challenge/2", purpose: "sign-in", part: ORIGIN, establishment, origin: ORIGIN,
    nonce: b64url(sha256(`seat@2 tck nonce ${x}`)), issuedAt: touchAt, until: plusMs(touchAt, 5 * MIN),
  }, TCK.hostSecret);
  const first = touchChallenge(EST, "touch");
  const sibling = touchChallenge(SIBLING_EST, "touch sibling");
  const touchOf = (asked) => {
    const statement = statementOf("seat-sign-in/2", A.device.did, ORIGIN, asked);
    return { statement, assertion: assertionBy(A.passkey, passkeyChallengeFor(statement)) };
  };
  const touch = touchOf([{ part: ORIGIN, challenge: first }, { part: ORIGIN, challenge: sibling }]);
  const withStatement = (more) => ({ ...touch, statement: { ...touch.statement, ...more } });
  const SIBLING = { establishment: SIBLING_EST, origin: ORIGIN };
  const addSignInWith = (slug, { ledger = SIBLING, device = A.device, t = touch, given = sibling, fault }) => {
    const input = { ledger, device: { publicKey: hex(device.pub) }, touch: t, challenge: given };
    if (fault) add("sign-in-with", slug, { input, valid: false, faults: [fault] });
    else add("sign-in-with", slug, { input, expect: { signedIn: { statement: t.statement, assertion: t.assertion, challenge: given } }, valid: true });
  };
  addSignInWith("sibling", {});
  addSignInWith("first-establishment", { ledger: LEDGER, given: first });
  addSignInWith("with-other-part", { t: touchOf([{ part: ORIGIN, challenge: first }, { part: ORIGIN, challenge: sibling }, { part: OTHER_PART, challenge: otherPartChallenge(OTHER_PART, "touch other part") }]) });
  // The challenge, held to this ledger as the device's own (§2, steps 1 and 2), then found in the statement.
  addSignInWith("register-challenge", { given: siblingChallenge("register", "touch sibling register"), fault: "CHALLENGE_SHAPE" });
  addSignInWith("challenge-for-another-ledger", { given: first, fault: "CHALLENGE_NOT_FOR_PART" });
  addSignInWith("challenge-not-in-statement", { given: touchChallenge(SIBLING_EST, "touch sibling again"), fault: "CHALLENGE_NOT_FOR_PART" });
  // The statement's shape (§3, readStatement).
  addSignInWith("register-statement", { t: withStatement({ v: "seat-register/2" }), fault: "STATEMENT_SHAPE" });
  addSignInWith("parts-unsorted", { t: withStatement({ parts: [...touch.statement.parts].reverse() }), fault: "STATEMENT_SHAPE" });
  addSignInWith("extra-member", { t: withStatement({ seat: A.seat }), fault: "STATEMENT_SHAPE" });
  addSignInWith("no-statement", { t: { assertion: touch.assertion }, fault: "STATEMENT_SHAPE" });
  // The statement names another device key, or another address.
  addSignInWith("other-device", { device: B.device, fault: "STATEMENT_NOT_THIS_DEVICE" });
  addSignInWith("other-origin", { t: withStatement({ origin: "https://other.example" }), fault: "STATEMENT_NOT_THIS_DEVICE" });
}

// registration ────────────────────────────────────────────────────────────────
function addRegistration(slug, registration, { challengeText, fault, passkey } = {}) {
  const input = { registration, challenge: challengeText, origin: ORIGIN, rpId: RP_ID };
  if (fault) add("registration", slug, { input, valid: false, faults: [fault] });
  else add("registration", slug, { input, expect: { passkey }, valid: true });
}
{
  const pk = A.passkey;
  const pc = REGISTER.a.passkeyChallenge;
  const reg = (o) => registrationBy(pk, pc, o);
  addRegistration("eddsa", W.registration, { challengeText: W.registerChallenge, passkey: W.passkey.record });
  addRegistration("es256", registrationBy(B.passkey, REGISTER.b.passkeyChallenge), { challengeText: REGISTER.b.passkeyChallenge, passkey: B.passkey.record });
  const minPinLength = cbor(new Map([["minPinLength", 6]]));
  addRegistration("allowed-extension", reg({ flags: FLAG.UP | FLAG.UV | FLAG.AT | FLAG.ED, extensions: minPinLength }), { challengeText: pc, passkey: pk.record });
  const refuse = (slug, o, fault) => addRegistration(slug, reg(o), { challengeText: pc, fault });
  refuse("wrong-ceremony", { type: "webauthn.get" }, "PASSKEY_WRONG_CEREMONY");
  refuse("other-challenge", { clientChallenge: passkeyChallengeFor(SIGN_IN.a.statement) }, "PASSKEY_CHALLENGE");
  refuse("other-origin", { origin: "https://other.example" }, "PASSKEY_ORIGIN");
  refuse("cross-origin", { crossOrigin: true }, "PASSKEY_ORIGIN");
  refuse("other-rp", { rpId: "other.example" }, "PASSKEY_RP");
  refuse("not-verified", { flags: FLAG.UP | FLAG.AT }, "PASSKEY_NOT_VERIFIED");
  refuse("not-present", { flags: FLAG.UV | FLAG.AT }, "PASSKEY_NOT_VERIFIED");
  refuse("no-credential", { flags: FLAG.UP | FLAG.UV, noCredential: true }, "PASSKEY_NO_CREDENTIAL");
  refuse("other-credential-id", { credentialId: B.passkey.record.credentialId }, "PASSKEY_CREDENTIAL");
  refuse("other-key", { publicKeyCose: B.passkey.record.cose }, "PASSKEY_KEY");
  refuse("rs256", { authCose: coseRS256, alg: -257 }, "PASSKEY_ALG_REFUSED");
  refuse("trailing-bytes", { trailing: Buffer.from([0x00]) }, "PASSKEY_UNREADABLE");
  refuse("refused-extension", { flags: FLAG.UP | FLAG.UV | FLAG.AT | FLAG.ED, extensions: cbor(new Map([["credProtect", 2]])) }, "PASSKEY_UNREADABLE");
  refuse("client-data-location", { extra: { location: "unknown" } }, "PASSKEY_UNREADABLE");
  refuse("client-data-coordinates", { extra: { hint: "33.6844, 73.0479" } }, "PASSKEY_UNREADABLE");
  const padded = reg({ padClientData: true });
  assert(padded.clientDataJSON.endsWith("="), "padded-base64url must end in =");
  addRegistration("padded-base64url", padded, { challengeText: pc, fault: "PASSKEY_UNREADABLE" });
}

// assertion ───────────────────────────────────────────────────────────────────
function addAssertion(slug, assertion, passkey, challengeText, fault) {
  add("assertion", slug, { input: { assertion, passkey, challenge: challengeText, origin: ORIGIN, rpId: RP_ID }, valid: !fault, faults: fault ? [fault] : [] });
}
{
  const pcA = passkeyChallengeFor(SIGN_IN.a.statement);
  const pcB = passkeyChallengeFor(SIGN_IN.b.statement);
  const byA = (o) => assertionBy(A.passkey, pcA, o);
  addAssertion("eddsa", W.assertion, W.passkey.record, W.passkeyChallenge);
  addAssertion("es256", assertionBy(B.passkey, pcB), B.passkey.record, pcB);
  addAssertion("es256-high-s", assertionBy(B.passkey, pcB, { form: (rs) => der(highS(rs)) }), B.passkey.record, pcB);
  const refuse = (slug, a, fault) => addAssertion(slug, a, A.passkey.record, pcA, fault);
  refuse("other-credential", byA({ credentialId: B.passkey.record.credentialId }), "PASSKEY_CREDENTIAL");
  refuse("wrong-ceremony", byA({ type: "webauthn.create" }), "PASSKEY_WRONG_CEREMONY");
  refuse("other-challenge", byA({ clientChallenge: pcB }), "PASSKEY_CHALLENGE");
  refuse("other-origin", byA({ origin: "https://other.example" }), "PASSKEY_ORIGIN");
  refuse("cross-origin", byA({ crossOrigin: true }), "PASSKEY_ORIGIN");
  refuse("other-rp", byA({ rpId: "other.example" }), "PASSKEY_RP");
  refuse("not-verified", byA({ flags: FLAG.UP }), "PASSKEY_NOT_VERIFIED");
  refuse("bad-signature", byA({ tamper: (sig) => { const b = Buffer.from(sig); b[0] ^= 0x01; return b; } }), "PASSKEY_SIGNATURE");
  const raw = assertionBy(B.passkey, pcB, { form: rawRS });
  assert(Buffer.from(raw.signature, "base64url")[0] !== 0x30, "es256-raw-signature's first byte must not be 30");
  addAssertion("es256-raw-signature", raw, B.passkey.record, pcB, "PASSKEY_SIGNATURE");
  // An RS256 passkey, as passkeyOfRegistration gives one (§4.9): `alg` "ES256" and no name.
  const rs256Passkey = { credentialId: A.passkey.record.credentialId, alg: "ES256", cose: b64url(coseRS256), did: "" };
  addAssertion("passkey-rs256", byA(), rs256Passkey, pcA, "PASSKEY_UNREADABLE");
  const pad = Object.fromEntries([1, 2, 3, 4, 5].map((i) => [`pad${i}`, "x".repeat(450)]));
  const large = byA({ extra: pad });
  assert(Buffer.from(large.clientDataJSON, "base64url").length > 2048, "client-data-too-large must be over 2048 bytes");
  refuse("client-data-too-large", large, "PASSKEY_UNREADABLE");
  // F4: trailing bytes on passkey.cose must be refused in checkAssertion too.
  addAssertion("cose-trailing-bytes", byA(), { ...A.passkey.record, cose: b64url(Buffer.concat([A.passkey.coseBytes, Buffer.from("TRACKING_PAYLOAD")])) }, pcA, "PASSKEY_UNREADABLE");
}

// head ────────────────────────────────────────────────────────────────────────
function addHead(slug, envelope, hostKey, head) {
  if (head) add("head", slug, { input: { envelope, hostKey }, expect: { head, payloadSha256: payloadSha256Of(envelope) }, valid: true });
  else add("head", slug, { input: { envelope, hostKey }, valid: false, faults: ["HEAD_NOT_THIS_LEDGERS"] });
}
{
  const h = TCK.host;
  const p3 = headPayloadOf(MAIN, h.did, 3);
  addHead("worked", W.head3, W.host.did, W.ledger.head(3));
  addHead("size-one", mainHead(1), h.did, MAIN.head(1));
  const h3 = mainHead(3);
  // A sibling the check cannot read comes first; the host's own signature is skipped to, not missed.
  addHead("junk-sibling-signature", { ...h3, signatures: [{ keyid: "junk", sig: "AAAA" }, ...h3.signatures] }, h.did, MAIN.head(3));
  addHead("other-host", headEnvelope(MAIN, TCK.otherHost, 3), h.did, null);
  addHead("signed-by-another-key", envelopeOf(TYPE.head, p3, TCK.otherHost, h.did), h.did, null);
  addHead("keyid-did-key", envelopeOf(TYPE.head, p3, h, h.didKey), h.did, null);
  addHead("host-key-did-key", h3, h.didKey, null);
  addHead("other-type", envelopeOf(TYPE.entry, p3, h), h.did, null);
  addHead("extra-member", envelopeOf(TYPE.head, { ...p3, origin: ORIGIN }, h), h.did, null);
  addHead("root-uppercase", envelopeOf(TYPE.head, { ...p3, rootHash: p3.rootHash.toUpperCase() }, h), h.did, null);
  addHead("previous-larger", envelopeOf(TYPE.head, { ...p3, previous: MAIN.head(4) }, h), h.did, null);
  addHead("size-zero", envelopeOf(TYPE.head, { ...p3, treeSize: 0, rootHash: hex(sha256("")), previous: null }, h), h.did, null);
}

// consistency ─────────────────────────────────────────────────────────────────
function addConsistency(slug, earlier, later, proof, valid) {
  add("consistency", slug, { input: { earlier, later, proof }, valid });
}
{
  const head = (n) => MAIN.head(n);
  for (const [from, to] of [[1, 7], [3, 7], [4, 7], [6, 7]]) addConsistency(`${from}-${to}`, head(from), head(to), MAIN.extension(from, to), true);
  addConsistency("same-size", head(7), head(7), [], true);
  addConsistency("worked-1-3", W.ledger.head(1), W.ledger.head(3), W.ledger.tree.extension(1, 3), true); // §10.6
  addConsistency("same-size-non-empty", head(7), head(7), [hex(MAIN.leaves[0])], false);
  addConsistency("shrinks", head(7), head(5), MAIN.extension(5, 7), false);
  const wrong = MAIN.extension(3, 7); wrong[wrong.length - 1] = hex(MAIN.leaves[0]);
  addConsistency("wrong-proof", head(3), head(7), wrong, false);
  addConsistency("fork", head(5), FORK.head(6), FORK.extension(5, 6), false);
  const upper = MAIN.extension(3, 7); upper[0] = upper[0].toUpperCase();
  addConsistency("uppercase", head(3), head(7), upper, false);
  const ext37 = MAIN.extension(3, 7);
  addConsistency("too-long", head(3), head(7), Array.from({ length: 65 }, (_, i) => ext37[i % ext37.length]), false);
  addConsistency("not-a-list", head(3), head(7), MAIN.extension(3, 7)[0], false);
  addConsistency("empty-for-growth", head(3), head(7), [], false);
}

// inclusion ───────────────────────────────────────────────────────────────────
function addInclusion(slug, rowHash, index, head, path, valid) {
  add("inclusion", slug, { input: { rowHash, index, head, path }, valid });
}
{
  const h7 = MAIN.head(7);
  for (let i = 0; i < 7; i++) addInclusion(`row-${i}-of-7`, MAIN.rowHashes[i], i, h7, MAIN.path(i, 7), true);
  addInclusion("worked-row-1", W.ledger.rows[1].hash, 1, W.ledger.head(3), W.ledger.tree.path(1, 3), true); // §10.6
  addInclusion("wrong-index", MAIN.rowHashes[2], 3, h7, MAIN.path(2, 7), false);
  addInclusion("index-at-size", MAIN.rowHashes[6], 7, h7, MAIN.path(6, 7), false);
  addInclusion("uppercase-row", MAIN.rowHashes[3].toUpperCase(), 3, h7, MAIN.path(3, 7), false);
  addInclusion("short-path", MAIN.rowHashes[3], 3, h7, MAIN.path(3, 7).slice(0, -1), false);
  addInclusion("long-path", MAIN.rowHashes[3], 3, h7, [...MAIN.path(3, 7), h7.rootHash], false);
}

// see ─────────────────────────────────────────────────────────────────────────
function addSee(slug, heldSizes, answer, outcome) {
  const input = { ledger: CTX, held: heldSizes.map(mainHead), seen: heldSizes.map((n) => MAIN.head(n)), answer };
  if (typeof outcome === "string") add("see", slug, { input, valid: false, faults: [outcome] });
  else add("see", slug, { input, expect: outcome, valid: true });
}
{
  addSee("extends", [3], { head: mainHead(5), extends: [MAIN.extension(3, 5)] }, { after: MAIN.head(5), held: 1, letGo: 1 });
  addSee("same-head", [3], { head: mainHead(3), extends: [[]] }, { after: MAIN.head(3), held: 1, letGo: 0 });
  addSee("two-held-both-shown", [2, 3], { head: mainHead(6), extends: [MAIN.extension(2, 6), MAIN.extension(3, 6)] }, { after: MAIN.head(6), held: 1, letGo: 2 });
  addSee("shorter", [5], { head: mainHead(3), extends: [MAIN.extension(3, 5)] }, "LEDGER_SHORTER");
  addSee("fork", [5], { head: headEnvelope(FORK, TCK.host, 6), extends: [FORK.extension(5, 6)] }, "LEDGER_CHANGED");
  addSee("no-proof", [3], { head: mainHead(5) }, "LEDGER_CHANGED");
  addSee("other-host", [3], { head: headEnvelope(MAIN, TCK.otherHost, 5), extends: [MAIN.extension(3, 5)] }, "HEAD_NOT_THIS_LEDGERS");
  addSee("unsigned-head", [3], { head: { ...mainHead(5), signatures: [] }, extends: [MAIN.extension(3, 5)] }, "HEAD_NOT_THIS_LEDGERS");
}

// admitted ────────────────────────────────────────────────────────────────────
// A small ledger of the host's own entries (§11.3: an admitted entry's signature is not checked).
{
  const note = (text, more = {}) => ({ body: entryBody("example.note", hostActor, { objects: [OBJ_1], text }), signer: TCK.host, ...more });
  const L = tckLedger([{ body: entryBody("example.open", hostActor), signer: TCK.host }, note("first"), note("second"), note("third")]);
  const N = tckLedger([{ body: entryBody("example.open", hostActor), signer: TCK.host }, note("first"), note("second"), note("third", { noAfter: true })]);
  assert(L.rows[3].body.after && !N.rows[3].body.after, "the admitted entry names a head, and its variant none");
  const answerOf = (ledger, o = {}) => {
    const r = ledger.rows[3];
    return {
      stepIndex: 3, hash: o.hash ?? r.hash, claimedAt: o.claimedAt ?? r.claimedAt,
      proof: { head: o.head ?? ledger.headEnvelope(4), previousHash: r.previousHash, signature: r.signature, path: o.path ?? ledger.tree.path(3, 4), extends: o.extends ?? ledger.tree.extension(3, 4) },
    };
  };
  const held = [L.headEnvelope(3)];
  const claimed = L.rows[3].claimedAt;
  const addAdmitted = (slug, ledger, answer, at, outcome) => {
    const input = { ledger: CTX, held, entry: ledger.rows[3].envelope, answer };
    if (typeof outcome === "string") add("admitted", slug, { input, valid: false, faults: [outcome], at });
    else add("admitted", slug, { input, expect: outcome, valid: true, at });
  };
  addAdmitted("ok", L, answerOf(L), plusMs(claimed, 2000), { clocksDiffer: false, after: L.head(4), held: 1 });
  addAdmitted("clocks-differ", L, answerOf(L), plusMs(claimed, 10 * MIN + 1), { clocksDiffer: true, after: L.head(4), held: 1 });
  addAdmitted("clocks-at-limit", L, answerOf(L), plusMs(claimed, 10 * MIN), { clocksDiffer: false, after: L.head(4), held: 1 });
  addAdmitted("no-after", N, answerOf(N), plusMs(claimed, 2000), { clocksDiffer: false, after: N.head(4), held: 2 });
  addAdmitted("other-hash", L, answerOf(L, { hash: L.rows[2].hash }), plusMs(claimed, 2000), "ROW_NOT_WHAT_WAS_SIGNED");
  addAdmitted("uppercase-hash", L, answerOf(L, { hash: L.rows[3].hash.toUpperCase() }), plusMs(claimed, 2000), "ROW_NOT_WHAT_WAS_SIGNED");
  addAdmitted("other-claimed-at", L, answerOf(L, { claimedAt: plusMs(claimed, 1000) }), plusMs(claimed, 2000), "ROW_NOT_WHAT_WAS_SIGNED");
  addAdmitted("not-in-head", L, answerOf(L, { path: L.tree.path(2, 4) }), plusMs(claimed, 2000), "ROW_NOT_WHAT_WAS_SIGNED");
  addAdmitted("no-extension", L, answerOf(L, { extends: [] }), plusMs(claimed, 2000), "LEDGER_CHANGED");
  addAdmitted("unsigned-head", L, answerOf(L, { head: { ...L.headEnvelope(4), signatures: [] } }), plusMs(claimed, 2000), "HEAD_NOT_THIS_LEDGERS");
}

// evidence ────────────────────────────────────────────────────────────────────
// §11.4: the ledger of `evidence/two-seats`, and the changes each other case's name says.
const SHOWN = { view: "example.list", id: "obj_1", object: "example", state: "signed", fields: {} };
const ROW = { view: SHOWN.view, id: SHOWN.id, object: SHOWN.object, state: SHOWN.state };
const MADE_BY = ["example.sign-first", "example.sign-second"];
const M = {
  v: "work-mandate/1", id: `${TCK.org.did}/mandate/m-000000000000000000000c01`, principal: TCK.org.did,
  delegate: { key: B.passkey.record.did, kind: "seat", role: "member" }, scope: { acts: ["example.sign-second"] },
  dates: { from: SIGN_IN.a.challenge.issuedAt, until: plusMs(SIGN_IN.a.challenge.issuedAt, 366 * DAY) },
};
const CITE_M = { id: M.id, hash: mandateHashOf(M) };
const opening = { body: entryBody("example.open", hostActor), signer: TCK.host };
const takeRow = (k, signIn, data) => ({ body: entryBody("example.take", seatActor(k), { data, ceremony: { signIn } }), signer: k.device });
const actRow = (k, signIn, act, more = {}) => ({ body: entryBody(act, seatActor(k), { ...more, ceremony: { signIn } }), signer: k.device });
const takeA = takeRow(A, SIGN_IN.a, { invitation: "inv_000000000000000000000a01", role: "owner", passkey: A.passkey.record });
const takeB = takeRow(B, SIGN_IN.b, { invitation: "inv_000000000000000000000b01", role: "member", passkey: B.passkey.record });
const grantM = actRow(A, SIGN_IN.a, "example.grant", { data: { mandate: M } });
const signFirst = (more = {}) => actRow(A, SIGN_IN.a, "example.sign-first", { objects: [OBJ_1], ...more });
const signSecond = (more = {}) => actRow(B, SIGN_IN.b, "example.sign-second", { mandate: CITE_M, objects: [OBJ_1], ...more });
const twoSeatsRows = () => [opening, takeA, takeB, grantM, signFirst(), signSecond()];

/** A link for a new passkey (§5.2, §11.4): its token is a label's hash, and only the token's hash is sent. */
function linkRow(by, signIn, forSeat, id, expiresAt, replaces = null) {
  const token = b64url(sha256(`seat@2 tck token ${id}`));
  return actRow(by, signIn, "example.passkey-link", { data: { seat: forSeat, invitation: { id, tokenSha256: hex(sha256(token)), expiresAt }, replaces } });
}
const takeOnLink = (k, signIn, id) => takeRow(k, signIn, { invitation: id, passkey: k.passkey.record });

function evidenceOf(L, { entries, seats, madeBy = MADE_BY, within = L.head(), v = "seat-evidence/2", row = ROW }) {
  return { v, row, madeBy, entries, seats, opening: L.placed(0, within.treeSize), within, limit: EVIDENCE_LIMIT };
}
function addEvidence(slug, { ledger, evidence, held = ledger.head(), shown = SHOWN, madeBy = MADE_BY, declared, verdict }) {
  const input = { ctx: CTX, held, shown, madeBy };
  if (declared) input.declared = declared;
  input.evidence = evidence;
  add("evidence", slug, { input, expect: verdict ? { checked: true, ...verdict } : { checked: false, says: null }, valid: !!verdict });
}
const seatsAB = (L, grantB = 3) => ({
  [A.seat]: { take: L.placed(1), grant: null },
  [B.seat]: { take: L.placed(2), grant: grantB === null ? null : L.placed(grantB) },
});
{
  // Required (§11.5).
  const L = tckLedger(twoSeatsRows());
  const base = evidenceOf(L, { entries: [L.placed(4), L.placed(5)], seats: seatsAB(L) });
  addEvidence("two-seats", { ledger: L, evidence: base, verdict: { signatures: 2, signers: 2, put: 0, says: "every-signature" } });

  const L1 = tckLedger([opening, takeA, takeB, grantM, signFirst(), actRow(A, SIGN_IN.a, "example.sign-second", { objects: [OBJ_1] })]);
  addEvidence("one-seat-twice", { ledger: L1, evidence: evidenceOf(L1, { entries: [L1.placed(4), L1.placed(5)], seats: { [A.seat]: { take: L1.placed(1), grant: null } } }), verdict: { signatures: 2, signers: 1, put: 0, says: "one-seat" } });

  addEvidence("one-key", { ledger: L, madeBy: ["example.sign-first"], evidence: evidenceOf(L, { madeBy: ["example.sign-first"], entries: [L.placed(4)], seats: { [A.seat]: { take: L.placed(1), grant: null } } }), verdict: { signatures: 1, signers: 1, put: 0, says: "one-key" } });

  const LK = tckLedger([opening, takeA, takeB, grantM, { ...signFirst(), signer: B.device }, signSecond()]);
  addEvidence("another-key", { ledger: LK, evidence: evidenceOf(LK, { entries: [LK.placed(4), LK.placed(5)], seats: seatsAB(LK) }) });

  addEvidence("another-row-shown", { ledger: L, shown: { ...SHOWN, id: "obj_2" }, evidence: base });

  const LO = tckLedger([opening, takeA, takeB, grantM, signFirst(), signSecond({ objects: [{ kind: "example", id: "obj_2" }] })]);
  addEvidence("another-row-objects", { ledger: LO, evidence: evidenceOf(LO, { entries: [LO.placed(4), LO.placed(5)], seats: seatsAB(LO) }) });

  addEvidence("another-head-within", { ledger: L, held: L.head(5), evidence: base });
  addEvidence("another-head-path", { ledger: L, evidence: evidenceOf(L, { entries: [L.placed(4, 5), L.placed(5)], seats: seatsAB(L) }) });

  // Seat A takes another passkey (a2) on a link of its own, and the evidence does not show that take.
  const linkA2 = linkRow(A, SIGN_IN.a, A.seat, "inv_000000000000000000000a02", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN));
  const takeA2 = takeOnLink(A2, SIGN_IN.a2, "inv_000000000000000000000a02");
  const a2SignsAsFirst = { ...SIGN_IN.a, assertion: assertionBy(A2.passkey, passkeyChallengeFor(SIGN_IN.a.statement)) };
  const LF = tckLedger([opening, takeA, takeB, grantM, linkA2, takeA2, actRow(A, a2SignsAsFirst, "example.sign-first", { objects: [OBJ_1] }), signSecond()]);
  addEvidence("take-another-passkey-names-first", { ledger: LF, evidence: evidenceOf(LF, { entries: [LF.placed(6), LF.placed(7)], seats: seatsAB(LF) }) });
  const LS = tckLedger([opening, takeA, takeB, grantM, linkA2, takeA2, actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), signSecond()]);
  addEvidence("take-another-passkey-names-second", { ledger: LS, evidence: evidenceOf(LS, { entries: [LS.placed(6), LS.placed(7)], seats: seatsAB(LS) }) });
  // A take that names another key than its COSE key (the founder's ruling, 2026-12-07): seat B's take carries seat A's
  // passkey under B's did, and B's entry is signed in by A's passkey. A take's did and alg are its COSE key's own, so
  // the take is not placed, and one passkey never stands behind two seats unseen.
  const FB = { ...B, passkey: { ...A.passkey, record: { ...A.passkey.record, did: B.passkey.record.did } } };
  const bByA = { ...SIGN_IN.b, assertion: assertionBy(A.passkey, passkeyChallengeFor(SIGN_IN.b.statement)) };
  const takeFB = takeRow(FB, bByA, { invitation: "inv_000000000000000000000b01", role: "member", passkey: FB.passkey.record });
  const LT = tckLedger([opening, takeA, takeFB, grantM, signFirst(), actRow(FB, bByA, "example.sign-second", { mandate: CITE_M, objects: [OBJ_1] })]);
  addEvidence("take-names-another-key", { ledger: LT, evidence: evidenceOf(LT, { entries: [LT.placed(4), LT.placed(5)], seats: seatsAB(LT) }) });

  // Recommended (§11.5). The owner, seat A, puts a new passkey (b2) in seat B's place: it answers as A.
  const putRows = (beside, actAt) => {
    const rows = [opening, takeA, takeB, linkRow(A, SIGN_IN.a, B.seat, "inv_000000000000000000000b02", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY)), takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000b02")];
    if (beside) rows.push(signFirst());
    rows.push({ ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: actAt });
    return rows;
  };
  const takeB2At = plusMs(LEDGER_START, 4 * MIN); // row 4, the take on the link
  const putSeats = (P, extra = {}) => ({ [A.seat]: { take: P.placed(1), grant: null }, ...extra, [B.seat]: { take: P.placed(2), grant: null, passkeys: [P.placed(3), P.placed(4)] } });
  const PB = tckLedger(putRows(false, undefined));
  addEvidence("put-before-wait", { ledger: PB, madeBy: ["example.sign-second"], evidence: evidenceOf(PB, { madeBy: ["example.sign-second"], entries: [PB.placed(5)], seats: putSeats(PB) }) });
  const PA = tckLedger(putRows(false, plusMs(takeB2At, 72 * HOUR)));
  assert(PA.rows[4].claimedAt === takeB2At, "the take on the link is row 4");
  addEvidence("put-after-wait", { ledger: PA, madeBy: ["example.sign-second"], evidence: evidenceOf(PA, { madeBy: ["example.sign-second"], entries: [PA.placed(5)], seats: putSeats(PA) }), verdict: { signatures: 1, signers: 1, put: 1, says: "one-key" } });
  const PM = tckLedger(putRows(true, plusMs(takeB2At, 72 * HOUR)));
  addEvidence("put-beside-maker", { ledger: PM, evidence: evidenceOf(PM, { entries: [PM.placed(5), PM.placed(6)], seats: putSeats(PM) }), verdict: { signatures: 2, signers: 1, put: 1, says: "one-seat" } });

  // F2: a link from a ghost seat not shown in the ledger (and with no passkey ceremony) must never count as a second signer.
  const ghostToken = b64url(sha256("seat@2 tck token inv_000000000000000000000g02"));
  const ghostLink = {
    body: entryBody("example.passkey-link", seatActor(GHOST), {
      data: { seat: B.seat, invitation: { id: "inv_000000000000000000000g02", tokenSha256: hex(sha256(ghostToken)), expiresAt: plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY) }, replaces: null },
    }),
    signer: GHOST.device,
  };
  const PGHOST = tckLedger([
    opening, takeA, takeB, ghostLink,
    takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000g02"),
    signFirst(),
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 72 * HOUR) },
  ]);
  addEvidence("put-by-unknown-seat", {
    ledger: PGHOST,
    evidence: evidenceOf(PGHOST, {
      entries: [PGHOST.placed(5), PGHOST.placed(6)],
      seats: { [A.seat]: { take: PGHOST.placed(1), grant: null }, [B.seat]: { take: PGHOST.placed(2), grant: null, passkeys: [PGHOST.placed(3), PGHOST.placed(4)] } },
    }),
  });

  // F2: a put-link naming a real seat (A) whose device key is not vouched by A's passkey (no ceremony) must be refused.
  const unvouchedPutLink = {
    body: entryBody("example.passkey-link", { kind: "seat", seat: A.seat, key: A.passkey.record.did, device: GHOST.device.did }, {
      data: { seat: B.seat, invitation: { id: "inv_000000000000000000000g03", tokenSha256: hex(sha256(ghostToken)), expiresAt: plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY) }, replaces: null },
    }),
    signer: GHOST.device,
  };
  const PUNV = tckLedger([
    opening, takeA, takeB, unvouchedPutLink,
    takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000g03"),
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 72 * HOUR) },
  ]);
  addEvidence("put-link-unvouched", {
    ledger: PUNV,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(PUNV, {
      madeBy: ["example.sign-second"],
      entries: [PUNV.placed(5)],
      seats: { [A.seat]: { take: PUNV.placed(1), grant: null }, [B.seat]: { take: PUNV.placed(2), grant: null, passkeys: [PUNV.placed(3), PUNV.placed(4)] } },
    }),
  });

  // F2: a self-link whose device key is not vouched by the seat's passkey (no ceremony) must also be refused.
  const unvouchedSelfLink = {
    body: entryBody("example.passkey-link", { kind: "seat", seat: A.seat, key: A.passkey.record.did, device: GHOST.device.did }, {
      data: { seat: A.seat, invitation: { id: "inv_000000000000000000000g04", tokenSha256: hex(sha256(ghostToken)), expiresAt: plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN) }, replaces: null },
    }),
    signer: GHOST.device,
  };
  const SUNV = tckLedger([
    opening, takeA, takeB, unvouchedSelfLink,
    takeOnLink(A2, SIGN_IN.a2, "inv_000000000000000000000g04"),
    actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }),
  ]);
  addEvidence("self-link-unvouched", {
    ledger: SUNV,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(SUNV, {
      madeBy: ["example.sign-first"],
      entries: [SUNV.placed(5)],
      seats: { [A.seat]: { take: SUNV.placed(1), grant: null, passkeys: [SUNV.placed(3), SUNV.placed(4)] } },
    }),
  });

  // F2: a put-link made by a passkey whose own 72-hour wait is not over must be refused.
  const PWAIT = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_000000000000000000000b02", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY)),
    takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000b02"),
    linkRow(B2, SIGN_IN.b2, A.seat, "inv_000000000000000000000a04", plusMs(SIGN_IN.b2.challenge.issuedAt, 7 * DAY)),
    takeOnLink(A2, SIGN_IN.a2, "inv_000000000000000000000a04"),
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 80 * HOUR) },
  ]);
  addEvidence("put-by-waiting-seat", {
    ledger: PWAIT,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(PWAIT, {
      madeBy: ["example.sign-first"],
      entries: [PWAIT.placed(7)],
      seats: {
        [A.seat]: { take: PWAIT.placed(1), grant: null, passkeys: [PWAIT.placed(5), PWAIT.placed(6)] },
        [B.seat]: { take: PWAIT.placed(2), grant: null, passkeys: [PWAIT.placed(3), PWAIT.placed(4)] },
      },
    }),
  });

  // F1: a put passkey cannot bypass its 72-hour wait by chaining a self-link before its wait is over.
  const putSelfBefore = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_000000000000000000000b02", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY)),
    takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000b02"),
    linkRow(B2, SIGN_IN.b2, B.seat, "inv_000000000000000000000b03", plusMs(SIGN_IN.b2.challenge.issuedAt, 10 * MIN)),
    takeOnLink(B3, SIGN_IN.b3, "inv_000000000000000000000b03"),
    actRow(B3, SIGN_IN.b3, "example.sign-second", { objects: [OBJ_1] }),
  ]);
  addEvidence("put-self-link-before-wait", {
    ledger: putSelfBefore,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(putSelfBefore, {
      madeBy: ["example.sign-second"],
      entries: [putSelfBefore.placed(7)],
      seats: { [A.seat]: { take: putSelfBefore.placed(1), grant: null }, [B.seat]: { take: putSelfBefore.placed(2), grant: null, passkeys: [putSelfBefore.placed(3), putSelfBefore.placed(4), putSelfBefore.placed(5), putSelfBefore.placed(6)] } },
    }),
  });
  const putSelfAfter = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_000000000000000000000b02", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY)),
    takeOnLink(B2, SIGN_IN.b2, "inv_000000000000000000000b02"),
    { ...linkRow(B2, SIGN_IN.b2, B.seat, "inv_000000000000000000000b03", plusMs(SIGN_IN.b2.challenge.issuedAt, 10 * MIN)), claimedAt: plusMs(takeB2At, 72 * HOUR) },
    { ...takeOnLink(B3, SIGN_IN.b3, "inv_000000000000000000000b03"), claimedAt: plusMs(takeB2At, 72 * HOUR + MIN) },
    { ...actRow(B3, SIGN_IN.b3, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 72 * HOUR + 2 * MIN) },
  ]);
  addEvidence("put-self-link-after-wait", {
    ledger: putSelfAfter,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(putSelfAfter, {
      madeBy: ["example.sign-second"],
      entries: [putSelfAfter.placed(7)],
      seats: { [A.seat]: { take: putSelfAfter.placed(1), grant: null }, [B.seat]: { take: putSelfAfter.placed(2), grant: null, passkeys: [putSelfAfter.placed(3), putSelfAfter.placed(4), putSelfAfter.placed(5), putSelfAfter.placed(6)] } },
    }),
    verdict: { signatures: 1, signers: 1, put: 1, says: "one-key" },
  });

  // Seat A makes a link for itself and takes a2 on it: the new passkey is A's, and not put.
  const OWN = tckLedger([opening, takeA, takeB, linkA2, takeA2, actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] })]);
  const ownSeats = (passkeys) => ({ [A.seat]: { take: OWN.placed(1), grant: null, passkeys } });
  addEvidence("own-new-passkey", { ledger: OWN, madeBy: ["example.sign-first"], evidence: evidenceOf(OWN, { madeBy: ["example.sign-first"], entries: [OWN.placed(5)], seats: ownSeats([OWN.placed(3), OWN.placed(4)]) }), verdict: { signatures: 1, signers: 1, put: 0, says: "one-key" } });

  // The owner's recovery: the host signs a claim, A takes a2 on it, and a2 signs 72 hours after the claim.
  const claimAt = plusMs(LEDGER_START, 3 * MIN);
  const REC = tckLedger([
    opening, takeA, takeB,
    { body: entryBody("example.recover", hostActor, { data: { claim: { id: "clm_000000000000000000000a01" } } }), signer: TCK.host },
    takeOnLink(A2, SIGN_IN.a2, "clm_000000000000000000000a01"),
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(claimAt, 72 * HOUR) },
  ]);
  assert(REC.rows[3].claimedAt === claimAt, "the claim is row 3");
  addEvidence("recovery-after-wait", { ledger: REC, madeBy: ["example.sign-first"], evidence: evidenceOf(REC, { madeBy: ["example.sign-first"], entries: [REC.placed(5)], seats: { [A.seat]: { take: REC.placed(1), grant: null, passkeys: [REC.placed(3), REC.placed(4)] } } }), verdict: { signatures: 1, signers: 1, put: 1, says: "one-key" } });

  // F1: a host owner-recovery passkey cannot bypass its 72-hour wait by chaining a self-link before its wait is over.
  const recSelfBefore = tckLedger([
    opening, takeA, takeB,
    { body: entryBody("example.recover", hostActor, { data: { claim: { id: "clm_000000000000000000000a01" } } }), signer: TCK.host },
    takeOnLink(A2, SIGN_IN.a2, "clm_000000000000000000000a01"),
    linkRow(A2, SIGN_IN.a2, A.seat, "inv_000000000000000000000a03", plusMs(SIGN_IN.a2.challenge.issuedAt, 10 * MIN)),
    takeOnLink(A3, SIGN_IN.a3, "inv_000000000000000000000a03"),
    actRow(A3, SIGN_IN.a3, "example.sign-first", { objects: [OBJ_1] }),
  ]);
  addEvidence("recovery-self-link-before-wait", {
    ledger: recSelfBefore,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(recSelfBefore, {
      madeBy: ["example.sign-first"],
      entries: [recSelfBefore.placed(7)],
      seats: { [A.seat]: { take: recSelfBefore.placed(1), grant: null, passkeys: [recSelfBefore.placed(3), recSelfBefore.placed(4), recSelfBefore.placed(5), recSelfBefore.placed(6)] } },
    }),
  });

  addEvidence("mandate-not-granted", { ledger: L, evidence: evidenceOf(L, { entries: [L.placed(4), L.placed(5)], seats: seatsAB(L, null) }) });
  addEvidence("first-form", { ledger: L, evidence: { ...base, v: "seat-evidence/1" } });
  addEvidence("state-changed", { ledger: L, shown: { ...SHOWN, state: "open" }, evidence: base });

  const LH = tckLedger([opening, takeA, takeB, grantM, signFirst(), { body: entryBody("example.sign-second", { kind: "helper", helper: "hlp_000000000000000000000001", key: TCK.helper.did }, { objects: [OBJ_1], run: {} }), signer: TCK.helper }]);
  addEvidence("helper-signed", { ledger: LH, evidence: evidenceOf(LH, { entries: [LH.placed(4), LH.placed(5)], seats: seatsAB(LH) }) });

  addEvidence("odd-passkeys", { ledger: OWN, madeBy: ["example.sign-first"], evidence: evidenceOf(OWN, { madeBy: ["example.sign-first"], entries: [OWN.placed(5)], seats: ownSeats([OWN.placed(3), OWN.placed(4), OWN.placed(3)]) }) });
  addEvidence("no-head-held", { ledger: L, held: null, evidence: base });
  addEvidence("made-by-differs", { ledger: L, madeBy: ["example.sign-first", "example.sign-third"], evidence: base });

  const LD = tckLedger([opening, takeA, takeB, grantM, signFirst({ data: { size: "large", by: A.seat } }), signSecond()]);
  const evD = evidenceOf(LD, { entries: [LD.placed(4), LD.placed(5)], seats: seatsAB(LD) });
  const signedAt = LD.rows[4].claimedAt;
  const madeAt = { madeAt: { "example.sign-first": "signedAt" } };
  addEvidence("field-differs", { ledger: LD, shown: { ...SHOWN, fields: { size: "small" } }, evidence: evD });
  addEvidence("time-field-differs", { ledger: L, shown: { ...SHOWN, fields: { signedAt: plusMs(L.rows[4].claimedAt, MIN) } }, declared: madeAt, evidence: base });
  // A generator's own: the same fields agreeing, a seat shown as an object (§7, step 9.14).
  addEvidence("fields-match", { ledger: LD, shown: { ...SHOWN, fields: { size: "large", by: { seat: A.seat }, signedAt } }, declared: madeAt, evidence: evD, verdict: { signatures: 2, signers: 2, put: 0, says: "every-signature" } });

  // F3: DSSE payloadType (domain separation) and body.v must match a ledger entry.
  const LPT_OPEN = tckLedger([{ ...opening, payloadType: "application/vnd.kash.seat-request+json" }, takeA, takeB, grantM, signFirst(), signSecond()]);
  addEvidence("wrong-payload-type-opening", { ledger: LPT_OPEN, evidence: evidenceOf(LPT_OPEN, { entries: [LPT_OPEN.placed(4), LPT_OPEN.placed(5)], seats: seatsAB(LPT_OPEN) }) });
  const LPT_ENT = tckLedger([opening, takeA, takeB, grantM, { ...signFirst(), payloadType: "application/vnd.kash.seat-request+json" }, signSecond()]);
  addEvidence("wrong-payload-type-entry", { ledger: LPT_ENT, evidence: evidenceOf(LPT_ENT, { entries: [LPT_ENT.placed(4), LPT_ENT.placed(5)], seats: seatsAB(LPT_ENT) }) });
  const LV = tckLedger([opening, takeA, takeB, grantM, { ...signFirst(), body: { ...signFirst().body, v: "seat-request/1" } }, signSecond()]);
  addEvidence("wrong-entry-version", { ledger: LV, evidence: evidenceOf(LV, { entries: [LV.placed(4), LV.placed(5)], seats: seatsAB(LV) }) });

  // G1: a replaced passkey can never make a later link (self-link, put-link, or after host recovery).
  const g1SelfRepl = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, A.seat, "inv_00000000000000000000g101", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN), A.passkey.record.did),
    takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g101"),
    linkRow(A, SIGN_IN.a, A.seat, "inv_00000000000000000000g102", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN), null),
    takeOnLink(A3, SIGN_IN.a3, "inv_00000000000000000000g102"),
    actRow(A3, SIGN_IN.a3, "example.sign-first", { objects: [OBJ_1] }),
  ]);
  addEvidence("self-link-under-replaced-passkey", {
    ledger: g1SelfRepl,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g1SelfRepl, {
      madeBy: ["example.sign-first"],
      entries: [g1SelfRepl.placed(7)],
      seats: { [A.seat]: { take: g1SelfRepl.placed(1), grant: null, passkeys: [g1SelfRepl.placed(3), g1SelfRepl.placed(4), g1SelfRepl.placed(5), g1SelfRepl.placed(6)] } },
    }),
  });

  const g1PutRepl = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g103", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g103"),
    { ...linkRow(B, SIGN_IN.b, B.seat, "inv_00000000000000000000g104", plusMs(SIGN_IN.b.challenge.issuedAt, 10 * MIN), null), claimedAt: plusMs(takeB2At, 73 * HOUR) },
    { ...takeOnLink(B3, SIGN_IN.b3, "inv_00000000000000000000g104"), claimedAt: plusMs(takeB2At, 73 * HOUR + MIN) },
    { ...actRow(B3, SIGN_IN.b3, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 73 * HOUR + 2 * MIN) },
  ]);
  addEvidence("put-replaces-then-old-self-link", {
    ledger: g1PutRepl,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(g1PutRepl, {
      madeBy: ["example.sign-second"],
      entries: [g1PutRepl.placed(7)],
      seats: {
        [A.seat]: { take: g1PutRepl.placed(1), grant: null },
        [B.seat]: { take: g1PutRepl.placed(2), grant: null, passkeys: [g1PutRepl.placed(3), g1PutRepl.placed(4), g1PutRepl.placed(5), g1PutRepl.placed(6)] },
      },
    }),
  });

  const g1RecRepl = tckLedger([
    opening, takeA, takeB,
    { body: entryBody("example.recover", hostActor, { data: { claim: { id: "clm_00000000000000000000g101" } } }), signer: TCK.host },
    takeOnLink(A2, SIGN_IN.a2, "clm_00000000000000000000g101"),
    { ...linkRow(A, SIGN_IN.a, A.seat, "inv_00000000000000000000g105", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN), null), claimedAt: plusMs(claimAt, 73 * HOUR) },
    { ...takeOnLink(A3, SIGN_IN.a3, "inv_00000000000000000000g105"), claimedAt: plusMs(claimAt, 73 * HOUR + MIN) },
    { ...actRow(A3, SIGN_IN.a3, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(claimAt, 73 * HOUR + 2 * MIN) },
  ]);
  addEvidence("recovery-replaces-then-old-self-link", {
    ledger: g1RecRepl,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g1RecRepl, {
      madeBy: ["example.sign-first"],
      entries: [g1RecRepl.placed(7)],
      seats: { [A.seat]: { take: g1RecRepl.placed(1), grant: null, passkeys: [g1RecRepl.placed(3), g1RecRepl.placed(4), g1RecRepl.placed(5), g1RecRepl.placed(6)] } },
    }),
  });

  const g1MakerRepl = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, A.seat, "inv_00000000000000000000g106", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN), A.passkey.record.did),
    takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g106"),
    linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g107", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g107"),
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(LEDGER_START, 73 * HOUR) },
  ]);
  addEvidence("put-link-under-replaced-maker-passkey", {
    ledger: g1MakerRepl,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(g1MakerRepl, {
      madeBy: ["example.sign-second"],
      entries: [g1MakerRepl.placed(7)],
      seats: {
        [A.seat]: { take: g1MakerRepl.placed(1), grant: null, passkeys: [g1MakerRepl.placed(3), g1MakerRepl.placed(4)] },
        [B.seat]: { take: g1MakerRepl.placed(2), grant: null, passkeys: [g1MakerRepl.placed(5), g1MakerRepl.placed(6)] },
      },
    }),
  });

  // G2: passkey pairs and the signing entry must run in ledger order (stepIndex strictly increasing, claimedAt never decreasing).
  const g2Rev = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g201", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g201"),
    { ...linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g202", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B2.passkey.record.did), claimedAt: plusMs(takeB2At, 73 * HOUR) },
    { ...takeOnLink(B3, SIGN_IN.b3, "inv_00000000000000000000g202"), claimedAt: plusMs(takeB2At, 73 * HOUR + MIN) },
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(takeB2At, 73 * HOUR + 2 * MIN) },
  ]);
  addEvidence("passkeys-reversed-pairs", {
    ledger: g2Rev,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(g2Rev, {
      madeBy: ["example.sign-second"],
      entries: [g2Rev.placed(7)],
      seats: {
        [A.seat]: { take: g2Rev.placed(1), grant: null },
        [B.seat]: { take: g2Rev.placed(2), grant: null, passkeys: [g2Rev.placed(5), g2Rev.placed(6), g2Rev.placed(3), g2Rev.placed(4)] },
      },
    }),
  });

  const g2TakeBeforeLink = tckLedger([
    opening, takeA, takeB,
    { ...takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g203"), claimedAt: plusMs(LEDGER_START, 3 * MIN) },
    { ...linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g203", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did), claimedAt: plusMs(LEDGER_START, 3 * MIN) },
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(LEDGER_START, 73 * HOUR) },
  ]);
  addEvidence("passkey-take-before-link-step", {
    ledger: g2TakeBeforeLink,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(g2TakeBeforeLink, {
      madeBy: ["example.sign-second"],
      entries: [g2TakeBeforeLink.placed(5)],
      seats: {
        [A.seat]: { take: g2TakeBeforeLink.placed(1), grant: null },
        [B.seat]: { take: g2TakeBeforeLink.placed(2), grant: null, passkeys: [g2TakeBeforeLink.placed(4), g2TakeBeforeLink.placed(3)] },
      },
    }),
  });

  const g2LinkBeforeTime = tckLedger([
    opening, takeA,
    { ...takeB, claimedAt: plusMs(LEDGER_START, 5 * MIN) },
    { ...linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g204", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did), claimedAt: plusMs(LEDGER_START, 2 * MIN) },
    { ...takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g204"), claimedAt: plusMs(LEDGER_START, 3 * MIN) },
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(LEDGER_START, 73 * HOUR) },
  ]);
  addEvidence("passkey-link-before-take-time", {
    ledger: g2LinkBeforeTime,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(g2LinkBeforeTime, {
      madeBy: ["example.sign-second"],
      entries: [g2LinkBeforeTime.placed(5)],
      seats: {
        [A.seat]: { take: g2LinkBeforeTime.placed(1), grant: null },
        [B.seat]: { take: g2LinkBeforeTime.placed(2), grant: null, passkeys: [g2LinkBeforeTime.placed(3), g2LinkBeforeTime.placed(4)] },
      },
    }),
  });

  const g2EntryBeforeTake = tckLedger([
    opening, takeA,
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(LEDGER_START, 4 * MIN) },
    { ...linkRow(A, SIGN_IN.a, A.seat, "inv_00000000000000000000g205", plusMs(SIGN_IN.a.challenge.issuedAt, 10 * MIN), A.passkey.record.did), claimedAt: plusMs(LEDGER_START, 4 * MIN) },
    { ...takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g205"), claimedAt: plusMs(LEDGER_START, 4 * MIN) },
  ]);
  addEvidence("entry-before-passkey-take-step", {
    ledger: g2EntryBeforeTake,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g2EntryBeforeTake, {
      madeBy: ["example.sign-first"],
      entries: [g2EntryBeforeTake.placed(2)],
      seats: {
        [A.seat]: { take: g2EntryBeforeTake.placed(1), grant: null, passkeys: [g2EntryBeforeTake.placed(3), g2EntryBeforeTake.placed(4)] },
      },
    }),
  });

  // G3: lawful mutual recovery passes (each seat's chain resolved up to the link's step), while a real cycle is still refused.
  const g3TakeA2At = plusMs(takeB2At, 72 * HOUR + 2 * MIN);
  const g3Mutual = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g301", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g301"),
    { ...linkRow(B2, SIGN_IN.b2, A.seat, "inv_00000000000000000000g302", plusMs(SIGN_IN.b2.challenge.issuedAt, 7 * DAY), A.passkey.record.did), claimedAt: plusMs(takeB2At, 72 * HOUR + MIN) },
    { ...takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g302"), claimedAt: g3TakeA2At },
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(g3TakeA2At, 72 * HOUR + MIN) },
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(g3TakeA2At, 72 * HOUR + 2 * MIN) },
  ]);
  addEvidence("mutual-recovery", {
    ledger: g3Mutual,
    evidence: evidenceOf(g3Mutual, {
      entries: [g3Mutual.placed(7), g3Mutual.placed(8)],
      seats: {
        [A.seat]: { take: g3Mutual.placed(1), grant: null, passkeys: [g3Mutual.placed(5), g3Mutual.placed(6)] },
        [B.seat]: { take: g3Mutual.placed(2), grant: null, passkeys: [g3Mutual.placed(3), g3Mutual.placed(4)] },
      },
    }),
    verdict: { signatures: 2, signers: 1, put: 2, says: "one-seat" },
  });

  const g3ConcTakeA2At = plusMs(takeB2At, 2 * MIN);
  const g3Concurrent = tckLedger([
    opening, takeA, takeB,
    linkRow(A, SIGN_IN.a, B.seat, "inv_00000000000000000000g303", plusMs(SIGN_IN.a.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g303"),
    { ...linkRow(B, SIGN_IN.b, A.seat, "inv_00000000000000000000g304", plusMs(SIGN_IN.b.challenge.issuedAt, 7 * DAY), A.passkey.record.did), claimedAt: plusMs(takeB2At, MIN) },
    { ...takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g304"), claimedAt: g3ConcTakeA2At },
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(g3ConcTakeA2At, 72 * HOUR + MIN) },
    { ...actRow(B2, SIGN_IN.b2, "example.sign-second", { objects: [OBJ_1] }), claimedAt: plusMs(g3ConcTakeA2At, 72 * HOUR + 2 * MIN) },
  ]);
  addEvidence("mutual-recovery-concurrent", {
    ledger: g3Concurrent,
    evidence: evidenceOf(g3Concurrent, {
      entries: [g3Concurrent.placed(7), g3Concurrent.placed(8)],
      seats: {
        [A.seat]: { take: g3Concurrent.placed(1), grant: null, passkeys: [g3Concurrent.placed(5), g3Concurrent.placed(6)] },
        [B.seat]: { take: g3Concurrent.placed(2), grant: null, passkeys: [g3Concurrent.placed(3), g3Concurrent.placed(4)] },
      },
    }),
    verdict: { signatures: 2, signers: 2, put: 2, says: "every-signature" },
  });

  const g3Loop = tckLedger([
    opening, takeA, takeB,
    linkRow(A2, SIGN_IN.a2, B.seat, "inv_00000000000000000000g305", plusMs(SIGN_IN.a2.challenge.issuedAt, 7 * DAY), B.passkey.record.did),
    takeOnLink(B2, SIGN_IN.b2, "inv_00000000000000000000g305"),
    { ...linkRow(B2, SIGN_IN.b2, A.seat, "inv_00000000000000000000g306", plusMs(SIGN_IN.b2.challenge.issuedAt, 7 * DAY), A.passkey.record.did), claimedAt: plusMs(takeB2At, 72 * HOUR + MIN) },
    { ...takeOnLink(A2, SIGN_IN.a2, "inv_00000000000000000000g306"), claimedAt: g3TakeA2At },
    { ...actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] }), claimedAt: plusMs(g3TakeA2At, 72 * HOUR + MIN) },
  ]);
  addEvidence("mutual-recovery-real-loop", {
    ledger: g3Loop,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g3Loop, {
      madeBy: ["example.sign-first"],
      entries: [g3Loop.placed(7)],
      seats: {
        [A.seat]: { take: g3Loop.placed(1), grant: null, passkeys: [g3Loop.placed(5), g3Loop.placed(6)] },
        [B.seat]: { take: g3Loop.placed(2), grant: null, passkeys: [g3Loop.placed(3), g3Loop.placed(4)] },
      },
    }),
  });

  // G4: passkeyOfTake requires the same take checks as rememberSignIn (establishment, principal, and passkey-vouched ceremony.signIn).
  const unvouchedTakeA = {
    body: entryBody("example.take", seatActor(A), { data: { invitation: "inv_000000000000000000000a01", role: "owner", passkey: A.passkey.record } }),
    signer: A.device,
  };
  const g4TakeUnvouched = tckLedger([opening, unvouchedTakeA, signFirst()]);
  addEvidence("take-unvouched", {
    ledger: g4TakeUnvouched,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g4TakeUnvouched, {
      madeBy: ["example.sign-first"],
      entries: [g4TakeUnvouched.placed(2)],
      seats: { [A.seat]: { take: g4TakeUnvouched.placed(1), grant: null } },
    }),
  });

  const unvouchedTakeA2 = {
    body: entryBody("example.take", seatActor(A2), { data: { invitation: "inv_000000000000000000000a02", passkey: A2.passkey.record } }),
    signer: A2.device,
  };
  const g4LaterUnvouched = tckLedger([opening, takeA, takeB, linkA2, unvouchedTakeA2, actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] })]);
  addEvidence("passkey-take-unvouched", {
    ledger: g4LaterUnvouched,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g4LaterUnvouched, {
      madeBy: ["example.sign-first"],
      entries: [g4LaterUnvouched.placed(5)],
      seats: { [A.seat]: { take: g4LaterUnvouched.placed(1), grant: null, passkeys: [g4LaterUnvouched.placed(3), g4LaterUnvouched.placed(4)] } },
    }),
  });

  const otherPrincipalTakeA = {
    body: entryBody("example.take", seatActor(A), { principal: TCK.otherHost.did, data: { invitation: "inv_000000000000000000000a01", role: "owner", passkey: A.passkey.record }, ceremony: { signIn: SIGN_IN.a } }),
    signer: A.device,
  };
  const g4OtherPrincipal = tckLedger([opening, otherPrincipalTakeA, signFirst()]);
  addEvidence("take-other-principal", {
    ledger: g4OtherPrincipal,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(g4OtherPrincipal, {
      madeBy: ["example.sign-first"],
      entries: [g4OtherPrincipal.placed(2)],
      seats: { [A.seat]: { take: g4OtherPrincipal.placed(1), grant: null } },
    }),
  });

  // H1 (OS-11 (2/2)h): a seat's first take is the take that takes the seat, which names a role (§7, step 9.6); a take on a
  // link names none. A host that shows a take on a link as the seat's first passkey would turn a put passkey into the
  // seat's own, unmarked and unwaited, so each of these is not checked.
  addEvidence("put-take-shown-as-first", {
    ledger: PB,
    madeBy: ["example.sign-second"],
    evidence: evidenceOf(PB, { madeBy: ["example.sign-second"], entries: [PB.placed(5)], seats: { [A.seat]: { take: PB.placed(1), grant: null }, [B.seat]: { take: PB.placed(4), grant: null } } }),
  });
  addEvidence("put-beside-maker-take-shown-as-first", {
    ledger: PM,
    evidence: evidenceOf(PM, { entries: [PM.placed(5), PM.placed(6)], seats: { [A.seat]: { take: PM.placed(1), grant: null }, [B.seat]: { take: PM.placed(4), grant: null } } }),
  });
  addEvidence("recovery-take-shown-as-first", {
    ledger: recSelfBefore,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(recSelfBefore, {
      madeBy: ["example.sign-first"],
      entries: [recSelfBefore.placed(7)],
      seats: { [A.seat]: { take: recSelfBefore.placed(4), grant: null, passkeys: [recSelfBefore.placed(5), recSelfBefore.placed(6)] } },
    }),
  });
  // The other way: a first take that names no role is not the one that takes the seat; a later take that names one is not a take on a link.
  const takeANoRole = takeRow(A, SIGN_IN.a, { invitation: "inv_000000000000000000000a01", passkey: A.passkey.record });
  const h1NoRole = tckLedger([opening, takeANoRole, takeB, grantM, signFirst(), signSecond()]);
  addEvidence("first-take-names-no-role", { ledger: h1NoRole, evidence: evidenceOf(h1NoRole, { entries: [h1NoRole.placed(4), h1NoRole.placed(5)], seats: seatsAB(h1NoRole) }) });
  const takeA2Role = takeRow(A2, SIGN_IN.a2, { invitation: "inv_000000000000000000000a02", role: "owner", passkey: A2.passkey.record });
  const h1LaterRole = tckLedger([opening, takeA, takeB, linkA2, takeA2Role, actRow(A2, SIGN_IN.a2, "example.sign-first", { objects: [OBJ_1] })]);
  addEvidence("later-take-names-a-role", {
    ledger: h1LaterRole,
    madeBy: ["example.sign-first"],
    evidence: evidenceOf(h1LaterRole, { madeBy: ["example.sign-first"], entries: [h1LaterRole.placed(5)], seats: { [A.seat]: { take: h1LaterRole.placed(1), grant: null, passkeys: [h1LaterRole.placed(3), h1LaterRole.placed(4)] } } }),
  });
}

// placed ──────────────────────────────────────────────────────────────────────
// §6.7: the rows a head answer places under its head (§11.4, the placed rows' ledger). The ledger holds the rows the
// refusals place too: one naming another establishment, one another principal, and one that is not an entry.
{
  const R = "ROW_NOT_WHAT_WAS_SIGNED";
  const zone = (z, more = {}) => ({ body: entryBody("example.zone", hostActor, { data: { zone: z }, ...more }), signer: TCK.host });
  const P = tckLedger([
    opening, //                                                                       0
    takeA, //                                                                         1
    zone("Asia/Karachi"), //                                                          2
    takeB, //                                                                         3
    zone("Asia/Kathmandu"), //                                                        4
    zone("Asia/Karachi", { establishment: OTHER_EST }), //                            5
    zone("Asia/Karachi", { principal: TCK.otherHost.did }), //                        6
    { ...zone("Asia/Karachi"), payloadType: "application/vnd.kash.seat-request+json" }, // 7
  ]);
  const n = P.rows.length;
  const seatA = { id: A.seat, passkey: A.passkey.record };
  const row = (L, i) => ({ stepIndex: i, body: L.rows[i].body });
  /** The opening, both zones and seat A's take, placed under the head of `size` rows; `o` replaces any of the three. */
  const placedOf = (o = {}, size = n) => ({ opening: P.placed(0, size), zones: [P.placed(2, size), P.placed(4, size)], takes: [P.placed(1, size)], ...o });
  const answerOf = (placed, head = P.headEnvelope(n)) => ({ head, placed });
  const addPlaced = (slug, { held = [P.headEnvelope(n)], seat = seatA, answer, outcome }) => {
    const input = { ledger: CTX, held, seat, answer };
    if (typeof outcome === "string") add("placed", slug, { input, valid: false, faults: [outcome] });
    else add("placed", slug, { input, expect: outcome, valid: true });
  };
  addPlaced("opening-alone", { seat: null, answer: answerOf({ opening: P.placed(0), zones: [], takes: [] }), outcome: { opening: row(P, 0), zones: [], takes: [] } });
  addPlaced("opening-zones-takes", { answer: answerOf(placedOf()), outcome: { opening: row(P, 0), zones: [row(P, 2), row(P, 4)], takes: [row(P, 1)] } });
  // A device that holds no seat yet reads every seat's take: only a seat it holds narrows them.
  addPlaced("takes-no-seat-held", { seat: null, answer: answerOf(placedOf({ takes: [P.placed(1), P.placed(3)] })), outcome: { opening: row(P, 0), zones: [row(P, 2), row(P, 4)], takes: [row(P, 1), row(P, 3)] } });
  // Any head the device holds will do: here the earlier of two, every path that head's.
  addPlaced("under-an-earlier-held-head", { held: [P.headEnvelope(5), P.headEnvelope(n)], answer: answerOf(placedOf({}, 5), P.headEnvelope(5)), outcome: { opening: row(P, 0), zones: [row(P, 2), row(P, 4)], takes: [row(P, 1)] } });

  // HEAD_NOT_THIS_LEDGERS: the head reader's own (§6.3), before anything else is read.
  addPlaced("other-host", { answer: answerOf(placedOf(), headEnvelope(P.tree, TCK.otherHost, n)), outcome: "HEAD_NOT_THIS_LEDGERS" });
  addPlaced("no-head", { answer: { placed: placedOf() }, outcome: "HEAD_NOT_THIS_LEDGERS" });
  // HEAD_NOT_HELD: this ledger's head, signed by its host, which the device does not hold.
  addPlaced("head-not-held", { held: [P.headEnvelope(n - 1)], answer: answerOf(placedOf()), outcome: "HEAD_NOT_HELD" });
  addPlaced("earlier-head-not-held", { answer: answerOf(placedOf({}, 5), P.headEnvelope(5)), outcome: "HEAD_NOT_HELD" });

  // ROW_NOT_WHAT_WAS_SIGNED, the whole answer refused: its shape.
  addPlaced("extra-member", { answer: answerOf({ ...placedOf(), more: [] }), outcome: R });
  const { takes: _takes, ...noTakes } = placedOf();
  addPlaced("missing-member", { answer: answerOf(noTakes), outcome: R });
  addPlaced("zones-not-a-list", { answer: answerOf(placedOf({ zones: P.placed(2) })), outcome: R });
  // A placement that does not prove.
  const at2 = P.placed(2);
  addPlaced("zone-path-does-not-prove", { answer: answerOf(placedOf({ zones: [{ ...at2, at: { ...at2.at, path: P.tree.path(3, n) } }] })), outcome: R });
  addPlaced("zone-step-moved", { answer: answerOf(placedOf({ zones: [{ ...at2, at: { ...at2.at, stepIndex: 3 } }] })), outcome: R });
  const at1 = P.placed(1);
  addPlaced("take-claimed-at-changed", { answer: answerOf(placedOf({ takes: [{ ...at1, at: { ...at1.at, claimedAt: plusMs(at1.at.claimedAt, 1000) } }] })), outcome: R });
  // The head of 4 rows holds rows 0 to 3: row 4, placed with its path in the head of 8, is past it.
  addPlaced("zone-past-head", { held: [P.headEnvelope(4)], answer: answerOf(placedOf({ zones: [P.placed(4)] }, 4), P.headEnvelope(4)), outcome: R });
  // A row that proves its place, and is not this ledger's.
  addPlaced("zone-other-establishment", { answer: answerOf(placedOf({ zones: [P.placed(5)] })), outcome: R });
  addPlaced("zone-other-principal", { answer: answerOf(placedOf({ zones: [P.placed(6)] })), outcome: R });
  addPlaced("zone-not-an-entry", { answer: answerOf(placedOf({ zones: [P.placed(7)] })), outcome: R });
  // The opening is the ledger's first row, signed by its host's key as itself.
  addPlaced("opening-not-row-0", { answer: answerOf(placedOf({ opening: P.placed(2) })), outcome: R });
  const openingOf = (slug, first) => {
    const Q = tckLedger([first, zone("Asia/Karachi")]);
    addPlaced(slug, { held: [Q.headEnvelope(2)], answer: answerOf({ opening: Q.placed(0), zones: [Q.placed(1)], takes: [] }, Q.headEnvelope(2)), outcome: R });
  };
  openingOf("opening-a-seats", takeA);
  openingOf("opening-another-host-key", { body: entryBody("example.open", { kind: "host", key: TCK.otherHost.did }), signer: TCK.otherHost });
  openingOf("opening-not-signed-by-host", { ...opening, signer: TCK.otherHost, keyid: TCK.host.did });
  // A take is a seat's row, and the seat's this device holds, when it holds one.
  addPlaced("take-by-the-host", { answer: answerOf(placedOf({ takes: [P.placed(2)] })), outcome: R });
  addPlaced("take-by-another-seat", { answer: answerOf(placedOf({ takes: [P.placed(1), P.placed(3)] })), outcome: R });

  // A take counts only as evidence counts it (§6.7 step 7, §7.3; OS-11t): the seat's own signature, by the device its
  // body names, under a sign-in its passkey made, with the passkey it names. Each row below proves its place in the
  // ledger and names seat A; only its signature, its sign-in or its passkey is not A's.
  const T = tckLedger([
    opening, //                                                                       0
    { ...takeA, signer: TCK.host }, //                                                1: the host's signature, as itself
    { ...takeA, signer: TCK.host, keyid: A.device.did }, //                           2: the host's signature, under A's device's name
    { ...takeA, signer: B.device }, //                                                3: another seat's device, as itself
    takeRow(A, SIGN_IN.b, { invitation: "inv_000000000000000000000a01", role: "owner", passkey: A.passkey.record }), // 4: B's sign-in
    takeRow(A, SIGN_IN.a, { invitation: "inv_000000000000000000000a01", role: "owner", passkey: B.passkey.record }), // 5: B's passkey
    zone("Asia/Karachi"), //                                                          6
  ]);
  const tn = T.rows.length;
  const takeOf = (slug, i) =>
    addPlaced(slug, { held: [T.headEnvelope(tn)], answer: answerOf({ opening: T.placed(0), zones: [T.placed(6)], takes: [T.placed(i)] }, T.headEnvelope(tn)), outcome: R });
  takeOf("take-signed-by-the-host", 1);
  takeOf("take-signed-by-the-host-as-the-device", 2);
  takeOf("take-signed-by-another-seats-device", 3);
  takeOf("take-statement-names-another-key", 4);
  takeOf("take-passkey-names-another-key", 5);
  // The owner's recovery is the host's link; the take on it is still the seat's own signature, and counts.
  const REC = tckLedger([
    opening, //                                                                       0
    takeA, //                                                                         1
    zone("Asia/Karachi"), //                                                          2
    { body: entryBody("example.recover", hostActor, { data: { claim: { id: "clm_000000000000000000000a01" } } }), signer: TCK.host }, // 3
    takeOnLink(A2, SIGN_IN.a2, "clm_000000000000000000000a01"), //                    4
  ]);
  addPlaced("take-on-the-owners-recovery", {
    held: [REC.headEnvelope(5)],
    answer: answerOf({ opening: REC.placed(0), zones: [REC.placed(2)], takes: [REC.placed(1), REC.placed(4)] }, REC.headEnvelope(5)),
    outcome: { opening: row(REC, 0), zones: [row(REC, 2)], takes: [row(REC, 1), row(REC, 4)] },
  });
}

// ── 11. The file ────────────────────────────────────────────────────────────

const names = new Set();
for (const c of cases) { assert(!names.has(c.name), `two cases named ${c.name}`); names.add(c.name); }
const out = join(dirname(fileURLToPath(import.meta.url)), "cases.json");
writeFileSync(out, `${JSON.stringify({ format: "seat@2", cases }, null, 2)}\n`);
console.log(`make-cases: ${cases.length} cases → ${out}`);
