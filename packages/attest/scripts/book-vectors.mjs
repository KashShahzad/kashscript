#!/usr/bin/env node
/**
 * The book's conformance vectors (BK-0; specs/book.md) — made and re-checked with **Node's own crypto and
 * nothing of ours**, so the files prove that a stranger builds a checker from the spec, SHA-256, RFC 6962
 * and RFC 8785 alone. attest reads the same files from the other side (test/book-vectors.test.ts).
 *
 *   node scripts/book-vectors.mjs           # write test/vectors/book/ once (refuses to overwrite)
 *   node scripts/book-vectors.mjs --check   # recompute everything from the committed files; exit 1 on any disagreement
 *
 * What the files hold: a book of 12 entries, every kind among them (the opening, rows, approvals, events,
 * a restore); every head with its name; an outline and the whole file; inclusion and consistency proofs;
 * one case for each of specs/book.md §6's seven checks; and planted faults, each of which must fail.
 *
 * The book's heads are unsigned (specs/book.md §3). Beside them stand copies signed by a SAMPLE key —
 * its seed is in keys.json, practice only, signing nothing real — solely so the kernel's signed-checkpoint
 * reader can read them (BK-P, finding 8). The book's checker never needs them.
 */

import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "test", "vectors", "book");

const TAG = "kash-book-entry-v1\n";
const CHECKPOINT_FORMAT = "kashscript-log-checkpoint/1";
const CHECKPOINT_TYPE = "application/vnd.kash.log-checkpoint+json";
const DAY = 86_400;

/* ── RFC 8785 (JCS), for the shapes the book uses: ASCII strings, safe integers, booleans, null, objects, arrays ── */
function jcs(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error(`not a safe integer: ${v}`);
    return String(v);
  }
  if (typeof v === "string") {
    for (const ch of v) if (ch < " " || ch > "~") throw new Error("a vector string is printable ASCII, so JSON.stringify is RFC 8785 here");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
  throw new Error(`no JCS form for ${typeof v}`);
}
const jcsBytes = (v) => Buffer.from(jcs(v), "utf8");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p, "utf8") : p)))).digest();
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => Buffer.from(s, "hex");
const textHash = (t) => hex(sha256(jcsBytes(t)));

/* ── RFC 6962 / RFC 9162, from the RFCs alone ── */
const leafOf = (held, kept) => sha256(Buffer.of(0x00), TAG, unhex(held), unhex(kept));
const node = (l, r) => sha256(Buffer.of(0x01), l, r);
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function mth(leaves, lo, hi) {
  if (hi - lo === 1) return leaves[lo];
  const k = split(hi - lo);
  return node(mth(leaves, lo, lo + k), mth(leaves, lo + k, hi));
}
function auditPath(leaves, m, lo, hi) {
  if (hi - lo === 1) return [];
  const k = split(hi - lo);
  if (m < lo + k) return [...auditPath(leaves, m, lo, lo + k), mth(leaves, lo + k, hi)];
  return [...auditPath(leaves, m, lo + k, hi), mth(leaves, lo, lo + k)];
}
function consistencyProof(leaves, first, second) {
  const sub = (m, lo, hi, whole) => {
    const n = hi - lo;
    if (m === n) return whole ? [] : [mth(leaves, lo, hi)];
    const k = split(n);
    if (m <= k) return [...sub(m, lo, lo + k, whole), mth(leaves, lo + k, hi)];
    return [...sub(m - k, lo + k, hi, false), mth(leaves, lo, lo + k)];
  };
  return sub(first, 0, second, true);
}

/* ── base58btc and did:kash (an Ed25519 did:kash body is the raw 32-byte key, base58btc) ── */
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b === 0) s = `1${s}`; else break; }
  return s;
}
const SPKI_PREFIX = unhex("302a300506032b6570032100");
const rawPubOfSpki = (der) => Buffer.from(der.subarray(der.length - 32));
const spkiOfRawPub = (raw) => Buffer.concat([SPKI_PREFIX, raw]);

/* ── DSSE: PAE and the envelope, from the DSSE spec ── */
const pae = (type, payload) => Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${payload.length} `, "utf8"), payload]);

/* ── the book's texts (specs/book.md §1) ── */
const SHAPES = {
  "held row": ["contentId", "kind", "receipt", "side", "v"],
  "held approval": ["acceptance", "kind", "request", "side", "v"],
  "held event": ["kind", "random", "side", "v"],
  "held opening": ["kind", "random", "side", "v"],
  "held restore": ["kind", "random", "side", "v"],
  "kept row": ["chainHash", "kind", "random", "receivedAtUnix", "side", "step", "stream", "v", "writtenAtUnix"],
  "kept approval": ["kind", "random", "receivedAtUnix", "side", "v"],
  "kept event": ["kind", "random", "side", "v", "what"],
  "kept opening": ["kind", "logId", "random", "side", "v"],
  "kept restore": ["copyOfUnix", "kind", "random", "restoredAtUnix", "side", "v"],
};
function shapeFaults(text, side) {
  if (typeof text !== "object" || text === null || Array.isArray(text)) return ["not an object"];
  const faults = [];
  if (text.v !== "book/1") faults.push("v is not book/1");
  if (text.side !== side) faults.push(`side is not ${side}`);
  const want = SHAPES[`${side} ${text.kind}`];
  if (want === undefined) return [...faults, `no such kind: ${String(text.kind)}`];
  const got = Object.keys(text).sort().join(",");
  if (got !== want.join(",")) faults.push(`fields are ${got}, not ${want.join(",")}`);
  return faults;
}

/* ── the reference checker (specs/book.md §6) — what a stranger writes from the spec ── */
function headsOf(entries) {
  // entries: [{held, kept}] hex pairs, the journal's order. Returns [{treeSize, payload, name}].
  const opening = entries[0];
  if (opening?.open?.kept?.kind !== "opening") throw new Error("the first entry is the opening, and the outline always opens it");
  const logId = opening.open.kept.logId;
  const leaves = entries.map((e) => leafOf(e.held, e.kept));
  const heads = [];
  for (let n = 1; n <= leaves.length; n++) {
    const payload = {
      format: CHECKPOINT_FORMAT,
      logId,
      treeSize: n,
      rootHash: hex(mth(leaves, 0, n)),
      timestampUnix: 0,
      previous: n === 1 ? null : { treeSize: n - 1, rootHash: heads[n - 2].payload.rootHash },
    };
    heads.push({ treeSize: n, payload, name: textHash(payload) });
  }
  return heads;
}
/**
 * `outline`: a book-outline/1 document. `holds`: what somebody holds — approvals as
 * {signedAtUnix, askedAfterOpening, line, approves?, heldHash} (`line` is the Book line's 64 hex or null;
 * `approves` names the held hash of the work it approves; `heldHash` is the approval's own §1 held hash) —
 * and records as {heldHash}. `olderOutline`, `whole`: optional. Returns the checks that show, as numbers.
 */
function check(outline, holds = [], olderOutline = null, whole = null) {
  const shows = [];
  const say = (n, what) => shows.push({ check: n, what });
  const heads = headsOf(outline.entries);
  const nameToSize = new Map(heads.map((h) => [h.name, h.treeSize]));
  const places = new Map();
  outline.entries.forEach((e, i) => {
    const at = places.get(e.held) ?? [];
    at.push(i);
    places.set(e.held, at);
  });
  const approvals = holds.filter((h) => h.line !== undefined);
  for (const a of approvals) {
    if (a.line === null) {
      if (a.askedAfterOpening) say(4, "an approval names no book, though it was asked after the opening");
      continue;
    }
    const size = nameToSize.get(a.line);
    if (size === undefined) { say(1, "an approval names a book that this is not"); continue; }
    if (a.approves !== undefined) {
      const at = places.get(a.approves);
      if (at === undefined || at[0] >= size) say(2, "an approval names a book that does not yet hold the work it approves");
    }
    for (const b of approvals) {
      if (b === a || b.heldHash === undefined || b.signedAtUnix === undefined || a.signedAtUnix === undefined) continue;
      if (b.signedAtUnix + DAY >= a.signedAtUnix) continue;
      const at = places.get(b.heldHash);
      if (at === undefined || at[0] >= size) say(2, "an approval names a book that does not hold another approval of the same book the checker also holds, signed more than a day earlier");
    }
  }
  for (const h of holds) {
    if (h.heldHash === undefined) continue;
    const at = places.get(h.heldHash);
    if (at === undefined) say(3, "something somebody holds is not in the book");
    else if (at.length > 1) say(3, "something somebody holds stands in the book twice");
  }
  outline.entries.forEach((e, i) => {
    if (e.open === undefined) return;
    const faults = [...shapeFaults(e.open.held, "held"), ...shapeFaults(e.open.kept, "kept")];
    if (faults.length > 0 || textHash(e.open.held) !== e.held || textHash(e.open.kept) !== e.kept) {
      say(5, `the opened entry at place ${i} is not what stands there`);
    }
  });
  if (olderOutline !== null) {
    const m = olderOutline.entries.length;
    const olderRoot = hex(mth(olderOutline.entries.map((e) => leafOf(e.held, e.kept)), 0, m));
    const prefixRoot = m <= outline.entries.length ? hex(mth(outline.entries.map((e) => leafOf(e.held, e.kept)), 0, m)) : null;
    if (olderRoot !== prefixRoot) say(6, "an older outline is not the beginning of this one");
  }
  if (whole !== null) {
    const seenReceipt = new Map();
    const seenRequest = new Map();
    whole.entries.forEach((e, i) => {
      if (e.erased === true) return;
      if (e.open === undefined) { say(7, `the place ${i} is missing from the whole file`); return; }
      if (textHash(e.open.held) !== e.held || textHash(e.open.kept) !== e.kept) say(7, `a link does not hold at place ${i}`);
      const kind = e.open.held.kind;
      if (kind === "row") {
        if (seenReceipt.has(e.open.held.receipt)) say(7, `two entries claim receipt ${e.open.held.receipt}`);
        seenReceipt.set(e.open.held.receipt, i);
      }
      if (kind === "approval") {
        if (seenRequest.has(e.open.held.request)) say(7, `two entries claim the request ${e.open.held.request}`);
        seenRequest.set(e.open.held.request, i);
      }
    });
  }
  return shows;
}

/* ── making the vectors ── */
function makeBook() {
  const kp = generateKeyPairSync("ed25519");
  const rawPub = rawPubOfSpki(kp.publicKey.export({ format: "der", type: "spki" }));
  const did = `did:kash:${base58(rawPub)}`;
  const logId = `${did}/log/book`;
  const rand = () => hex(randomBytes(32));
  const T = 1_799_000_000;

  const texts = [];
  const add = (held, kept) => texts.push({ held, kept });
  add({ v: "book/1", side: "held", kind: "opening", random: rand() }, { v: "book/1", side: "kept", kind: "opening", logId, random: rand() });
  const row = (receipt, step, at) =>
    add(
      { v: "book/1", side: "held", kind: "row", contentId: hex(sha256(`SAMPLE record ${receipt}`)), receipt },
      { v: "book/1", side: "kept", kind: "row", chainHash: hex(sha256(`SAMPLE chain ${receipt}`)), stream: "SAMPLE-stream-1", step, receivedAtUnix: at, writtenAtUnix: at + 1, random: rand() },
    );
  const approval = (n, at) =>
    add(
      { v: "book/1", side: "held", kind: "approval", acceptance: hex(sha256(`SAMPLE acceptance ${n}`)), request: `SAMPLE-request-${n}` },
      { v: "book/1", side: "kept", kind: "approval", receivedAtUnix: at, random: rand() },
    );
  row(1, 0, T + 100);
  row(2, 1, T + 200);
  approval(1, T + 300);
  add({ v: "book/1", side: "held", kind: "event", random: rand() }, { v: "book/1", side: "kept", kind: "event", what: "the organisation's key changed; the log id does not", random: rand() });
  row(3, 2, T + 500);
  approval(2, T + 600);
  add({ v: "book/1", side: "held", kind: "restore", random: rand() }, { v: "book/1", side: "kept", kind: "restore", restoredAtUnix: T + 700, copyOfUnix: T + 650, random: rand() });
  row(4, 3, T + 800);
  add({ v: "book/1", side: "held", kind: "event", random: rand() }, { v: "book/1", side: "kept", kind: "event", what: "SAMPLE event", random: rand() });
  approval(3, T + 1000);
  row(5, 4, T + 1100);

  const entries = texts.map((t, index) => {
    const held = textHash(t.held);
    const kept = textHash(t.kept);
    return { index, kind: t.held.kind, held: { text: t.held, hash: held }, kept: { text: t.kept, hash: kept }, leaf: hex(leafOf(held, kept)) };
  });
  return { kp, rawPub, did, logId, T, entries };
}

function outlineOf(entries, did, openAt, madeAtUnix) {
  return {
    format: "book-outline/1",
    key: did,
    madeAtUnix,
    entries: entries.map((e) => {
      const base = { held: e.held.hash, kept: e.kept.hash };
      return e.kind === "opening" || e.kind === "restore" || openAt.includes(e.index) ? { ...base, open: { held: e.held.text, kept: e.kept.text } } : base;
    }),
  };
}

function signedHead(payload, kp, did) {
  const payloadBytes = jcsBytes(payload);
  const sig = edSign(null, pae(CHECKPOINT_TYPE, payloadBytes), kp.privateKey);
  return { payloadType: CHECKPOINT_TYPE, payload: payloadBytes.toString("base64"), signatures: [{ keyid: did, sig: sig.toString("base64") }] };
}

function generate() {
  if (existsSync(join(OUT, "book.json"))) {
    console.error(`refusing to overwrite ${OUT} — the vectors were made once (delete the folder by hand only with a reason)`);
    process.exit(1);
  }
  mkdirSync(join(OUT, "refusals"), { recursive: true });
  mkdirSync(join(OUT, "faults"), { recursive: true });
  const w = (name, v) => writeFileSync(join(OUT, name), `${JSON.stringify(v, null, 2)}\n`);

  const { kp, rawPub, did, logId, T, entries } = makeBook();
  const outline = outlineOf(entries, did, [1], T + 2000);
  const heads = headsOf(outline.entries);
  const whole = { format: "book-whole/1", key: did, madeAtUnix: T + 2000, entries: entries.map((e) => ({ held: e.held.hash, kept: e.kept.hash, open: { held: e.held.text, kept: e.kept.text } })) };
  const leaves = entries.map((e) => unhex(e.leaf));

  w("keys.json", {
    note: "SAMPLE key, practice only, signing nothing real. The book's heads are unsigned; the signed copies exist solely so the kernel's signed-checkpoint reader can read them (specs/book.md §9).",
    did,
    publicKeyHex: hex(rawPub),
    privateKeyPkcs8Hex: hex(kp.privateKey.export({ format: "der", type: "pkcs8" })),
  });
  w("book.json", { note: "a SAMPLE book of 12 entries, every kind among them (specs/book.md §1)", logId, entries });
  w("heads.json", { note: "every head and its name: the SHA-256 of the payload's RFC 8785 bytes (specs/book.md §3)", heads });
  for (const n of [1, 7, 12]) w(`head-${n}.dsse.json`, signedHead(heads[n - 1].payload, kp, did));
  w("outline.json", outline);
  w("whole.json", whole);
  w("inclusion.json", {
    note: "audit paths (RFC 6962 §2.1.1), nearest sibling first — an approval and a row, each in two heads",
    cases: [3, 1].flatMap((index) =>
      [7, 12].map((treeSize) => ({ what: `entry ${index} (${entries[index].kind}) in the head of ${treeSize}`, leafIndex: index, treeSize, rootHash: heads[treeSize - 1].payload.rootHash, path: auditPath(leaves.slice(0, treeSize), index, 0, treeSize).map(hex) })),
    ),
  });
  w("consistency-7-12.json", {
    format: "kashscript-log-consistency/1",
    logId,
    first: 7,
    second: 12,
    path: consistencyProof(leaves, 7, 12).map(hex),
    checkpoints: { first: signedHead(heads[6].payload, kp, did), second: signedHead(heads[11].payload, kp, did) },
  });

  // One case per check (specs/book.md §6). Each holds its inputs and the check that must show.
  const approvalOf = (index, sizeNamed, signedAtUnix) => ({
    signedAtUnix,
    askedAfterOpening: true,
    line: sizeNamed === null ? null : heads[sizeNamed - 1].name,
    heldHash: entries[index].held.hash,
  });
  const r = (n, says, inputs) => w(`refusals/check-${n}.json`, { check: n, says, ...inputs });
  r(1, "an approval names a book that this is not", { holds: [{ ...approvalOf(3, 12, T + 300), line: hex(sha256("SAMPLE unknown head")) }] });
  r(2, "an approval names a book that does not yet hold the work it approves; and one that does not hold an approval signed more than a day earlier", {
    holds: [
      { ...approvalOf(6, 2, T + 600), approves: entries[5].held.hash },
      { ...approvalOf(3, 2, T + 300 + 2 * DAY), approves: entries[1].held.hash },
      approvalOf(6, 7, T + 600),
    ],
  });
  r(3, "a record somebody holds is not in the book", { holds: [{ heldHash: hex(sha256("SAMPLE record never written")) }] });
  r(4, "an approval names no book, though it was asked after the opening", { holds: [approvalOf(10, null, T + 1000)] });
  const tamperedOutline = structuredClone(outline);
  tamperedOutline.entries[7].open.kept.copyOfUnix = T + 651;
  r(5, "an opened entry is not what stands at its place", { outline: tamperedOutline });
  const forked = outlineOf(entries, did, [], T + 900);
  forked.entries = forked.entries.slice(0, 7);
  forked.entries[5] = { held: hex(sha256("SAMPLE forked held")), kept: hex(sha256("SAMPLE forked kept")) };
  forked.entries[0] = outline.entries[0];
  r(6, "an older outline is not the beginning of this one", { olderOutline: forked });
  const doubled = structuredClone(whole);
  doubled.entries[11] = structuredClone(whole.entries[8]);
  r(7, "two entries claim one receipt", { whole: doubled });

  // Planted faults: each must fail (specs/book.md §9; test/book-vectors.test.ts holds attest to them).
  const badHead = structuredClone(heads[11].payload);
  badHead.rootHash = hex(sha256("SAMPLE wrong root"));
  const badEnvelope = signedHead(heads[11].payload, kp, did);
  w("faults/head-root-tampered.dsse.json", { ...badEnvelope, payload: jcsBytes(badHead).toString("base64") });
  const badConsistency = JSON.parse(readFileSync(join(OUT, "consistency-7-12.json"), "utf8"));
  badConsistency.path[0] = hex(sha256("SAMPLE wrong sibling"));
  w("faults/consistency-path-tampered.json", badConsistency);
  const inc = JSON.parse(readFileSync(join(OUT, "inclusion.json"), "utf8")).cases[0];
  w("faults/inclusion-path-tampered.json", { ...inc, path: [hex(sha256("SAMPLE wrong sibling")), ...inc.path.slice(1)] });

  w("faults/faults.json", {
    note: "what each planted fault must do",
    cases: [
      { file: "head-root-tampered.dsse.json", fails: "the signature no longer verifies, and the payload's name is no head of the book" },
      { file: "consistency-path-tampered.json", fails: "the consistency proof no longer verifies" },
      { file: "inclusion-path-tampered.json", fails: "the audit path no longer reaches the root" },
    ],
  });

  writeFileSync(
    join(OUT, "README.md"),
    `# The book's conformance vectors (BK-0)

Made once by \`scripts/book-vectors.mjs\`, with Node's own crypto and nothing of ours; \`--check\` re-verifies
every committed file from the spec's rules alone (specs/book.md). \`test/book-vectors.test.ts\` reads the same
files with attest — the kernel and a stranger's implementation must agree on every byte.

- **The heads are unsigned, as the design's are** (specs/book.md §3): a head's name is the SHA-256 of its
  payload's RFC 8785 bytes, and nobody's signature is needed to work it out. The \`head-*.dsse.json\` copies are
  signed by the SAMPLE key in \`keys.json\` — practice only, signing nothing real — solely so the kernel's
  signed-checkpoint reader can read them (BK-P, finding 8). A grade-3 book, where the host cannot sign, is the
  same case.
- \`refusals/check-N.json\` is one case per check of specs/book.md §6, with the outline it runs against
  (\`outline.json\` unless the case carries its own) and what must show.
- \`faults/\` are planted faults; each must fail, in attest and in any checker built from the spec.
- The \`acceptance\`, \`contentId\` and \`chainHash\` values are SAMPLE hashes: the engine's real rules for them
  are specs/book.md §1's words, which BK-1 builds and tests engine-side.
`,
  );
  console.log(`wrote ${OUT}`);
}

/* ── --check: recompute everything from the committed files ── */
function checkAll() {
  const read = (name) => JSON.parse(readFileSync(join(OUT, name), "utf8"));
  let failures = 0;
  const must = (ok, what) => {
    if (!ok) { failures += 1; console.error(`FAIL: ${what}`); } else console.log(`  ok: ${what}`);
  };

  const keys = read("keys.json");
  const book = read("book.json");
  const headsFile = read("heads.json");
  const outline = read("outline.json");
  const whole = read("whole.json");
  const pub = createPublicKey({ key: spkiOfRawPub(unhex(keys.publicKeyHex)), format: "der", type: "spki" });
  must(`did:kash:${base58(unhex(keys.publicKeyHex))}` === keys.did, "the SAMPLE did is its key, base58btc");

  for (const e of book.entries) {
    must(shapeFaults(e.held.text, "held").length === 0 && shapeFaults(e.kept.text, "kept").length === 0, `entry ${e.index} (${e.kind}): the texts have their kind's exact fields`);
    must(textHash(e.held.text) === e.held.hash && textHash(e.kept.text) === e.kept.hash, `entry ${e.index}: held and kept are the SHA-256 of the texts' RFC 8785 bytes`);
    must(hex(leafOf(e.held.hash, e.kept.hash)) === e.leaf, `entry ${e.index}: the leaf is SHA-256(0x00 ‖ tag ‖ held ‖ kept)`);
  }
  const recomputed = headsOf(outline.entries);
  must(JSON.stringify(recomputed) === JSON.stringify(headsFile.heads), "every head and name recomputed from the outline alone matches heads.json");
  must(recomputed[0].payload.logId === book.logId && book.logId === `${keys.did}/log/book`, "the log id is the opening's, <did>/log/book, fixed at the opening");
  must(recomputed.every((h) => h.payload.timestampUnix === 0), "every head states no time");

  for (const n of [1, 7, 12]) {
    const env = read(`head-${n}.dsse.json`);
    const payloadBytes = Buffer.from(env.payload, "base64");
    must(payloadBytes.equals(jcsBytes(recomputed[n - 1].payload)), `head-${n}: the envelope's payload is the head's RFC 8785 bytes`);
    must(hex(sha256(payloadBytes)) === recomputed[n - 1].name, `head-${n}: the name is the SHA-256 of those bytes`);
    must(env.signatures[0].keyid === keys.did && edVerify(null, pae(env.payloadType, payloadBytes), pub, Buffer.from(env.signatures[0].sig, "base64")), `head-${n}: the SAMPLE signature verifies over the PAE`);
  }

  const leaves = book.entries.map((e) => unhex(e.leaf));
  for (const c of read("inclusion.json").cases) {
    const path = auditPath(leaves.slice(0, c.treeSize), c.leafIndex, 0, c.treeSize).map(hex);
    must(JSON.stringify(path) === JSON.stringify(c.path) && hex(mth(leaves, 0, c.treeSize)) === c.rootHash, `inclusion: ${c.what}`);
  }
  const cons = read("consistency-7-12.json");
  must(JSON.stringify(consistencyProof(leaves, cons.first, cons.second).map(hex)) === JSON.stringify(cons.path), "consistency 7 → 12: the proof is RFC 9162 §2.1.4.1's");

  for (const e of whole.entries) must(textHash(e.open.held) === e.held && textHash(e.open.kept) === e.kept, `the whole file's entry at held ${e.held.slice(0, 8)}… opens to its hashes`);
  must(check(outline, [], null, whole).length === 0, "the honest outline and whole file show nothing");
  const honestPrefix = { ...outline, entries: outline.entries.slice(0, 7) };
  must(check(outline, [], honestPrefix, null).length === 0, "an honest older outline is the beginning of this one");

  for (let n = 1; n <= 7; n++) {
    const c = read(`refusals/check-${n}.json`);
    const shows = check(c.outline ?? outline, c.holds ?? [], c.olderOutline ?? null, c.whole ?? null);
    must(shows.some((s) => s.check === n), `refusals/check-${n}: check ${n} shows — ${c.says}`);
    for (const s of shows) console.log(`      check ${s.check}: ${s.what}`);
  }

  const badHead = read("faults/head-root-tampered.dsse.json");
  const badBytes = Buffer.from(badHead.payload, "base64");
  must(!edVerify(null, pae(badHead.payloadType, badBytes), pub, Buffer.from(badHead.signatures[0].sig, "base64")), "fault: the tampered head's signature no longer verifies");
  must(!recomputed.some((h) => h.name === hex(sha256(badBytes))), "fault: the tampered head's name is no head of the book");
  const badCons = read("faults/consistency-path-tampered.json");
  must(JSON.stringify(consistencyProof(leaves, badCons.first, badCons.second).map(hex)) !== JSON.stringify(badCons.path), "fault: the tampered consistency path is not the proof");
  const badInc = read("faults/inclusion-path-tampered.json");
  must(JSON.stringify(auditPath(leaves.slice(0, badInc.treeSize), badInc.leafIndex, 0, badInc.treeSize).map(hex)) !== JSON.stringify(badInc.path), "fault: the tampered audit path is not the path");

  if (failures > 0) { console.error(`\n${failures} failure(s)`); process.exit(1); }
  console.log("\nevery vector recomputed from the committed files; every refusal shows; every planted fault fails");
}

if (process.argv.includes("--check")) checkAll();
else generate();
