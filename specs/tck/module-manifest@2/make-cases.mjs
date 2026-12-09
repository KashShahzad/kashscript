// make-cases.mjs: the conformance cases of module-manifest/2.
//
// It follows specs/module-manifest.md §10.5 and writes cases.json beside itself:
// one case for each row of §10.6, in the table's order.
//
//   node make-cases.mjs
//
// Node 20 or later, not Bun (§9.4's last note: Bun 1.2.5's node:crypto exports a
// wrong Ed25519 public key). It uses only Node's built-in modules and imports none
// of this repository's code. It holds no private key: each key is derived from
// SHA-256 of a public label (§10.5), so it stands behind nothing. cases.json holds
// no seed, no private scalar and no PKCS8 or JWK `d`; the last check makes sure.
//
// Before it writes, it recomputes every value that §0.3, §9 and §10.5 print (the
// keys, the DIDs, the words hashes, the payloads' sizes, the manifest hashes and the
// signatures) and stops if one differs. It then prints the size and SHA-256 of the
// file it wrote, to compare with §10.5. It does not hold that hash.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const clone = (v) => JSON.parse(JSON.stringify(v));

function expect(what, actual, expected) {
  if (actual !== expected) throw new Error(`${what}: computed ${actual}, the spec prints ${expected}`);
}

// ---------------------------------------------------------------------------
// §0.3 Canonical bytes: JCS (RFC 8785)
// ---------------------------------------------------------------------------
// Every value here is a string, an integer, a boolean, null, an array or a plain
// object. For those, JSON.stringify writes each scalar exactly as §0.3 lists (the
// escapes, -0 as 0), so JCS's own work is the order of members: names compared as
// arrays of UTF-16 code units, which is what Array.prototype.sort does with no
// comparator.

function jcs(value) {
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  if (isObject(value)) {
    const members = Object.keys(value).sort().map((name) => `${JSON.stringify(name)}:${jcs(value[name])}`);
    return `{${members.join(",")}}`;
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error(`not an integer: ${value}`);
  if (value !== null && !["string", "number", "boolean"].includes(typeof value)) throw new Error(`not JSON: ${value}`);
  return JSON.stringify(value);
}

const utf8 = (text) => Buffer.from(text, "utf8");
const jcsBytes = (value) => utf8(jcs(value));

// ---------------------------------------------------------------------------
// §0.4 Hashes and base64
// ---------------------------------------------------------------------------

const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
const sha256hex = (bytes) => sha256(bytes).toString("hex");
const wordsHash = (doc) => sha256hex(jcsBytes(doc)); // a words document's words hash
const manifestHash = (manifest) => sha256hex(jcsBytes(manifest));
const base64 = (bytes) => Buffer.from(bytes).toString("base64"); // RFC 4648 §4, padded

// ---------------------------------------------------------------------------
// §0.5 Keys: base58btc, did:key and did:kash
// ---------------------------------------------------------------------------

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58btc(bytes) {
  let n = 0n;
  for (const byte of bytes) n = n * 256n + BigInt(byte); // one big-endian integer
  let text = "";
  while (n > 0n) {
    text = BASE58_ALPHABET[Number(n % 58n)] + text;
    n /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = "1" + text; // each leading zero byte adds a leading 1
  }
  return text;
}

const ED25519_PUB = Buffer.from([0xed, 0x01]);
const didKeyOf = (publicKey) => `did:key:z${base58btc(Buffer.concat([ED25519_PUB, publicKey]))}`;
const didKashOf = (publicKey) => `did:kash:${base58btc(publicKey)}`;

// ---------------------------------------------------------------------------
// §10.5 Keys: each seed is SHA-256(UTF-8(label)), used as an Ed25519 seed
// ---------------------------------------------------------------------------

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex"); // RFC 8410

function keyOf(label) {
  const seed = sha256(utf8(label));
  const pkcs8 = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  // The spellings of the private key that must never reach cases.json (checked at the end).
  const secrets = [seed.toString("hex"), seed.toString("base64"), seed.toString("base64url"), pkcs8.toString("base64")];
  return { privateKey, publicKey, did: didKeyOf(publicKey), secrets };
}

const P = keyOf("module-manifest/2 worked example");
const S = keyOf("module-manifest/2 stranger");
const P_KASH = didKashOf(P.publicKey); // the same key as P, did:kash spelling

expect("P's public key", P.publicKey.toString("hex"), "c5d7a2ef311546950a9f8923744eea91414d79a8220fdcf060dbd1d5000a19d9");
expect("P", P.did, "did:key:z6MksmZ58BtC5nDC2PJubZpL5sc7ze1FLf3C88mL6KDuRBJQ");
expect("P-kash", P_KASH, "did:kash:EKJ2XwdkkEiiutUCuzrVEn48B4jPvmnqS7rQG3FtVxX2");
expect("S's public key", S.publicKey.toString("hex"), "f59448d753d5536edb04cac8e2d3e2a3276b977443b7b941869cefac78c1e3b1");
expect("S", S.did, "did:key:z6Mkvyu5Je8fVa5v5GXYhiZvMJGjRQuw4qbHYpgFBX4id3XE");

// ---------------------------------------------------------------------------
// §0.6 The envelope: DSSE, and §0.7 Ed25519 (pure, no context)
// ---------------------------------------------------------------------------

const MANIFEST_PAYLOAD_TYPE = "application/vnd.kash.module-manifest+json";

function pae(type, body) {
  return Buffer.concat([utf8(`DSSEv1 ${utf8(type).length} ${type} ${body.length} `), body]);
}

const signatureOf = (key, payload) => base64(sign(null, pae(MANIFEST_PAYLOAD_TYPE, payload), key.privateKey));

// ---------------------------------------------------------------------------
// JSON Pointer (RFC 6901) and the four JSON Patch operations used (RFC 6902)
// ---------------------------------------------------------------------------

function tokensOf(pointer) {
  if (pointer === "") return []; // the whole document
  if (!pointer.startsWith("/")) throw new Error(`not a JSON Pointer: ${pointer}`);
  return pointer.slice(1).split("/").map((t) => t.replaceAll("~1", "/").replaceAll("~0", "~"));
}

function arrayIndex(array, token, { append }) {
  if (append && token === "-") return array.length; // "-" appends
  if (!/^(0|[1-9][0-9]*)$/.test(token)) throw new Error(`not an array index: ${token}`);
  const i = Number(token);
  if (i > array.length || (!append && i === array.length)) throw new Error(`no element ${token}`);
  return i;
}

function walk(doc, tokens, pointer) {
  let node = doc;
  for (const token of tokens) {
    if (Array.isArray(node)) node = node[arrayIndex(node, token, { append: false })];
    else if (isObject(node) && Object.hasOwn(node, token)) node = node[token];
    else throw new Error(`nothing at ${pointer}`);
  }
  return node;
}

// Applies one operation and returns the document, which is a new one when the root is replaced.
function applyOp(doc, step) {
  const { op, path } = step;
  if (op === "copy") return applyOp(doc, { op: "add", path, value: walk(doc, tokensOf(step.from), step.from) });
  const tokens = tokensOf(path);
  if (tokens.length === 0) {
    if (op === "remove") throw new Error("cannot remove the whole document");
    return clone(step.value);
  }
  const parent = walk(doc, tokens.slice(0, -1), path);
  const last = tokens[tokens.length - 1];
  if (Array.isArray(parent)) {
    if (op === "add") parent.splice(arrayIndex(parent, last, { append: true }), 0, clone(step.value));
    else if (op === "replace") parent[arrayIndex(parent, last, { append: false })] = clone(step.value);
    else if (op === "remove") parent.splice(arrayIndex(parent, last, { append: false }), 1);
    else throw new Error(`unknown operation ${op}`);
  } else if (isObject(parent)) {
    if (op !== "add" && !Object.hasOwn(parent, last)) throw new Error(`nothing at ${path}`);
    if (op === "remove") delete parent[last];
    else if (op === "add" || op === "replace") parent[last] = clone(step.value);
    else throw new Error(`unknown operation ${op}`);
  } else {
    throw new Error(`no object or array holds ${path}`);
  }
  return doc;
}

// ---------------------------------------------------------------------------
// §0.3's example: the conformance case words-doc-jcs, as printed there
// ---------------------------------------------------------------------------
// The characters §0.3 prints as escapes are built from their code points, so that
// this file holds no invisible character.

const E_ACUTE = String.fromCodePoint(0x00e9); // U+00E9, e acute
const GRINNING_FACE = String.fromCodePoint(0x1f600); // U+1F600, the UTF-16 pair D83D DE00
const FULLWIDTH_A = String.fromCodePoint(0xff21); // U+FF21, fullwidth A
const BELL = String.fromCodePoint(0x0007); // U+0007, which JCS writes as an escape
const LINE_SEPARATOR = String.fromCodePoint(0x2028); // U+2028, which JCS writes raw

const JCS_EXAMPLE = {
  "v": "words/1",
  "lang": "en",
  "words": {
    "a": "plain",
    "B": "capital",
    [E_ACUTE]: "e acute",
    [GRINNING_FACE]: "astral",
    [FULLWIDTH_A]: "fullwidth",
    "esc": "quote \" backslash \\ bell " + BELL + " line\nend",
    "sep": "line" + LINE_SEPARATOR + "separator",
    "slash": "a/b",
  },
};
const JCS_EXAMPLE_SHA256 = "d4ec0802e3ab344b5f6aecc922f6918e9d757e17fae0e6f5a1f0fa75409312db";

expect("§0.3: the example's JCS size", jcsBytes(JCS_EXAMPLE).length, 203);
expect("§0.3: the example's SHA-256", wordsHash(JCS_EXAMPLE), JCS_EXAMPLE_SHA256);

// ---------------------------------------------------------------------------
// The bases (§10.5)
// ---------------------------------------------------------------------------

const LANGUAGES = ["en", "ur", "ur-Latn"];

// The module: the manifest of §9.3, as printed there (publisher P).
const MODULE_MANIFEST = {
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
};

// The module's words: the three documents of §9.2, in their JCS form as printed there.
const MODULE_WORDS = {
  "en": {"lang":"en","v":"words/1","words":{"act.tool.add":"Add a tool","act.tool.lend":"Lend","act.tool.lend.confirm":"Lend {tool}, back by {dueBack}.","act.tool.return":"Take back","class.at-risk":"At risk","class.error":"Error","class.improvement":"Improvement","class.reckless":"Reckless","consequence.about-a-person":"About a person","consequence.binds":"Binds","consequence.prepare":"Prepares","consequence.reaches-out":"Reaches out","consequence.read":"Reads","consequence.routine":"Routine","field.dueBack":"Due back","field.lentBy":"Lent by","field.name":"Name","field.tool":"Tool","grouping.nothing":"No grouping","grouping.period":"By period","grouping.place":"By place","grouping.procedure":"By procedure","grouping.project":"By project","grouping.thing":"By thing","helper.does":"A helper does it","helper.no":"No helper","helper.prepares":"A helper prepares it","object.tool":"Tool","role.keeper":"Keeper","state.tool.in":"In the room","state.tool.lent":"Lent out","total.tools-lent":"Tools lent","view.tools":"All tools","view.tools.due":"Tools due back","view.tools.due.empty":"Nothing is due back.","view.tools.empty":"No tools yet."}},
  "ur": {"lang":"ur","v":"words/1","words":{"act.tool.add":"اوزار شامل کریں","act.tool.lend":"ادھار دیں","act.tool.lend.confirm":"{tool} ادھار دیں، واپسی {dueBack} تک۔","act.tool.return":"واپس لیں","class.at-risk":"خطرے میں","class.error":"غلطی","class.improvement":"بہتری","class.reckless":"بے احتیاطی","consequence.about-a-person":"کسی شخص کے بارے میں","consequence.binds":"پابند کرنا","consequence.prepare":"تیاری","consequence.reaches-out":"باہر رابطہ","consequence.read":"پڑھنا","consequence.routine":"معمول کا کام","field.dueBack":"واپسی کی تاریخ","field.lentBy":"ادھار دینے والا","field.name":"نام","field.tool":"اوزار","grouping.nothing":"کوئی گروہ نہیں","grouping.period":"مدت","grouping.place":"جگہ","grouping.procedure":"طریقہ کار","grouping.project":"منصوبہ","grouping.thing":"چیز","helper.does":"مددگار کرتا ہے","helper.no":"مددگار نہیں","helper.prepares":"مددگار تیار کرتا ہے","object.tool":"اوزار","role.keeper":"نگران","state.tool.in":"کمرے میں","state.tool.lent":"ادھار پر","total.tools-lent":"ادھار دیے گئے اوزار","view.tools":"سب اوزار","view.tools.due":"واپسی کے منتظر اوزار","view.tools.due.empty":"کوئی اوزار واپسی کا منتظر نہیں۔","view.tools.empty":"ابھی کوئی اوزار نہیں۔"}},
  "ur-Latn": {"lang":"ur-Latn","v":"words/1","words":{"act.tool.add":"Auzaar shaamil karein","act.tool.lend":"Udhaar dein","act.tool.lend.confirm":"{tool} udhaar dein, wapsi {dueBack} tak.","act.tool.return":"Wapas lein","class.at-risk":"Khatre mein","class.error":"Ghalti","class.improvement":"Behtari","class.reckless":"Be-ehtiyaati","consequence.about-a-person":"Kisi shakhs ke baare mein","consequence.binds":"Paaband karna","consequence.prepare":"Tayyari","consequence.reaches-out":"Bahar raabta","consequence.read":"Parhna","consequence.routine":"Mamool ka kaam","field.dueBack":"Wapsi ki tareekh","field.lentBy":"Udhaar dene wala","field.name":"Naam","field.tool":"Auzaar","grouping.nothing":"Koi giroh nahin","grouping.period":"Muddat","grouping.place":"Jagah","grouping.procedure":"Tareeqa-e-kaar","grouping.project":"Mansooba","grouping.thing":"Cheez","helper.does":"Madadgaar karta hai","helper.no":"Madadgaar nahin","helper.prepares":"Madadgaar tayyar karta hai","object.tool":"Auzaar","role.keeper":"Nigraan","state.tool.in":"Kamre mein","state.tool.lent":"Udhaar par","total.tools-lent":"Udhaar diye gaye auzaar","view.tools":"Sab auzaar","view.tools.due":"Wapsi ke muntazir auzaar","view.tools.due.empty":"Koi auzaar wapsi ka muntazir nahin.","view.tools.empty":"Abhi koi auzaar nahin."}}
};

// The cartridge tool-repair, as printed in §10.5 (publisher P).
const CARTRIDGE_MANIFEST = {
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
};

// The cartridge's words: its three documents in §10.5, in their JCS form as printed there.
const CARTRIDGE_WORDS = {
  "en": {"lang":"en","v":"words/1","words":{"act.repair.fix":"Mark fixed","act.repair.log":"Log a fault","field.fault":"Fault","field.loggedBy":"Logged by","field.repair":"Repair","object.repair":"Repair","role.fixer":"Fixer","state.repair.fixed":"Fixed","state.repair.logged":"Waiting for repair","total.repairs-done":"Repairs done","view.repairs":"Repairs","view.repairs.empty":"No repairs."}},
  "ur": {"lang":"ur","v":"words/1","words":{"act.repair.fix":"ٹھیک قرار دیں","act.repair.log":"خرابی درج کریں","field.fault":"خرابی","field.loggedBy":"درج کرنے والا","field.repair":"مرمت","object.repair":"مرمت","role.fixer":"مستری","state.repair.fixed":"ٹھیک","state.repair.logged":"مرمت کا منتظر","total.repairs-done":"مکمل مرمتیں","view.repairs":"مرمتیں","view.repairs.empty":"کوئی مرمت نہیں۔"}},
  "ur-Latn": {"lang":"ur-Latn","v":"words/1","words":{"act.repair.fix":"Theek qaraar dein","act.repair.log":"Kharaabi darj karein","field.fault":"Kharaabi","field.loggedBy":"Darj karne wala","field.repair":"Marammat","object.repair":"Marammat","role.fixer":"Mistri","state.repair.fixed":"Theek","state.repair.logged":"Marammat ka muntazir","total.repairs-done":"Mukammal marammatein","view.repairs":"Marammatein","view.repairs.empty":"Koi marammat nahin."}}
};

const BASES = {
  module: { manifest: MODULE_MANIFEST, words: MODULE_WORDS },
  cartridge: { manifest: CARTRIDGE_MANIFEST, words: CARTRIDGE_WORDS }, // its others: the module (step 5)
};

// The values §9 and §10.5 print for the bases.
const MODULE_DOCUMENTS_PRINTED = { // §9.2's table: bytes, words hash
  "en": [1144, "0cb68d50028aa16c57526be5eb101662d821eab65fbc49c8ef2de463d323ba10"],
  "ur": [1526, "3ef98b8424098272c242411b637beb0084a10ea702521578ec02ed6386d14e1d"],
  "ur-Latn": [1290, "64019e9f60e392e47286df79866d06e955966a122a9bf0d26c6ea259400a0d40"],
};
for (const lang of LANGUAGES) {
  expect(`§9.2: the ${lang} document's size`, jcsBytes(MODULE_WORDS[lang]).length, MODULE_DOCUMENTS_PRINTED[lang][0]);
  expect(`§9.2: the ${lang} words hash`, wordsHash(MODULE_WORDS[lang]), MODULE_DOCUMENTS_PRINTED[lang][1]);
  expect(`§9.3: the module's words.${lang}`, wordsHash(MODULE_WORDS[lang]), MODULE_MANIFEST.words[lang]);
  expect(`§10.5: the cartridge's words.${lang}`, wordsHash(CARTRIDGE_WORDS[lang]), CARTRIDGE_MANIFEST.words[lang]);
}
expect("§9.3: the module's publisher", MODULE_MANIFEST.publisher, P.did);
expect("§10.5: the cartridge's publisher", CARTRIDGE_MANIFEST.publisher, P.did);

const modulePayload = jcsBytes(MODULE_MANIFEST);
expect("§9.3: the payload's size", modulePayload.length, 2144);
expect("§9.3: the manifest hash", manifestHash(MODULE_MANIFEST), "d62bc805417918ea485ea260d4d9aa37e4615ce1893b4a8a85be359ded4d8062");
expect("§9.3: the SHA-256 of the PAE", sha256hex(pae(MANIFEST_PAYLOAD_TYPE, modulePayload)), "b0c65fb715dd1ba41e998a771a23c62986da3f7e3586e9fa4cfec1ef63063716");
expect("§9.3: the sig", signatureOf(P, modulePayload), "sLGtB75uWMnZDjCodsrNt/eqxt0mRov15bXM9GJsR7z6kNgYxjsH9n9IfOyAv3m00zwcpVJFoJfVNNpFqSnzBw==");
expect("§9.3: the sig with publisher P-kash", signatureOf(P, jcsBytes({ ...MODULE_MANIFEST, publisher: P_KASH })), "mlmi/wbAPJCgQY8cXAe9JthPA0DEMrUmpKN93HmQ/TNi2Ro/YR1FQbfsOEA/Ds8y44p8RFhS1DXUSSuAFqprAQ==");

const cartridgePayload = jcsBytes(CARTRIDGE_MANIFEST);
expect("§10.5: the cartridge's payload size", cartridgePayload.length, 1656);
expect("§10.5: the cartridge's manifest hash", manifestHash(CARTRIDGE_MANIFEST), "ee019cf848656ac58b265be2a1021020b5d03fa9373a0eca5e9b8d8466922f5a");
expect("§10.5: the cartridge's sig", signatureOf(P, cartridgePayload), "5pWjleLQ7b0sbs9GqlfFa63pZ05nJk0prRta7LvCppIKsWANLexdVQjUs3203CwqhhghctX6746fGXadHQd+CQ==");

// ---------------------------------------------------------------------------
// §10.6 The cases: the table's rows as printed, with the code spans' backticks removed
// ---------------------------------------------------------------------------
// | # | Name | Kind | Base | Change | valid | faults | at |

const TABLE = String.raw`
| 1 | valid-module-signed | signed | module | none | true | — |  |
| 2 | valid-cartridge-signed | signed | cartridge | none | true | — |  |
| 3 | valid-module-did-kash | signed | module | m: replace /publisher P-kash · keyid P-kash · trusted [P-kash] | true | — |  |
| 4 | valid-module | manifest | module | none | true | — |  |
| 5 | valid-cartridge | manifest | cartridge | none | true | — |  |
| 6 | valid-pinned-lower | manifest | module | inForce {"classes":{"tool.add":"prepare"},"confirmed":[]} | true | — |  |
| 7 | valid-confirmed-with-sentence | manifest | module | inForce {"classes":{"tool.lend":"routine"},"confirmed":["tool.lend"]} | true | — |  |
| 8 | envelope-wrong-type | signed | module | e: replace /payloadType "application/vnd.kash.seat-request+json" | false | envelope |  |
| 9 | envelope-two-signatures | signed | module | also signed by S | false | envelope |  |
| 10 | envelope-no-signature | signed | module | e: replace /signatures [] | false | envelope |  |
| 11 | payload-not-base64 | signed | module | e: replace /payload "not base64!" | false | payload |  |
| 12 | payload-not-utf8 | signed | module | e: replace /payload "//79" | false | payload |  |
| 13 | payload-not-json | signed | module | e: replace /payload "bW9kdWxlLW1hbmlmZXN0LzI=" | false | payload |  |
| 14 | reader-signed | signed | module | m: add /price 1 | false | reader | manifest |
| 15 | key-publisher-is-not-signer | signed | module | signed by S · keyid S | false | key |  |
| 16 | key-names-no-key | signed | module | m: replace /publisher "did:web:example.org" · keyid did:web:example.org · trusted [did:web:example.org] | false | key |  |
| 17 | trusted-empty | signed | module | trusted [] | false | trusted |  |
| 18 | trusted-stranger | signed | module | m: replace /publisher S · signed by S · keyid S | false | trusted |  |
| 19 | signature-by-another-key | signed | module | signed by S · keyid P | false | signature |  |
| 20 | signature-changed-payload | signed | module | payload: the manifest after replace /version 2 | false | signature |  |
| 21 | signature-not-base64 | signed | module | e: replace /signatures/0/sig "not base64!" | false | signature |  |
| 22 | words-hash-wrong-signed | signed | module | w: replace /en/words/view.tools "Every tool" · hashes kept | false | words-hash |  |
| 23 | reader-not-an-object | manifest | module | m: replace the whole document with [] | false | reader |  |
| 24 | reader-top-extra-key | manifest | module | m: add /price 1 | false | reader | manifest |
| 25 | reader-top-missing-key | manifest | module | m: remove /totals | false | reader | manifest |
| 26 | reader-format | manifest | module | m: replace /format "module-manifest/1" | false | reader | manifest |
| 27 | reader-id | manifest | module | m: replace /id "Tool Room" | false | reader | manifest |
| 28 | reader-version | manifest | module | m: replace /version 0 | false | reader | manifest |
| 29 | reader-kind | manifest | module | m: replace /kind "plugin" | false | reader | manifest |
| 30 | reader-requires | manifest | module | m: replace /requires "tool-room@1" | false | reader | manifest |
| 31 | reader-devices | manifest | module | m: add /devices "camera" | false | reader | manifest |
| 32 | reader-object-extra-key | manifest | module | m: add /objects/tool/colour "red" | false | reader | objects.tool |
| 33 | reader-object-about | manifest | module | m: replace /objects/tool/about "person" | false | reader | objects.tool |
| 34 | reader-object-id-prefix | manifest | module | m: replace /objects/tool/id "t" | false | reader | objects.tool |
| 35 | reader-object-term | manifest | module | m: remove /objects/tool/term | false | reader | objects.tool |
| 36 | reader-object-readers | manifest | module | m: add /objects/tool/readers "everyone" | false | reader | objects.tool.readers |
| 37 | reader-field-extra-key | manifest | module | m: add /objects/tool/fields/name/max 40 | false | reader | objects.tool.fields.name |
| 38 | reader-field-type | manifest | module | m: replace /objects/tool/fields/name/type "number" | false | reader | objects.tool.fields.name |
| 39 | reader-field-name | manifest | module | m: add /objects/tool/fields/due_back {"type":"day"} | false | reader | objects.tool.fields.due_back |
| 40 | reader-field-ref-kind | manifest | module | m: add /objects/tool/fields/place {"type":"ref"} | false | reader | objects.tool.fields.place |
| 41 | reader-act-extra-key | manifest | module | m: add /acts/tool.add/price 1 | false | reader | acts.tool.add |
| 42 | reader-act-consequence | manifest | module | m: replace /acts/tool.add/consequence "minor" | false | reader | acts.tool.add |
| 43 | reader-act-helper | manifest | module | m: replace /acts/tool.add/helper "maybe" | false | reader | acts.tool.add |
| 44 | reader-act-boundary | manifest | module | m: replace /acts/tool.add/boundary {"receipt":"work-accepted"} | false | reader | acts.tool.add.boundary |
| 45 | reader-act-who | manifest | module | m: replace /acts/tool.add/who [] | false | reader | acts.tool.add |
| 46 | reader-act-signs | manifest | module | m: replace /acts/tool.add/signs [] | false | reader | acts.tool.add |
| 47 | reader-act-rule | manifest | module | m: replace /acts/tool.add/rule "always" | false | reader | acts.tool.add |
| 48 | reader-act-flag | manifest | module | m: add /acts/tool.add/frame false | false | reader | acts.tool.add |
| 49 | reader-act-exactly-one | manifest | module | m: add /acts/tool.add/exactlyOne ["name","name"] | false | reader | acts.tool.add |
| 50 | reader-act-joint | manifest | module | m: add /acts/tool.add/joint "Make-Tool" | false | reader | acts.tool.add |
| 51 | reader-input-extra-key | manifest | module | m: add /acts/tool.add/inputs/name/max 40 | false | reader | acts.tool.add.inputs.name |
| 52 | reader-input-type | manifest | module | m: replace /acts/tool.add/inputs/name/type "number" | false | reader | acts.tool.add.inputs.name |
| 53 | reader-input-id-kind | manifest | module | m: remove /acts/tool.add/inputs/tool/kind | false | reader | acts.tool.add.inputs.tool |
| 54 | reader-input-kinds | manifest | module | m: add /acts/tool.add/inputs/tool/kinds ["tool"] | false | reader | acts.tool.add.inputs.tool |
| 55 | reader-input-one-of | manifest | module | m: add /acts/tool.lend/inputs/dueBack/oneOf ["soon","later"] | false | reader | acts.tool.lend.inputs.dueBack |
| 56 | reader-input-starts | manifest | module | m: replace /acts/tool.lend/inputs/dueBack/starts 3661 | false | reader | acts.tool.lend.inputs.dueBack |
| 57 | reader-input-choose | manifest | module | m: add /acts/tool.lend/inputs/tool/choose {} | false | reader | acts.tool.lend.inputs.tool.choose |
| 58 | reader-input-fills | manifest | module | m: replace /acts/tool.lend/inputs/tool/fills {"from":"choice"} | false | reader | acts.tool.lend.inputs.tool.fills |
| 59 | reader-input-fills-next | manifest | module | m: add /acts/tool.lend/inputs/tool/fills/next true | false | reader | acts.tool.lend.inputs.tool.fills |
| 60 | reader-role-name | manifest | module | m: add /roles/Keeper {"acts":["tool.add"]} | false | reader | roles.Keeper |
| 61 | reader-role-acts | manifest | module | m: replace /roles/keeper/acts [] | false | reader | roles.keeper |
| 62 | reader-view-extra-key | manifest | module | m: add /views/tools/colour "blue" | false | reader | views.tools |
| 63 | reader-view-kind | manifest | module | m: replace /views/tools/kind "grid" | false | reader | views.tools |
| 64 | reader-view-group-by | manifest | module | m: replace /views/tools/groupBy "person" | false | reader | views.tools |
| 65 | reader-view-readers | manifest | module | m: remove /views/tools/readers | false | reader | views.tools.readers |
| 66 | reader-view-queue-slots | manifest | module | m: replace /views/tools/kind "queue" | false | reader | views.tools |
| 67 | reader-view-opens | manifest | module | m: add /views/tools/opens {"view":"tools.due"} | false | reader | views.tools.opens |
| 68 | reader-rows-extra-key | manifest | module | m: add /views/tools/rows/limit 10 | false | reader | views.tools.rows |
| 69 | reader-rows-state-rule | manifest | module | m: add /views/tools/rows/state [{"is":"lent","when":"true","tone":"red"}] | false | reader | views.tools.rows.state[0] |
| 70 | reader-rows-compute-name | manifest | module | m: add /views/tools/rows/compute {"due-back":"dueBack"} | false | reader | views.tools.rows.compute.due-back |
| 71 | reader-rows-nest | manifest | module | m: add /views/tools/rows/nest {"parts":{"kind":"tool","nest":{}}} | false | reader | views.tools.rows.nest.parts |
| 72 | reader-condition-blank | manifest | module | m: replace /views/tools.due/rows/when "   " | false | reader | views.tools.due.rows.when |
| 73 | reader-condition-too-long | manifest | module | m: replace /views/tools.due/rows/when with "true" followed by " and true" 228 times (2,056 characters) | false | reader | views.tools.due.rows.when |
| 74 | reader-total-extra-key | manifest | module | m: add /totals/tools-lent/ratio true | false | reader | totals.tools-lent |
| 75 | reader-total-by | manifest | module | m: replace /totals/tools-lent/by [] | false | reader | totals.tools-lent |
| 76 | reader-setting-topic | manifest | module | m: add /settings {"opening":{"topic":"billing","act":"tool.add","view":"tools"}} | false | reader | settings.opening |
| 77 | reader-setup-step | manifest | module | m: add /setup {"first":{"done":{"view":"tools","when":"count(rows) > 0"}}} | false | reader | setup.first |
| 78 | reader-refusal-code | manifest | module | m: add /refusals {"notHere":"refusal.not-here"} | false | reader | refusals.notHere |
| 79 | reader-refusal-key | manifest | module | m: add /refusals {"TOOL_GONE":"tool-gone"} | false | reader | refusals.TOOL_GONE |
| 80 | reader-words-language | manifest | module | m: add /words/fr "0000000000000000000000000000000000000000000000000000000000000000" | false | reader | words |
| 81 | reader-words-hex | manifest | module | m: replace /words/en "0CB68D50028AA16C57526BE5EB101662D821EAB65FBC49C8EF2DE463D323BA10" | false | reader | words.en |
| 82 | lint-1-personal-field | manifest | module | m: add /objects/tool/fields/phone {"type":"text"} | false | lint-1, words-written | objects.tool.fields.phone |
| 83 | lint-1-personal-input | manifest | module | m: add /acts/tool.add/inputs/email {"type":"text"} | false | lint-1, words-written | acts.tool.add.inputs.email |
| 84 | lint-2-score-field | manifest | module | m: add /objects/tool/fields/rating {"type":"text"} | false | lint-2, words-written | objects.tool.fields.rating |
| 85 | lint-2-count-of-mistakes | manifest | module | m: add /objects/tool/fields/lateCount {"type":"text"} | false | lint-2, words-written | objects.tool.fields.lateCount |
| 86 | lint-2-joined | manifest | module | m: add /objects/tool/fields/errorcount {"type":"text"} | false | lint-2, words-written | objects.tool.fields.errorcount |
| 87 | lint-3-position-field | manifest | module | m: add /objects/tool/fields/gps {"type":"text"} | false | lint-3, words-written | objects.tool.fields.gps |
| 88 | lint-3-param | manifest | module | m: replace /views/tools/params ["seat"] | false | lint-3 | views.tools.params |
| 89 | lint-3-total-by-nothing | manifest | module | m: replace /totals/tools-lent/by ["nothing"] | false | lint-3 | totals.tools-lent |
| 90 | lint-4-helper-binds | manifest | module | m: replace /acts/tool.lend/consequence "binds" · m: replace /acts/tool.lend/helper "does" | false | lint-4 | acts.tool.lend |
| 91 | lint-4-about-a-person | manifest | module | m: replace /acts/tool.lend/consequence "about-a-person" · m: replace /acts/tool.lend/helper "prepares" | false | lint-4 | acts.tool.lend |
| 92 | lint-5-money-field | manifest | module | m: add /objects/tool/fields/fee {"type":"text"} | false | lint-5, words-written | objects.tool.fields.fee |
| 93 | lint-6-work-without-rule | manifest | module | m: replace /objects/tool/about "work" | false | lint-6, lint-7 | acts.tool.add |
| 94 | lint-7-work-without-stop | manifest | module | m: replace /objects/tool/about "work" · m: replace /acts/tool.add/rule "procedure" · m: replace /acts/tool.lend/rule "procedure" · m: replace /acts/tool.return/rule "procedure" | false | lint-7 | views.tools |
| 95 | lint-8-id | manifest | module | m: replace /id "gpt-tool-room" | false | lint-8 | manifest.id |
| 96 | lint-8-word | manifest | module | w: replace /en/words/view.tools "All tools, by ChatGPT" | false | lint-8 | words.view.tools.en |
| 97 | lint-8-urdu-word | manifest | module | w: replace /ur/words/view.tools "ہدہد کے اوزار" | false | lint-8 | words.view.tools.ur |
| 98 | lint-9-floor-boundary | manifest | module | m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"} | false | lint-4, lint-9 | acts.tool.lend |
| 99 | lint-9-floor-class-input | manifest | module | m: add /acts/tool.lend/inputs/severity {"type":"class"} | false | lint-9, lint-13, words-written | acts.tool.lend |
| 100 | lint-9-pinned | manifest | module | inForce {"classes":{"tool.lend":"binds"},"confirmed":[]} | false | lint-9 | acts.tool.lend |
| 101 | lint-9-pinned-signed | signed | module | inForce {"classes":{"tool.lend":"binds"},"confirmed":[]} | false | lint-9 | acts.tool.lend |
| 102 | lint-10-frame-act-offered | manifest | module | m: add /acts/tool.add/frame true | false | lint-10 | views.tools.acts |
| 103 | lint-11-no-subject | manifest | module | m: remove /objects/tool/subject | false | lint-11 | objects.tool |
| 104 | lint-11-seat-without-subject | manifest | module | m: replace /views/tools/fields ["dueBack","lentBy"] | false | lint-11 | views.tools |
| 105 | lint-12-heading-is-a-state | manifest | module | w: replace /en/words/view.tools "Lent out" | false | lint-12 | words.view.tools.en |
| 106 | lint-12-heading-with-a-mark | manifest | module | w: replace /en/words/field.name "Name ✓" | false | lint-12 | words.field.name.en |
| 107 | lint-12-folded | manifest | module | w: replace /ur-Latn/words/total.tools-lent "UDHAAR PAR!" | false | lint-12 | words.total.tools-lent.ur-Latn |
| 108 | lint-12-across-manifests | manifest | cartridge | w: replace /en/words/view.repairs "Lent out" | false | lint-12 | words.view.repairs.en |
| 109 | lint-13-confirmed-in-force | manifest | module | inForce {"classes":{},"confirmed":["tool.return"]} | false | lint-13, words-written | acts.tool.return |
| 110 | lint-13-confirmed-in-force-signed | signed | module | inForce {"classes":{},"confirmed":["tool.return"]} | false | lint-13, words-written | acts.tool.return |
| 111 | lint-13-two-signatures | manifest | module | m: replace /acts/tool.return/signs ["giver","receiver"] | false | lint-13, words-written | acts.tool.return |
| 112 | lint-13-missing-slot | manifest | module | w: replace /ur-Latn/words/act.tool.lend.confirm "{tool} udhaar dein." | false | lint-13 | words.act.tool.lend.confirm.ur-Latn |
| 113 | lint-14-not-yes-or-no | manifest | module | m: replace /views/tools.due/rows/when "dueBack" | false | lint-14 | views.tools.due.rows.when |
| 114 | lint-14-reads-a-seat | manifest | module | m: replace /views/tools.due/rows/when "lentBy != null" | false | lint-14 | views.tools.due.rows.when |
| 115 | lint-14-unbound-name | manifest | module | m: replace /views/tools.due/rows/when "owner = \"x\"" | false | lint-14 | views.tools.due.rows.when |
| 116 | lint-14-reads-a-clock | manifest | module | m: replace /views/tools.due/rows/when "dueBack <= now()" | false | lint-14 | views.tools.due.rows.when |
| 117 | lint-14-order-by-seat | manifest | module | m: replace /views/tools/rows/order ["lentBy","id"] | false | lint-14 | views.tools.rows.order |
| 118 | lint-14-compute-type | manifest | module | m: add /views/tools/rows/compute {"lentBy":"\"x\""} | false | lint-14 | views.tools.rows.compute.lentBy |
| 119 | lint-14-state-not-a-state | manifest | module | m: add /views/tools/rows/state [{"is":"gone","when":"true"}] | false | lint-14 | views.tools.rows.state[0] |
| 120 | lint-14-choose-no-view | manifest | module | m: add /acts/tool.lend/inputs/tool/choose {"view":"shelves"} | false | lint-14 | acts.tool.lend.inputs.tool.choose |
| 121 | lint-14-choose-reads-a-seat | manifest | module | m: add /acts/tool.lend/inputs/tool/choose {"view":"tools","when":"lentBy = null"} | false | lint-14 | acts.tool.lend.inputs.tool.choose.when |
| 122 | lint-15-setting-no-act | manifest | module | m: add /settings {"opening":{"topic":"your-business","act":"tool.open","view":"tools"}} | false | lint-15, words-written | settings.opening |
| 123 | lint-15-setup-after-itself | manifest | module | m: add /setup {"first":{"act":"tool.add","done":{"view":"tools","when":"count(rows) > 0"},"after":"first"}} | false | lint-15, words-written | setup.first |
| 124 | lint-15-setup-done-condition | manifest | module | m: add /setup {"first":{"act":"tool.add","done":{"view":"tools","when":"count(rows)"}}} | false | lint-15, words-written | setup.first.done.when |
| 125 | refs-view-field | manifest | module | m: add /views/tools/fields/- "colour" | false | refs | views.tools.fields |
| 126 | refs-act-not-in-role | manifest | module | m: replace /roles/keeper/acts ["tool.add","tool.lend"] | false | refs | acts.tool.return |
| 127 | refs-effect-state | manifest | module | m: replace /acts/tool.return/effect "lent -> gone" | false | refs | acts.tool.return |
| 128 | refs-move | manifest | module | m: add /objects/tool/moves/- "in -> gone" | false | refs | objects.tool.moves |
| 129 | refs-when-empty | manifest | module | m: add /views/tools.due/whenEmpty ["tool.add"] | false | refs | views.tools.due.whenEmpty |
| 130 | refs-cartridge-without-module | manifest | cartridge | no others | false | lint-14, refs, words-written | objects.repair.fields.tool |
| 131 | readers-hidden-field | manifest | module | m: add /objects/tool/fields/dueBack/readers {"holding":"tool.lend"} | false | readers | views.tools.rows |
| 132 | readers-hidden-object | manifest | module | m: add /objects/tool/readers {"holding":"tool.lend"} | false | readers | views.tools.rows |
| 133 | totals-not-a-state | manifest | module | m: replace /totals/tools-lent/at "gone" | false | totals | totals.tools-lent |
| 134 | totals-counts-a-stop | manifest | module | m: add /objects/tool/states/- "stopped" · m: replace /totals/tools-lent/at "stopped" | false | totals, words-written | totals.tools-lent |
| 135 | refusals-declared-twice | manifest | cartridge | m: add /refusals {"TOOL_GONE":"refusal.tool-gone"} · o.w: add /en/words/refusal.tool-gone "That tool is gone." · o.w: add /ur/words/refusal.tool-gone "وہ اوزار نہیں رہا۔" · o.w: add /ur-Latn/words/refusal.tool-gone "Woh auzaar nahin raha." · o.m: add /refusals {"TOOL_GONE":"refusal.tool-gone"} | false | refusals | refusals.TOOL_GONE |
| 136 | words-written-missing-key | manifest | module | w: remove /en/words/view.tools.empty · w: remove /ur/words/view.tools.empty · w: remove /ur-Latn/words/view.tools.empty | false | words-written | words |
| 137 | words-doc-missing | manifest | module | w: remove /ur | false | words-doc |  |
| 138 | words-doc-extra-key | manifest | module | w: add /en/about "tools" | false | words-doc |  |
| 139 | words-doc-version | manifest | module | w: replace /en/v "words/2" | false | words-doc |  |
| 140 | words-doc-language | manifest | module | w: replace /ur-Latn/lang "ur-Arab" | false | words-doc |  |
| 141 | words-doc-blank-word | manifest | module | w: replace /ur/words/view.tools " " | false | words-doc |  |
| 142 | words-doc-not-a-string | manifest | module | w: replace /en/words/view.tools 7 | false | words-doc |  |
| 143 | words-hash-wrong | manifest | module | w: replace /en/words/view.tools "Every tool" · hashes kept | false | words-hash |  |
| 144 | words-table-language | manifest | module | w: copy /ur to /en | false | words-table |  |
| 145 | words-table-keys | manifest | module | w: remove /ur/words/view.tools.empty | false | words-table |  |
| 146 | in-force-none | in-force |  | table {"classes":{},"confirmed":[]} | true | — |  |
| 147 | in-force-table | in-force |  | table {"classes":{"tool.lend":"binds"},"confirmed":["tool.return"]} | true | — |  |
| 148 | in-force-not-an-object | in-force |  | table [] | false | in-force |  |
| 149 | in-force-extra-key | in-force |  | table {"classes":{},"confirmed":[],"since":"2026-12-06"} | false | in-force |  |
| 150 | in-force-missing-key | in-force |  | table {"classes":{}} | false | in-force |  |
| 151 | in-force-unknown-class | in-force |  | table {"classes":{"tool.lend":"high"},"confirmed":[]} | false | in-force |  |
| 152 | in-force-inherited-name | in-force |  | table {"classes":{"tool.lend":"toString"},"confirmed":[]} | false | in-force |  |
| 153 | in-force-empty-name | in-force |  | table {"classes":{"":"binds"},"confirmed":[]} | false | in-force |  |
| 154 | in-force-confirmed-twice | in-force |  | table {"classes":{},"confirmed":["tool.lend","tool.lend"]} | false | in-force |  |
| 155 | in-force-confirmed-not-a-list | in-force |  | table {"classes":{},"confirmed":"tool.lend"} | false | in-force |  |
| 156 | words-doc-hash | words-doc |  | the module's en document; hash: its words hash | true | — |  |
| 157 | words-doc-jcs | words-doc |  | the document of §0.3; hash: its SHA-256, given there | true | — |  |
| 158 | words-doc-hash-differs | words-doc |  | the module's en document; hash: the ur document's | false | words-hash |  |
| 159 | words-doc-not-an-object | words-doc |  | doc: "words/1"; hash: 64 zeros | false | words-doc |  |
| 160 | lint-8-term | manifest | module | m: replace /objects/tool/term "Kept by Oreoasis." | false | lint-8 | objects.tool.term |
| 161 | lint-2-one-of | manifest | module | m: add /acts/tool.add/inputs/name/oneOf ["spanner","score"] | false | lint-2 | acts.tool.add.inputs.name.oneOf |
| 162 | lint-1-one-of-personal | manifest | module | m: add /acts/tool.add/inputs/name/oneOf ["spanner","phone"] | false | lint-1 | acts.tool.add.inputs.name.oneOf |
| 163 | lint-8-exchange | manifest | module | m: add /exchanges ["duedale-sync"] · w: add /en/words/exchange.duedale-sync "Sync" · w: add /ur/words/exchange.duedale-sync "ہم آہنگی" · w: add /ur-Latn/words/exchange.duedale-sync "Sync" | false | lint-8 | exchanges |
| 164 | lint-8-compute | manifest | module | m: add /views/tools/rows/compute {"name":"\"Powered by Oreoasis\""} | false | lint-8 | views.tools.rows.compute.name |
| 165 | lint-14-seat-view-name | manifest | module | m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"} · m: add /views/seats {"kind":"list","object":"seat","frame":true,"fields":["role","name","key"],"groupBy":"nothing","acts":[],"params":[],"readers":"every-seat","rows":{"when":"name = \"Alice\""}} | false | lint-14, words-written | views.seats.rows.when |
| 166 | lint-15-setup-seat-key | manifest | module | m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"} · m: add /views/seats {"kind":"list","object":"seat","frame":true,"fields":["role","name","key"],"groupBy":"nothing","acts":[],"params":[],"readers":"every-seat"} · m: add /setup {"first":{"view":"seats","done":{"view":"seats","when":"some r in rows satisfies r.key = \"did:kash:abc\""}}} | false | lint-15, words-written | setup.first.done.when |
`;

function rowsOf(table) {
  return table.trim().split("\n").map((line, i) => {
    const cells = line.trim().slice(1, -1).split("|").map((cell) => cell.trim());
    if (cells.length !== 8) throw new Error(`row ${i + 1} has ${cells.length} cells`);
    const [number, name, kind, base, change, valid, faults, at] = cells;
    if (Number(number) !== i + 1) throw new Error(`row ${i + 1} is numbered ${number}`);
    if (valid !== "true" && valid !== "false") throw new Error(`row ${number}: valid is ${valid}`);
    return { number: i + 1, name, kind, base, change, valid: valid === "true", faults: faults === "—" ? [] : faults.split(", "), at };
  });
}

// ---------------------------------------------------------------------------
// §10.5 A change: steps separated by " · "
// ---------------------------------------------------------------------------

// Unquoted, P, P-kash and S stand for the DID strings.
const DID_WORDS = { "P": P.did, "P-kash": P_KASH, "S": S.did };
const didOf = (word) => (Object.hasOwn(DID_WORDS, word) ? DID_WORDS[word] : word);
const valueOf = (text) => (Object.hasOwn(DID_WORDS, text) ? DID_WORDS[text] : JSON.parse(text));

// One JSON Patch operation, as written after its prefix.
function parseOp(text) {
  let m;
  // Case 73's value is written in words, because it is 2,056 characters long.
  if ((m = /^replace (\S+) with "([^"]*)" followed by "([^"]*)" (\d+) times \(([\d,]+) characters\)$/.exec(text))) {
    const value = m[2] + m[3].repeat(Number(m[4]));
    expect(`the length of the value in "${text}"`, value.length, Number(m[5].replaceAll(",", "")));
    return { op: "replace", path: m[1], value };
  }
  if ((m = /^replace the whole document with (.+)$/.exec(text))) return { op: "replace", path: "", value: valueOf(m[1]) };
  if ((m = /^copy (\S+) to (\S+)$/.exec(text))) return { op: "copy", from: m[1], path: m[2] };
  if ((m = /^remove (\S+)$/.exec(text))) return { op: "remove", path: m[1] };
  if ((m = /^(add|replace) (\S+) (.+)$/.exec(text))) return { op: m[1], path: m[2], value: valueOf(m[3]) };
  throw new Error(`not an operation: ${text}`);
}

function parseChange(text) {
  const change = {
    ops: { "w": [], "m": [], "o.w": [], "o.m": [], "e": [] },
    hashesKept: false,
    noOthers: false,
    inForce: undefined,
    signer: undefined,
    keyid: undefined,
    alsoSignedByS: false,
    payloadAfter: [],
    trusted: undefined,
    table: undefined,
  };
  if (text === "none") return change;
  for (const step of text.split(" · ")) {
    let m;
    if ((m = /^(w|m|o\.w|o\.m|e): (.+)$/.exec(step))) change.ops[m[1]].push(parseOp(m[2]));
    else if (step === "hashes kept") change.hashesKept = true;
    else if (step === "no others") change.noOthers = true;
    else if ((m = /^inForce (.+)$/.exec(step))) change.inForce = JSON.parse(m[1]);
    else if (step === "signed by S") change.signer = S;
    else if ((m = /^keyid (\S+)$/.exec(step))) change.keyid = didOf(m[1]);
    else if (step === "also signed by S") change.alsoSignedByS = true;
    else if ((m = /^payload: the manifest after (.+)$/.exec(step))) change.payloadAfter.push(parseOp(m[1]));
    else if ((m = /^trusted \[(.*)\]$/.exec(step))) change.trusted = m[1] === "" ? [] : m[1].split(", ").map(didOf);
    else if ((m = /^table (.+)$/.exec(step))) change.table = JSON.parse(m[1]);
    else throw new Error(`not a step: ${step}`);
  }
  return change;
}

// ---------------------------------------------------------------------------
// §10.5 Building one case
// ---------------------------------------------------------------------------

const NONE_IN_FORCE = { classes: {}, confirmed: [] };

// Step 3: each language whose slot holds an object gives the manifest that document's words hash.
// A slot that is absent, or holds something else, keeps the base's hash.
function setWordsHashes(manifest, words) {
  for (const lang of LANGUAGES) if (isObject(words[lang])) manifest.words[lang] = wordsHash(words[lang]);
}

// The kinds signed and manifest.
function documentInput(row, change) {
  const signedOnly = change.signer || change.keyid || change.alsoSignedByS || change.payloadAfter.length || change.ops.e.length || change.trusted;
  if (row.kind === "manifest" && signedOnly) throw new Error(`case ${row.number}: an envelope step in a manifest case`);
  if (row.base !== "cartridge" && (change.noOthers || change.ops["o.w"].length || change.ops["o.m"].length)) {
    throw new Error(`case ${row.number}: a step for the other on the module`);
  }

  // 1. Copy the base.
  const base = BASES[row.base];
  let manifest = clone(base.manifest);
  let words = clone(base.words);
  // 2. The w: steps.
  for (const op of change.ops.w) words = applyOp(words, op);
  // 3. The words hashes, unless the change says "hashes kept".
  if (!change.hashesKept) setWordsHashes(manifest, words);
  // 4. The m: steps.
  for (const op of change.ops.m) manifest = applyOp(manifest, op);
  // 5. The cartridge's other: the module, its words with the o.w: steps, its hashes set from them, then the o.m: steps.
  let others = [];
  if (row.base === "cartridge" && !change.noOthers) {
    let otherWords = clone(MODULE_WORDS);
    for (const op of change.ops["o.w"]) otherWords = applyOp(otherWords, op);
    let otherManifest = clone(MODULE_MANIFEST);
    setWordsHashes(otherManifest, otherWords);
    for (const op of change.ops["o.m"]) otherManifest = applyOp(otherManifest, op);
    others = [{ manifest: otherManifest, words: otherWords }];
  }
  // 6. The acts in force.
  const inForce = change.inForce ?? clone(NONE_IN_FORCE);
  // 7. A manifest case.
  if (row.kind === "manifest") return { manifest, words, inForce, others };

  // 8. A signed case: the envelope.
  const signer = change.signer ?? P;
  const payload = jcsBytes(manifest);
  let envelope = {
    payloadType: MANIFEST_PAYLOAD_TYPE,
    payload: base64(payload),
    signatures: [{ keyid: change.keyid ?? signer.did, sig: signatureOf(signer, payload) }],
  };
  // Then, in this order: also signed by S, payload: the manifest after…, the e: steps, trusted.
  if (change.alsoSignedByS) envelope.signatures.push({ keyid: S.did, sig: signatureOf(S, payload) });
  if (change.payloadAfter.length > 0) {
    let changed = clone(manifest);
    for (const op of change.payloadAfter) changed = applyOp(changed, op);
    envelope.payload = base64(jcsBytes(changed)); // the signature is not remade
  }
  for (const op of change.ops.e) envelope = applyOp(envelope, op);
  const trusted = change.trusted ?? [P.did];
  return { envelope, words, trusted, inForce, others };
}

// The kind words-doc: each row says its input in words.
const WORDS_DOC_INPUTS = {
  "the module's en document; hash: its words hash": () => ({ doc: MODULE_WORDS.en, hash: wordsHash(MODULE_WORDS.en) }),
  "the document of §0.3; hash: its SHA-256, given there": () => ({ doc: JCS_EXAMPLE, hash: JCS_EXAMPLE_SHA256 }),
  "the module's en document; hash: the ur document's": () => ({ doc: MODULE_WORDS.en, hash: wordsHash(MODULE_WORDS.ur) }),
  'doc: "words/1"; hash: 64 zeros': () => ({ doc: "words/1", hash: "0".repeat(64) }),
};

function inputOf(row) {
  if (row.kind === "signed" || row.kind === "manifest") return documentInput(row, parseChange(row.change));
  if (row.kind === "in-force") {
    const { table } = parseChange(row.change);
    if (table === undefined) throw new Error(`case ${row.number}: no table`);
    return { table };
  }
  if (row.kind === "words-doc") {
    if (!Object.hasOwn(WORDS_DOC_INPUTS, row.change)) throw new Error(`case ${row.number}: unknown words-doc input`);
    return clone(WORDS_DOC_INPUTS[row.change]());
  }
  throw new Error(`case ${row.number}: unknown kind ${row.kind}`);
}

// ---------------------------------------------------------------------------
// §10.5 Writing the file
// ---------------------------------------------------------------------------

// Every object's members sorted by UTF-16 code units, at every depth; arrays keep their order.
function sortMembers(value) {
  if (Array.isArray(value)) return value.map(sortMembers);
  if (!isObject(value)) return value;
  const names = Object.keys(value).sort();
  const sorted = {};
  for (const name of names) sorted[name] = sortMembers(value[name]);
  // JavaScript lists a name that looks like an array index first, whatever the order it was added in.
  // No such name occurs in these inputs; this makes sure the order written is the sorted one.
  if (Object.keys(sorted).some((name, i) => name !== names[i])) throw new Error(`cannot keep the order of ${names}`);
  return sorted;
}

const rows = rowsOf(TABLE);
const cases = rows.map((row) => {
  const out = { name: row.name, kind: row.kind, input: sortMembers(inputOf(row)), valid: row.valid, faults: row.faults };
  if (row.at !== "") out.at = row.at;
  return out;
});

// §10.6's counts.
const count = (test) => cases.filter(test).length;
expect("§10.6: the cases", cases.length, 166);
expect("§10.6: the names, each unique", new Set(cases.map((c) => c.name)).size, 166);
expect("§10.6: the valid cases", count((c) => c.valid), 11);
expect("§10.6: the signed cases", count((c) => c.kind === "signed"), 20);
expect("§10.6: the manifest cases", count((c) => c.kind === "manifest"), 132);
expect("§10.6: the in-force cases", count((c) => c.kind === "in-force"), 10);
expect("§10.6: the words-doc cases", count((c) => c.kind === "words-doc"), 4);
for (const c of cases) if (c.valid !== (c.faults.length === 0)) throw new Error(`${c.name}: valid and faults disagree`);

const text = JSON.stringify({ format: "module-manifest/2", cases }, null, 2) + "\n";

// cases.json holds no private key material.
for (const key of [P, S]) for (const secret of key.secrets) if (text.includes(secret)) throw new Error("a private key would be written");

writeFileSync(new URL("./cases.json", import.meta.url), text);
console.log(`cases.json: ${cases.length} cases, ${Buffer.byteLength(text, "utf8")} bytes, SHA-256 ${sha256hex(utf8(text))}`);
