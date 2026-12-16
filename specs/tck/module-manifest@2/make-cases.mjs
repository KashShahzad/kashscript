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
};

// The module's words: the three documents of §9.2, in their JCS form as printed there.
const MODULE_WORDS = {
  "en": {"lang":"en","v":"words/1","words":{"act.tool.add":"Add a tool","act.tool.lend":"Lend","act.tool.lend.confirm":"Lend {tool}, back by {dueBack}.","act.tool.return":"Take back","class.at-risk":"At risk","class.error":"Error","class.improvement":"Improvement","class.reckless":"Reckless","consequence.about-a-person":"About a person","consequence.binds":"Binds","consequence.prepare":"Prepares","consequence.reaches-out":"Reaches out","consequence.read":"Reads","consequence.routine":"Routine","field.dueBack":"Due back","field.lentAt":"Lent on","field.lentBy":"Lent by","field.name":"Name","field.tool":"Tool","grouping.nothing":"No grouping","grouping.period":"By period","grouping.place":"By place","grouping.procedure":"By procedure","grouping.thing":"By thing","helper.does":"A helper does it","helper.no":"No helper","helper.prepares":"A helper prepares it","object.tool":"Tool","role.keeper":"Keeper","state.tool.in":"In the room","state.tool.lent":"Lent out","total.tools-lent":"Tools lent","view.tools":"All tools","view.tools.due":"Tools due back","view.tools.due.empty":"Nothing is due back.","view.tools.empty":"No tools yet."}},
  "ur": {"lang":"ur","v":"words/1","words":{"act.tool.add":"اوزار شامل کریں","act.tool.lend":"ادھار دیں","act.tool.lend.confirm":"{tool} ادھار دیں، واپسی {dueBack} تک۔","act.tool.return":"واپس لیں","class.at-risk":"خطرے میں","class.error":"غلطی","class.improvement":"بہتری","class.reckless":"بے احتیاطی","consequence.about-a-person":"کسی شخص کے بارے میں","consequence.binds":"پابند کرنا","consequence.prepare":"تیاری","consequence.reaches-out":"باہر رابطہ","consequence.read":"پڑھنا","consequence.routine":"معمول کا کام","field.dueBack":"واپسی کی تاریخ","field.lentAt":"ادھار کی تاریخ","field.lentBy":"ادھار دینے والا","field.name":"نام","field.tool":"اوزار","grouping.nothing":"کوئی گروہ نہیں","grouping.period":"مدت","grouping.place":"جگہ","grouping.procedure":"طریقہ کار","grouping.thing":"چیز","helper.does":"مددگار کرتا ہے","helper.no":"مددگار نہیں","helper.prepares":"مددگار تیار کرتا ہے","object.tool":"اوزار","role.keeper":"نگران","state.tool.in":"کمرے میں","state.tool.lent":"ادھار پر","total.tools-lent":"ادھار دیے گئے اوزار","view.tools":"سب اوزار","view.tools.due":"واپسی کے منتظر اوزار","view.tools.due.empty":"کوئی اوزار واپسی کا منتظر نہیں۔","view.tools.empty":"ابھی کوئی اوزار نہیں۔"}},
  "ur-Latn": {"lang":"ur-Latn","v":"words/1","words":{"act.tool.add":"Auzaar shaamil karein","act.tool.lend":"Udhaar dein","act.tool.lend.confirm":"{tool} udhaar dein, wapsi {dueBack} tak.","act.tool.return":"Wapas lein","class.at-risk":"Khatre mein","class.error":"Ghalti","class.improvement":"Behtari","class.reckless":"Be-ehtiyaati","consequence.about-a-person":"Kisi shakhs ke baare mein","consequence.binds":"Paaband karna","consequence.prepare":"Tayyari","consequence.reaches-out":"Bahar raabta","consequence.read":"Parhna","consequence.routine":"Mamool ka kaam","field.dueBack":"Wapsi ki tareekh","field.lentAt":"Udhaar ki tareekh","field.lentBy":"Udhaar dene wala","field.name":"Naam","field.tool":"Auzaar","grouping.nothing":"Koi giroh nahin","grouping.period":"Muddat","grouping.place":"Jagah","grouping.procedure":"Tareeqa-e-kaar","grouping.thing":"Cheez","helper.does":"Madadgaar karta hai","helper.no":"Madadgaar nahin","helper.prepares":"Madadgaar tayyar karta hai","object.tool":"Auzaar","role.keeper":"Nigraan","state.tool.in":"Kamre mein","state.tool.lent":"Udhaar par","total.tools-lent":"Udhaar diye gaye auzaar","view.tools":"Sab auzaar","view.tools.due":"Wapsi ke muntazir auzaar","view.tools.due.empty":"Koi auzaar wapsi ka muntazir nahin.","view.tools.empty":"Abhi koi auzaar nahin."}}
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
};

// The cartridge's words: its three documents in §10.5, in their JCS form as printed there.
const CARTRIDGE_WORDS = {
  "en": {"lang":"en","v":"words/1","words":{"act.repair.fix":"Mark fixed","act.repair.log":"Log a fault","field.fault":"Fault","field.fixedAt":"Fixed on","field.loggedBy":"Logged by","field.repair":"Repair","grouping.tool":"By tool","object.repair":"Repair","role.fixer":"Fixer","state.repair.fixed":"Fixed","state.repair.logged":"Waiting for repair","total.repairs-done":"Repairs done","view.repairs":"Repairs","view.repairs.empty":"No repairs."}},
  "ur": {"lang":"ur","v":"words/1","words":{"act.repair.fix":"ٹھیک قرار دیں","act.repair.log":"خرابی درج کریں","field.fault":"خرابی","field.fixedAt":"مرمت کی تاریخ","field.loggedBy":"درج کرنے والا","field.repair":"مرمت","grouping.tool":"اوزار","object.repair":"مرمت","role.fixer":"مستری","state.repair.fixed":"ٹھیک","state.repair.logged":"مرمت کا منتظر","total.repairs-done":"مکمل مرمتیں","view.repairs":"مرمتیں","view.repairs.empty":"کوئی مرمت نہیں۔"}},
  "ur-Latn": {"lang":"ur-Latn","v":"words/1","words":{"act.repair.fix":"Theek qaraar dein","act.repair.log":"Kharaabi darj karein","field.fault":"Kharaabi","field.fixedAt":"Marammat ki tareekh","field.loggedBy":"Darj karne wala","field.repair":"Marammat","grouping.tool":"Auzaar","object.repair":"Marammat","role.fixer":"Mistri","state.repair.fixed":"Theek","state.repair.logged":"Marammat ka muntazir","total.repairs-done":"Mukammal marammatein","view.repairs":"Marammatein","view.repairs.empty":"Koi marammat nahin."}}
};

const BASES = {
  module: { manifest: MODULE_MANIFEST, words: MODULE_WORDS },
  cartridge: { manifest: CARTRIDGE_MANIFEST, words: CARTRIDGE_WORDS }, // its others: the module (step 5)
};

// The values §9 and §10.5 print for the bases.
const MODULE_DOCUMENTS_PRINTED = { // §9.2's table: bytes, words hash
  "en": [1137, "feef833b7f841d6684340ac1ee2420df8055824ea2c301e77d52f21cfcbf15a1"],
  "ur": [1536, "568811f58acd78866b0de5f44912616990c4e96503d2c1e47d6d0c909a48924d"],
  "ur-Latn": [1295, "e3d69d689e10aeb1bbbca613d6a7aef51df6949ca7f1f05753e46d777a78f490"],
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
expect("§9.3: the payload's size", modulePayload.length, 2206);
expect("§9.3: the manifest hash", manifestHash(MODULE_MANIFEST), "ebdb6aba8ce7e2efe62bec0d31b7a6148e2264b6133eea4650f5d55cb9d6d3a0");
expect("§9.3: the SHA-256 of the PAE", sha256hex(pae(MANIFEST_PAYLOAD_TYPE, modulePayload)), "f67100b13fad64652031f2c927a0da31ea11caef2fe20b54af1f615264d002db");
expect("§9.3: the sig", signatureOf(P, modulePayload), "jQfCEVonnkkX+FT9F4aJhLo3MiZU0eN+ue1dr4HQ2MaVcB0H+xE/uAq6IvUFbq4zZ31gFldIVOcVpIT8I6VaAQ==");
expect("§9.3: the sig with publisher P-kash", signatureOf(P, jcsBytes({ ...MODULE_MANIFEST, publisher: P_KASH })), "x34EZERu7GJuSSK7v0u6V8p3xa0a4bDyz2Z1OpwYb29Tz9iZ39t+0tuQC83ZnQhRoPVkY0pYODF3On5WMYyaBw==");

const cartridgePayload = jcsBytes(CARTRIDGE_MANIFEST);
expect("§10.5: the cartridge's payload size", cartridgePayload.length, 1865);
expect("§10.5: the cartridge's manifest hash", manifestHash(CARTRIDGE_MANIFEST), "8d3f106d3fc3240599436f9473a022e40f93380beeebc00a28c85445bedd924d");
expect("§10.5: the cartridge's sig", signatureOf(P, cartridgePayload), "5Ymlj7i65ll5M6e5O/e/x4YoT2b0hBk7hXtjrdRP0CrTPSvnXn1qmI2eKKxUZvULcP7NWMDnaqEYJ3SDqeW4Aw==");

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
| 64 | reader-view-group-by | manifest | module | m: replace /views/tools/groupBy "person" | false | lint-3, words-written | views.tools |
| 65 | reader-view-readers | manifest | module | m: remove /views/tools/readers | false | reader | views.tools.readers |
| 66 | reader-view-queue-slots | manifest | module | m: replace /views/tools/kind "queue" | false | reader | views.tools |
| 67 | reader-view-opens | manifest | module | m: add /views/tools/opens {"view":"tools.due"} | false | reader | views.tools.opens |
| 68 | reader-rows-extra-key | manifest | module | m: add /views/tools/rows/limit 10 | false | reader | views.tools.rows |
| 69 | reader-rows-state-rule | manifest | module | m: add /views/tools/rows/state [{"is":"lent","when":"true","tone":"red"}] | false | reader | views.tools.rows.state[0] |
| 70 | reader-rows-compute-name | manifest | module | m: add /views/tools/rows/compute {"due-back":"dueBack"} | false | reader | views.tools.rows.compute.due-back |
| 71 | reader-rows-nest | manifest | module | m: add /views/tools/rows/nest {"parts":{"kind":"tool","nest":{}}} | false | lint-14 | views.tools.rows.nest.parts |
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
| 98 | lint-9-floor-boundary | manifest | module | m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"} | false | lint-4, lint-9, boundary | acts.tool.lend |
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
| 125 | refs-view-field | manifest | module | m: add /views/tools/fields/- "colour" | false | refs, rows | views.tools.fields |
| 126 | refs-act-not-in-role | manifest | module | m: replace /roles/keeper/acts ["tool.add","tool.lend"] | false | refs | acts.tool.return |
| 127 | refs-effect-state | manifest | module | m: replace /acts/tool.return/effect "lent -> gone" | false | refs | acts.tool.return |
| 128 | refs-move | manifest | module | m: add /objects/tool/moves/- "in -> gone" | false | refs | objects.tool.moves |
| 129 | refs-when-empty | manifest | module | m: add /views/tools.due/whenEmpty ["tool.add"] | false | refs | views.tools.due.whenEmpty |
| 130 | refs-cartridge-without-module | manifest | cartridge | no others | false | lint-3, lint-14, refs, words-written | objects.repair.fields.tool |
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
| 166 | lint-15-setup-seat-key | manifest | module | m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"} · m: add /views/seats {"kind":"list","object":"seat","frame":true,"fields":["role","name","key"],"groupBy":"nothing","acts":[],"params":[],"readers":"every-seat"} · m: add /setup {"first":{"view":"seats","done":{"view":"seats","when":"some r in rows satisfies r.key = \"did:kash:abc\""}}} | false | lint-15, rows, words-written | setup.first.done.when |
| 167 | rows-declared-empty | manifest | module | m: replace /views/tools.due/rows {} | true | — |  |
| 168 | rows-missing | manifest | module | m: remove /views/tools.due/rows | false | rows | views.tools.due |
| 169 | rows-ref-two-hops | manifest | cartridge | o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"} · m: replace /views/repairs/rows {"when":"tool.name != null and tool.home.name != null"} | true | — |  |
| 170 | rows-ref-third-hop | manifest | cartridge | o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"} · m: replace /views/repairs/rows {"when":"tool.home.home.name != null"} | false | lint-14 | views.repairs.rows.when |
| 171 | rows-ref-seats-compared | manifest | cartridge | o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"} · m: replace /views/repairs/rows {"when":"tool.lentBy = tool.home.lentBy"} | false | lint-14 | views.repairs.rows.when |
| 172 | rows-look | manifest | cartridge | m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"tool","take":"fault"}},"order":["firstFault","id"]} | true | — |  |
| 173 | rows-look-on-not-a-ref | manifest | cartridge | m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"fault","take":"fault"}}} | false | rows | views.repairs.rows.look.firstFault |
| 174 | rows-look-sum | manifest | cartridge | m: add /objects/repair/fields/parts {"type":"quantity"} · w: add /en/words/field.parts "Parts" · w: add /ur/words/field.parts "پرزے" · w: add /ur-Latn/words/field.parts "Purzay" · m: replace /views/repairs/rows {"look":{"partsUsed":{"in":["repair"],"by":"tool","on":"tool","take":"parts","sum":true}},"when":"partsUsed != null"} | true | — |  |
| 175 | rows-look-sum-not-a-quantity | manifest | cartridge | m: replace /views/repairs/rows {"look":{"firstFault":{"in":["repair"],"by":"tool","on":"tool","take":"fault","sum":true}}} | false | rows | views.repairs.rows.look.firstFault |
| 176 | rows-days | manifest | module | m: replace /views/tools.due/rows {"days":{"dueDay":{"of":"dueBack","zone":"at"},"thisDay":{"of":"asOf","zone":"now"}},"when":"state = \"lent\" and dueDay != null and dueDay <= thisDay","order":["dueBack","id"]} | true | — |  |
| 177 | rows-days-not-a-time | manifest | module | m: add /views/tools.due/rows/days {"nameDay":{"of":"name","zone":"at"}} | false | rows | views.tools.due.rows.days.nameDay |
| 178 | reader-rows-days-zone | manifest | module | m: add /views/tools.due/rows/days {"dueDay":{"of":"dueBack","zone":"here"}} | false | reader | views.tools.due.rows.days.dueDay |
| 179 | rows-union | manifest | module | m: replace /views/tools.due/rows {"of":[{"from":"tool","when":"state = \"lent\""},{"from":"tool","when":"state = \"in\" and dueBack != null"}],"order":["dueBack","id"]} | true | — |  |
| 180 | rows-union-order-not-given | manifest | module | m: replace /views/tools.due/rows {"of":[{"from":"tool","compute":{"sortKey":"name"}},{"from":"tool"}],"order":["sortKey","id"]} | false | lint-14 | views.tools.due.rows.order |
| 181 | rows-sent-from-nowhere | manifest | cartridge | m: replace /views/repairs/rows {"of":[{"from":"repair"},{"from":"tool"}]} | false | rows | views.repairs.rows.of[1].fields |
| 182 | reader-rows-union-one-part | manifest | module | m: replace /views/tools.due/rows {"of":[{"from":"tool"}]} | false | reader | views.tools.due.rows.of |
| 183 | rows-compute-cases | manifest | module | m: add /views/tools/rows/compute {"name":[{"when":"state = \"lent\"","value":"name + \" (lent)\""},{"when":"true","value":"name"}]} | true | — |  |
| 184 | rows-compute-case-not-yes-or-no | manifest | module | m: add /views/tools/rows/compute {"name":[{"when":"name","value":"name"}]} | false | lint-14 | views.tools.rows.compute.name[0].when |
| 185 | rows-compute-sent-nowhere | manifest | module | m: add /views/tools/rows/compute {"shelf":"name"} | false | rows | views.tools.rows.compute.shelf |
| 186 | rows-fields-present | manifest | module | m: add /views/tools/rows/fields ["name","dueBack"] · m: add /views/tools/rows/present {"dueBack":"state = \"lent\""} | true | — |  |
| 187 | rows-fields-not-the-views | manifest | module | m: add /views/tools/rows/fields ["name","lentAt"] | false | rows | views.tools.rows.fields |
| 188 | rows-present-not-sent | manifest | module | m: add /views/tools/rows/present {"lentAt":"state = \"lent\""} | false | rows | views.tools.rows.present.lentAt |
| 189 | rows-self-not-seats | manifest | module | m: add /views/tools/rows/self true | false | rows | views.tools.rows |
| 190 | offers-row | manifest | module | m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\"","by":["mandate","role:keeper"]},{"act":"tool.return","when":"state = \"lent\"","viewer":["owner","not-owner"]}] | true | — |  |
| 191 | offers-act-not-declared | manifest | module | m: add /views/tools.due/rows/offers [{"act":"tool.lend"}] | false | offers | views.tools.due.rows.offers[0] |
| 192 | offers-to-not-a-seat | manifest | module | m: add /views/tools/rows/offers [{"act":"tool.return","to":"name"}] | false | offers | views.tools.rows.offers[0] |
| 193 | offers-by-no-role | manifest | module | m: add /views/tools/rows/offers [{"act":"tool.return","by":["role:lender"]}] | false | offers | views.tools.rows.offers[0] |
| 194 | offers-named-act-to | manifest | module | m: replace /acts/tool.return/who "named" · m: replace /roles/keeper/acts ["tool.add","tool.lend"] · m: add /views/tools/rows/offers [{"act":"tool.return","to":"lentBy"}] | true | — |  |
| 195 | offers-named-act-to-nobody | manifest | module | m: replace /acts/tool.return/who "named" · m: replace /roles/keeper/acts ["tool.add","tool.lend"] · m: add /views/tools/rows/offers [{"act":"tool.return"}] | false | offers | views.tools.rows.offers[0] |
| 196 | offers-host-act | manifest | module | m: replace /acts/tool.return/who "host" · m: replace /acts/tool.return/signs ["host"] · m: replace /roles/keeper/acts ["tool.add","tool.lend"] · m: add /views/tools/rows/offers [{"act":"tool.return"}] | false | offers | views.tools.rows.offers[0] |
| 197 | offers-view-offer-not-declared | manifest | module | m: add /views/tools.due/offer ["tool.add"] | false | offers | views.tools.due.offer |
| 198 | offers-when-empty-not-offered | manifest | module | m: remove /views/tools/offer | false | offers | views.tools.whenEmpty |
| 199 | lint-7-rows-offer-the-stop | manifest | module | m: replace /objects/tool/about "work" · m: add /objects/tool/states/- "stopped" · m: add /objects/tool/moves/- "lent -> stopped" · m: replace /acts/tool.add/rule "procedure" · m: replace /acts/tool.lend/rule "procedure" · m: replace /acts/tool.return/rule "procedure" · m: add /acts/stop {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool","fills":{"from":"row"}}},"effect":"lent -> stopped","consequence":"routine","boundary":"inside","who":"anyone","helper":"no","signs":["actor"],"rule":"procedure","entry":"ledger-entry/2"} · m: add /views/tools/acts/- "stop" · m: add /views/tools.due/acts/- "stop" · m: add /views/tools/rows/offers [{"act":"stop","when":"state = \"lent\""}] · w: add /en/words/act.stop "Stop" · w: add /ur/words/act.stop "روکیں" · w: add /ur-Latn/words/act.stop "Rokein" · w: add /en/words/state.tool.stopped "Stopped" · w: add /ur/words/state.tool.stopped "رکا ہوا" · w: add /ur-Latn/words/state.tool.stopped "Ruka hua" · m: add /views/tools.due/rows/offers [{"act":"stop","when":"state = \"lent\""}] | true | — |  |
| 200 | lint-7-rows-without-the-stop | manifest | module | m: replace /objects/tool/about "work" · m: add /objects/tool/states/- "stopped" · m: add /objects/tool/moves/- "lent -> stopped" · m: replace /acts/tool.add/rule "procedure" · m: replace /acts/tool.lend/rule "procedure" · m: replace /acts/tool.return/rule "procedure" · m: add /acts/stop {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool","fills":{"from":"row"}}},"effect":"lent -> stopped","consequence":"routine","boundary":"inside","who":"anyone","helper":"no","signs":["actor"],"rule":"procedure","entry":"ledger-entry/2"} · m: add /views/tools/acts/- "stop" · m: add /views/tools.due/acts/- "stop" · m: add /views/tools/rows/offers [{"act":"stop","when":"state = \"lent\""}] · w: add /en/words/act.stop "Stop" · w: add /ur/words/act.stop "روکیں" · w: add /ur-Latn/words/act.stop "Rokein" · w: add /en/words/state.tool.stopped "Stopped" · w: add /ur/words/state.tool.stopped "رکا ہوا" · w: add /ur-Latn/words/state.tool.stopped "Ruka hua" | false | lint-7 | views.tools.due.rows.offers |
| 201 | refs-fills-field | manifest | module | m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\""}] · m: add /acts/tool.lend/inputs/dueBack/fills {"from":"row","field":"dueBack"} | true | — |  |
| 202 | refs-fills-field-not-sent | manifest | module | m: add /views/tools/rows/offers [{"act":"tool.lend","when":"state = \"in\""}] · m: add /acts/tool.lend/inputs/dueBack/fills {"from":"row","field":"lentAt"} | false | refs | acts.tool.lend.inputs.dueBack.fills |
| 203 | engine-engagement | manifest | cartridge | m: add /objects/repair/fields/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /objects/repair/engine {"engagement":"job"} | true | — |  |
| 204 | engine-engagement-not-a-label | manifest | cartridge | m: add /objects/repair/engine {"engagement":"fault"} | false | engine | objects.repair.engine |
| 205 | engine-not-made | manifest | module | m: add /objects/tool/engine {"engagement":"name"} | false | engine | objects.tool.engine |
| 206 | engine-milestones | manifest | cartridge | o.m: add /objects/tool/engine {"engagement":"name"} · m: add /objects/repair/fields/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /objects/repair/engine {"milestones":"job","of":"tool"} | true | — |  |
| 207 | engine-milestones-of-not-an-engagement | manifest | cartridge | m: add /objects/repair/fields/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /objects/repair/engine {"milestones":"job","of":"tool"} | false | engine | objects.repair.engine |
| 208 | reader-engine-key | manifest | cartridge | m: add /objects/repair/engine {"engagement":"fault","of":"tool"} | false | reader | objects.repair.engine |
| 209 | engine-live | manifest | cartridge | m: add /objects/repair/fields/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /objects/repair/engine {"engagement":"job"} · m: add /views/repairs/live true | true | — |  |
| 210 | engine-live-without-engine | manifest | module | m: add /views/tools/live true | false | engine | views.tools |
| 211 | engine-joint | manifest | cartridge | o.m: add /objects/tool/engine {"engagement":"name"} · m: add /objects/repair/fields/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /objects/repair/engine {"milestones":"job","of":"tool"} · m: add /acts/repair.log/inputs/job {"type":"label"} · m: add /acts/repair.log/joint "draft_milestone" | true | — |  |
| 212 | engine-joint-unknown | manifest | module | m: add /acts/tool.add/joint "make_tool" | false | engine | acts.tool.add |
| 213 | engine-joint-not-milestones | manifest | cartridge | m: add /acts/repair.log/joint "draft_milestone" | false | engine | acts.repair.log |
| 214 | does-on-a-module | manifest | module | m: add /acts/tool.add/does {"sets":{"name":{"input":"name"}}} | true | — |  |
| 215 | does-required | manifest | cartridge | m: remove /acts/repair.fix/does | false | does | acts.repair.fix |
| 216 | does-names-its-object | manifest | cartridge | m: replace /acts/repair.log/inputs/repair/type "id" | false | does | acts.repair.log.does |
| 217 | does-the-core | manifest | module | m: replace /id "core" · m: add /acts/tool.add/does {} | false | does | acts.tool.add.does |
| 218 | does-checks | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}] · m: add /acts/repair.log/does/checks [{"input":"fault","shape":"no-link","refuse":"REPAIR_REFUSED","says":"a fault is told in words, with no link"},{"unique":"fault","refuse":"REPAIR_REFUSED","says":"this fault is logged already"}] | true | — |  |
| 219 | does-check-not-registered | manifest | cartridge | m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}] | false | does | acts.repair.fix.does.checks[0] |
| 220 | does-check-state-not-a-state | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.fix/does/checks [{"state":"repair","in":["mended"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"}] | false | does | acts.repair.fix.does.checks[0] |
| 221 | does-check-same-kinds | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"same":"repair","as":"tool","refuse":"REPAIR_REFUSED","says":"a repair is its own tool's"}] | false | does | acts.repair.log.does.checks[0] |
| 222 | does-check-shape-not-words | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"input":"tool","shape":"no-link","refuse":"REPAIR_REFUSED","says":"a tool is named with no link"}] | false | does | acts.repair.log.does.checks[0] |
| 223 | does-check-unique-not-a-field | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"unique":"repair","refuse":"REPAIR_REFUSED","says":"this repair is logged already"}] | false | does | acts.repair.log.does.checks[0] |
| 224 | does-check-named | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: replace /acts/repair.fix/who "named" · m: replace /roles/fixer/acts ["repair.log"] · m: add /acts/repair.fix/does/checks [{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault marks it fixed"}] | true | — |  |
| 225 | does-check-named-missing | manifest | cartridge | m: replace /acts/repair.fix/who "named" · m: replace /roles/fixer/acts ["repair.log"] | false | does | acts.repair.fix.does |
| 226 | does-check-same-person | manifest | cartridge | m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"} · m: add /acts/repair.fix/samePerson true · m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}] | true | — |  |
| 227 | does-check-same-person-missing | manifest | cartridge | m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"} · m: add /acts/repair.fix/samePerson true | false | does | acts.repair.fix.does |
| 228 | does-check-accepted | manifest | cartridge | o.m: add /objects/tool/engine {"engagement":"name"} · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/inputs/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /acts/repair.log/does/checks [{"accepted":"job","of":"tool","refuse":"REPAIR_REFUSED","says":"the engine reports this job neither accepted nor approved"}] | true | — |  |
| 229 | does-check-accepted-not-an-engagement | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/inputs/job {"type":"label"} · w: add /en/words/field.job "Job" · w: add /ur/words/field.job "کام" · w: add /ur-Latn/words/field.job "Kaam" · m: add /acts/repair.log/does/checks [{"accepted":"job","of":"tool","refuse":"REPAIR_REFUSED","says":"the engine reports this job neither accepted nor approved"}] | false | does | acts.repair.log.does.checks[0] |
| 230 | does-check-work-off-work | manifest | cartridge | m: add /acts/repair.fix/does/checks [{"work":"moving"}] | false | does | acts.repair.fix.does |
| 231 | reader-does-check-shape | manifest | cartridge | m: add /acts/repair.log/does/checks [{"input":"fault","shape":"email","refuse":"REPAIR_REFUSED","says":"a fault is told in words"}] | false | reader | acts.repair.log.does.checks[0] |
| 232 | reader-does-check-says | manifest | cartridge | m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":" the repair is fixed already"}] | false | reader | acts.repair.fix.does.checks[0] |
| 233 | reader-does-check-refuse | manifest | cartridge | m: add /acts/repair.fix/does/checks [{"state":"repair","in":["logged"],"refuse":"repair_refused","says":"the repair is fixed already"}] | false | reader | acts.repair.fix.does.checks[0] |
| 234 | does-work-on | manifest | cartridge | o.m: add /objects/work {"about":"work","fields":{"title":{"type":"label"}},"states":["open","stopped","done"],"moves":["-> open","open -> stopped","open -> done"],"term":"Kept while the work is kept."} · m: add /acts/repair.fix/inputs/work {"type":"ref","kind":"work"} · w: add /en/words/field.work "Work" · w: add /ur/words/field.work "کام" · w: add /ur-Latn/words/field.work "Kaam" · m: replace /acts/repair.fix/rule "procedure" · m: add /acts/repair.fix/does/work {"on":"work"} · m: add /acts/repair.fix/does/checks [{"work":"moving"}] | true | — |  |
| 235 | does-work-checks-missing | manifest | cartridge | o.m: add /objects/work {"about":"work","fields":{"title":{"type":"label"}},"states":["open","stopped","done"],"moves":["-> open","open -> stopped","open -> done"],"term":"Kept while the work is kept."} · m: add /acts/repair.fix/inputs/work {"type":"ref","kind":"work"} · w: add /en/words/field.work "Work" · w: add /ur/words/field.work "کام" · w: add /ur-Latn/words/field.work "Kaam" · m: replace /acts/repair.fix/rule "procedure" · m: add /acts/repair.fix/does/work {"on":"work"} | false | does | acts.repair.fix.does |
| 236 | does-work-rule-without-work | manifest | cartridge | m: replace /acts/repair.fix/rule "procedure" | false | does | acts.repair.fix.does |
| 237 | does-sets | manifest | cartridge | m: replace /acts/repair.log/does/sets {"tool":{"input":"tool"},"fault":{"input":"fault","else":"tool.name"},"loggedBy":{"act":"by"},"fixedAt":null} | true | — |  |
| 238 | does-sets-not-a-field | manifest | cartridge | m: add /acts/repair.log/does/sets/colour {"input":"fault"} | false | does | acts.repair.log.does.sets.colour |
| 239 | does-sets-no-input | manifest | cartridge | m: replace /acts/repair.log/does/sets/fault {"input":"note"} | false | does | acts.repair.log.does.sets.fault |
| 240 | does-sets-not-a-word | manifest | cartridge | m: replace /acts/repair.fix/does/sets/fixedAt {"act":"rule"} | false | does | acts.repair.fix.does.sets.fixedAt |
| 241 | reader-does-sets-keep-and-else | manifest | cartridge | m: replace /acts/repair.log/does/sets/fault {"input":"fault","keep":true,"else":"tool.name"} | false | reader | acts.repair.log.does.sets.fault |
| 242 | does-also | manifest | cartridge | m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true} · w: add /en/words/field.earlier "Earlier repair" · w: add /ur/words/field.earlier "پچھلی مرمت" · w: add /ur-Latn/words/field.earlier "Pichhli marammat" · m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"fixed","sets":{"fixedAt":{"act":"now"}}}] | true | — |  |
| 243 | does-also-not-a-state | manifest | cartridge | m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true} · w: add /en/words/field.earlier "Earlier repair" · w: add /ur/words/field.earlier "پچھلی مرمت" · w: add /ur-Latn/words/field.earlier "Pichhli marammat" · m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"mended"}] | false | does | acts.repair.log.does.also[0] |
| 244 | does-also-another-manifests | manifest | cartridge | o.m: add /acts/tool.add/does {} · m: add /acts/repair.log/does/also [{"at":"tool","state":"lent"}] | false | does | acts.repair.log.does.also[0] |
| 245 | does-on-another-manifests | manifest | cartridge | m: add /acts/repair.lend {"version":1,"on":"tool","inputs":{"tool":{"type":"ref","kind":"tool"}},"effect":"in -> lent","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{}} · m: add /roles/fixer/acts/- "repair.lend" · w: add /en/words/act.repair.lend "Lend for repair" · w: add /ur/words/act.repair.lend "مرمت کے لیے ادھار دیں" · w: add /ur-Latn/words/act.repair.lend "Marammat ke liye udhaar dein" | false | does | acts.repair.lend.does |
| 246 | reader-does-also-neither | manifest | cartridge | m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true} · w: add /en/words/field.earlier "Earlier repair" · w: add /ur/words/field.earlier "پچھلی مرمت" · w: add /ur-Latn/words/field.earlier "Pichhli marammat" · m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"]}] | false | reader | acts.repair.log.does.also[0] |
| 247 | does-also-makes-a-thing | manifest | cartridge | o.m: add /objects/thing {"about":"thing","fields":{"name":{"type":"label"},"place":{"type":"label"},"dueBy":{"type":"day"}},"states":["kept"],"moves":["-> kept"],"term":"Kept while it is kept."} · m: add /acts/repair.log/inputs/spare {"type":"new-id","kind":"thing","optional":true} · w: add /en/words/field.spare "Spare" · w: add /ur/words/field.spare "فالتو پرزہ" · w: add /ur-Latn/words/field.spare "Faaltu purza" · m: add /acts/repair.log/does/also [{"makes":"thing","id":"spare","sets":{"name":{"input":"fault"}}}] | true | — |  |
| 248 | does-also-makes-not-a-new-thing | manifest | cartridge | m: add /acts/repair.log/does/also [{"makes":"thing","id":"tool","sets":{"name":{"input":"fault"}}}] | false | does | acts.repair.log.does.also[0] |
| 249 | reader-does-also-makes | manifest | cartridge | m: add /acts/repair.log/does/also [{"makes":"tool","id":"repair","sets":{}}] | false | reader | acts.repair.log.does.also[0] |
| 250 | does-alone | manifest | cartridge | m: add /objects/repair/states/- "checked" · m: add /objects/repair/moves/- "fixed -> checked" · m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}} · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · w: add /en/words/act.repair.check "Check the repair" · w: add /ur/words/act.repair.check "مرمت جانچیں" · w: add /ur-Latn/words/act.repair.check "Marammat jaanchein" · w: add /en/words/state.repair.checked "Checked" · w: add /ur/words/state.repair.checked "جانچ لی گئی" · w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi" · m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"} · m: add /acts/repair.fix/samePerson true · m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}] · m: add /acts/repair.fix/does/alone "repair.check" | true | — |  |
| 251 | does-alone-without-same-person | manifest | cartridge | m: add /acts/repair.fix/does/alone "repair.log" | false | does | acts.repair.fix.does.alone |
| 252 | does-alone-helper | manifest | cartridge | m: add /objects/repair/states/- "checked" · m: add /objects/repair/moves/- "fixed -> checked" · m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}} · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · w: add /en/words/act.repair.check "Check the repair" · w: add /ur/words/act.repair.check "مرمت جانچیں" · w: add /ur-Latn/words/act.repair.check "Marammat jaanchein" · w: add /en/words/state.repair.checked "Checked" · w: add /ur/words/state.repair.checked "جانچ لی گئی" · w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi" · m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"} · m: add /acts/repair.fix/samePerson true · m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}] · m: add /acts/repair.fix/does/alone "repair.check" · m: replace /acts/repair.fix/helper "prepares" | false | does | acts.repair.fix.does.alone |
| 253 | does-alone-above-its-class | manifest | cartridge | m: add /objects/repair/states/- "checked" · m: add /objects/repair/moves/- "fixed -> checked" · m: add /acts/repair.check {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> checked","consequence":"routine","boundary":"inside","who":"named","helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"named":"loggedBy","refuse":"REPAIR_REFUSED","says":"only the seat that logged the fault checks the repair"}]}} · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · w: add /en/words/act.repair.check "Check the repair" · w: add /ur/words/act.repair.check "مرمت جانچیں" · w: add /ur-Latn/words/act.repair.check "Marammat jaanchein" · w: add /en/words/state.repair.checked "Checked" · w: add /ur/words/state.repair.checked "جانچ لی گئی" · w: add /ur-Latn/words/state.repair.checked "Jaanch li gayi" · m: add /acts/repair.fix/inputs/loggedBy {"type":"seat"} · m: add /acts/repair.fix/samePerson true · m: add /acts/repair.fix/does/checks [{"samePerson":"loggedBy","says":{"HANDOFF_TO_SELF":"the seat that logged the fault is not its own fixer","CHECK_SAME_PERSON":"one seat logged and fixed it, and says so","ENTRY_SHAPE":"the entry names the seat that logged the fault"}}] · m: add /acts/repair.fix/does/alone "repair.check" · m: add /acts/repair.fix/does/checks/- {"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"the repair is fixed already"} · m: replace /acts/repair.check/consequence "binds" · w: add /en/words/act.repair.check.confirm "Check {repair}." · w: add /ur/words/act.repair.check.confirm "{repair} جانچیں۔" · w: add /ur-Latn/words/act.repair.check.confirm "{repair} jaanchein." | false | does | acts.repair.fix.does.alone |
| 254 | state-guard-binds | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." | true | — |  |
| 255 | state-guard-leaving | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." · m: add /acts/repair.note {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}},"fault":{"type":"text"}},"effect":"logged -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"fault":{"input":"fault"}}}} · m: add /roles/fixer/acts/- "repair.note" · w: add /en/words/act.repair.note "Note the fault" · w: add /ur/words/act.repair.note "خرابی لکھیں" · w: add /ur-Latn/words/act.repair.note "Kharaabi likhein" | false | state-guard | acts.repair.note.does |
| 256 | state-guard-checked-from | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." · m: add /acts/repair.note {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}},"fault":{"type":"text"}},"effect":"logged -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"fault":{"input":"fault"}}}} · m: add /roles/fixer/acts/- "repair.note" · w: add /en/words/act.repair.note "Note the fault" · w: add /ur/words/act.repair.note "خرابی لکھیں" · w: add /ur-Latn/words/act.repair.note "Kharaabi likhein" · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.note/does/checks [{"state":"repair","in":["logged"],"refuse":"REPAIR_REFUSED","says":"a fixed repair is settled"}] | true | — |  |
| 257 | state-guard-also | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." · m: add /acts/repair.log/inputs/earlier {"type":"ref","kind":"repair","optional":true} · w: add /en/words/field.earlier "Earlier repair" · w: add /ur/words/field.earlier "پچھلی مرمت" · w: add /ur-Latn/words/field.earlier "Pichhli marammat" · m: add /acts/repair.log/does/also [{"at":"earlier","in":["logged"],"state":"fixed"}] | false | state-guard | acts.repair.log.does.also[0] |
| 258 | state-guard-reached-by-also | manifest | cartridge | m: add /objects/batch {"about":"thing","fields":{"title":{"type":"label"}},"states":["open","done"],"moves":["-> open","open -> done"],"term":"Kept while the tool room keeps the tool.","subject":"title"} · m: add /acts/batch.close {"version":1,"on":"batch","inputs":{"batch":{"type":"ref","kind":"batch"},"repair":{"type":"ref","kind":"repair"}},"effect":"open -> done","consequence":"binds","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"checks":[{"state":"batch","in":["open"],"refuse":"REPAIR_REFUSED","says":"the batch is closed already"}],"also":[{"at":"repair","in":["logged"],"state":"fixed"}]}} · m: add /acts/batch.open {"version":1,"on":"batch","inputs":{"batch":{"type":"new-id","kind":"batch"},"title":{"type":"label"}},"effect":"-> open","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{"sets":{"title":{"input":"title"}}}} · m: replace /roles/fixer/acts ["repair.log","repair.fix","batch.open","batch.close"] · w: add /en/words/act.batch.open "Open a batch" · w: add /ur/words/act.batch.open "کھیپ کھولیں" · w: add /ur-Latn/words/act.batch.open "Khep kholein" · m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · w: add /en/words/object.batch "Batch" · w: add /ur/words/object.batch "کھیپ" · w: add /ur-Latn/words/object.batch "Khep" · w: add /en/words/state.batch.open "Open" · w: add /ur/words/state.batch.open "کھلی" · w: add /ur-Latn/words/state.batch.open "Khuli" · w: add /en/words/state.batch.done "Done" · w: add /ur/words/state.batch.done "مکمل" · w: add /ur-Latn/words/state.batch.done "Mukammal" · w: add /en/words/field.title "Title" · w: add /ur/words/field.title "عنوان" · w: add /ur-Latn/words/field.title "Unwaan" · w: add /en/words/field.batch "Batch" · w: add /ur/words/field.batch "کھیپ" · w: add /ur-Latn/words/field.batch "Khep" · w: add /en/words/act.batch.close "Close the batch" · w: add /ur/words/act.batch.close "کھیپ بند کریں" · w: add /ur-Latn/words/act.batch.close "Khep band karein" · w: add /en/words/act.batch.close.confirm "Close {batch} with {repair}." · w: add /ur/words/act.batch.close.confirm "{batch} کو {repair} کے ساتھ بند کریں۔" · w: add /ur-Latn/words/act.batch.close.confirm "{batch} ko {repair} ke saath band karein." | false | state-guard | acts.repair.fix.does |
| 259 | state-guard-reopen | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." · m: add /objects/repair/moves/- "fixed -> logged" · m: add /acts/repair.reopen {"version":1,"on":"repair","inputs":{"repair":{"type":"ref","kind":"repair","fills":{"from":"row"}}},"effect":"fixed -> logged","consequence":"routine","boundary":"inside","who":["fixer"],"helper":"no","signs":["actor"],"rule":null,"entry":"ledger-entry/2","does":{}} · m: add /roles/fixer/acts/- "repair.reopen" · w: add /en/words/act.repair.reopen "Reopen" · w: add /ur/words/act.repair.reopen "دوبارہ کھولیں" · w: add /ur-Latn/words/act.repair.reopen "Dobara kholein" | false | state-guard | acts.repair.reopen.does |
| 260 | follows | manifest | cartridge | m: add /objects/repair/fields/returnedAt {"type":"time"} · w: add /en/words/field.returnedAt "Returned on" · w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ" · w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh" · m: add /objects/repair/follows [{"act":"tool.return","at":"tool","in":["fixed"],"sets":{"returnedAt":{"act":"now"}}}] | true | — |  |
| 261 | follows-guarded | manifest | cartridge | m: replace /acts/repair.fix/consequence "binds" · w: add /en/words/act.repair.fix.confirm "Mark {repair} fixed." · w: add /ur/words/act.repair.fix.confirm "{repair} کو ٹھیک قرار دیں۔" · w: add /ur-Latn/words/act.repair.fix.confirm "{repair} ko theek qaraar dein." · m: add /objects/repair/fields/returnedAt {"type":"time"} · w: add /en/words/field.returnedAt "Returned on" · w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ" · w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh" · m: add /objects/repair/follows [{"act":"tool.return","at":"tool","sets":{"returnedAt":{"act":"now"}}}] | false | state-guard | objects.repair.follows[0] |
| 262 | follows-wrong-act | manifest | cartridge | m: add /objects/repair/fields/returnedAt {"type":"time"} · w: add /en/words/field.returnedAt "Returned on" · w: add /ur/words/field.returnedAt "لوٹانے کی تاریخ" · w: add /ur-Latn/words/field.returnedAt "Lautaane ki tareekh" · m: add /objects/repair/follows [{"act":"repair.fix","at":"tool","sets":{"returnedAt":{"act":"now"}}}] | false | follows | objects.repair.follows[0] |
| 263 | follows-not-made | manifest | module | m: add /objects/tool/follows [{"act":"tool.lend","at":"name","sets":{}}] | false | follows | objects.tool.follows[0] |
| 264 | boundary-local-act | manifest | module | m: replace /acts/tool.lend/boundary {"receipt":"work-accepted","side":"counterparty"} · m: replace /acts/tool.lend/consequence "reaches-out" | false | boundary | acts.tool.lend |
| 265 | signs-host | manifest | module | m: replace /acts/tool.add/who "host" · m: replace /acts/tool.add/signs ["host"] · m: replace /acts/tool.add/helper "no" · m: replace /roles/keeper/acts ["tool.lend","tool.return"] | true | — |  |
| 266 | signs-host-without-who | manifest | module | m: replace /acts/tool.add/signs ["host"] | false | signs | acts.tool.add.signs |
| 267 | signs-counterparty-inside | manifest | module | m: replace /acts/tool.lend/signs ["giver","counterparty"] | false | signs | acts.tool.lend.signs |
| 268 | reader-act-signs-unknown | manifest | module | m: replace /acts/tool.add/signs ["clerk"] | false | reader | acts.tool.add |
| 269 | lint-9-anyone-routine | manifest | module | m: replace /acts/tool.return/who "anyone" · m: replace /roles/keeper/acts ["tool.add","tool.lend"] | true | — |  |
| 270 | lint-9-anyone-reaches-out | manifest | module | m: replace /acts/tool.return/who "anyone" · m: replace /roles/keeper/acts ["tool.add","tool.lend"] · m: replace /acts/tool.return/consequence "reaches-out" · w: add /en/words/act.tool.return.confirm "Take back {tool}." · w: add /ur/words/act.tool.return.confirm "{tool} واپس لیں۔" · w: add /ur-Latn/words/act.tool.return.confirm "{tool} wapas lein." | false | lint-9 | acts.tool.return |
| 271 | lint-4-reaches-out-helper | manifest | module | m: replace /acts/tool.add/consequence "reaches-out" · w: add /en/words/act.tool.add.confirm "Add {name}." · w: add /ur/words/act.tool.add.confirm "{name} شامل کریں۔" · w: add /ur-Latn/words/act.tool.add.confirm "{name} shaamil karein." | false | lint-4 | acts.tool.add |
| 272 | lint-4-frame-act-helper-does | manifest | module | m: add /acts/tool.add/frame true · m: replace /acts/tool.add/helper "does" | false | lint-4, lint-10 | acts.tool.add |
| 273 | lint-4-binding-frame-act-prepared | manifest | module | m: replace /acts/tool.lend/inputs/dueBack {"type":"mandate"} · m: replace /acts/tool.lend/consequence "binds" · m: add /acts/tool.lend/frame true · m: replace /acts/tool.lend/helper "prepares" | false | lint-4, lint-10 | acts.tool.lend |
| 274 | lint-4-who-word-helper | manifest | module | m: replace /acts/tool.return/who "named" · m: replace /roles/keeper/acts ["tool.add","tool.lend"] · m: replace /acts/tool.return/helper "prepares" | false | lint-4 | acts.tool.return |
| 275 | lint-3-group-by-a-kind | manifest | module | m: replace /views/tools/groupBy "tool" · w: add /en/words/grouping.tool "By tool" · w: add /ur/words/grouping.tool "اوزار" · w: add /ur-Latn/words/grouping.tool "Auzaar" | true | — |  |
| 276 | lint-3-group-by-no-kind | manifest | module | m: replace /views/tools/groupBy "shelf" | false | lint-3, words-written | views.tools |
| 277 | totals-by-without-a-ref | manifest | cartridge | m: replace /totals/repairs-done/by ["thing","period"] | false | totals | totals.repairs-done.by |
| 278 | totals-keys | manifest | cartridge | o.m: add /objects/tool/fields/home {"type":"ref","kind":"tool"} · m: add /totals/repairs-done/keys {"tool":"tool.home"} | true | — |  |
| 279 | totals-keys-period | manifest | cartridge | m: add /totals/repairs-done/keys {"period":"fixedAt"} | false | totals | totals.repairs-done.keys.period |
| 280 | reader-total-time-missing | manifest | module | m: remove /totals/tools-lent/time | false | reader | totals.tools-lent.time |
| 281 | totals-time-not-a-time | manifest | module | m: replace /totals/tools-lent/time "dueBack" | false | totals | totals.tools-lent.time |
| 282 | totals-when | manifest | module | m: add /totals/tools-lent/when "dueBack != null" | true | — |  |
| 283 | readers-total-hidden-field | manifest | module | m: add /objects/tool/fields/dueBack/readers {"holding":"tool.lend"} · m: add /totals/tools-lent/when "dueBack != null" | false | readers | totals.tools-lent |
| 284 | lint-5-a-word-is-whole | manifest | module | m: add /objects/tool/fields/costume {"type":"label"} · w: add /en/words/field.costume "Costume" · w: add /ur/words/field.costume "لباس" · w: add /ur-Latn/words/field.costume "Libaas" | true | — |  |
| 285 | lint-5-price-field | manifest | module | m: add /objects/tool/fields/price {"type":"label"} | false | lint-5, words-written | objects.tool.fields.price |
| 286 | lint-5-joined | manifest | module | m: add /objects/tool/fields/stockvalue {"type":"label"} | false | lint-5, words-written | objects.tool.fields.stockvalue |
| 287 | names-distinct | manifest | cartridge | o.m: add /exchanges ["tools-csv"] · m: add /exchanges ["repairs-csv"] · w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet" · w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein" | true | — |  |
| 288 | names-total-twice | manifest | cartridge | m: add /totals/tools-lent {"counts":"repair","at":"fixed","time":"fixedAt","by":["period"]} | false | names | totals.tools-lent |
| 289 | names-word-twice | manifest | cartridge | w: add /en/words/field.tool "Tool" · w: add /ur/words/field.tool "اوزار" · w: add /ur-Latn/words/field.tool "Auzaar" | false | names | words |
| 290 | names-exchange-twice | manifest | cartridge | o.m: add /exchanges ["tools-csv"] · m: add /exchanges ["tools-csv"] · w: add /en/words/exchange.tools-csv "Tools, as a spreadsheet" · w: add /ur/words/exchange.tools-csv "اوزار، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.tools-csv "Auzaar, spreadsheet mein" | false | names | exchanges.tools-csv |
| 291 | exports-csv | manifest | cartridge | m: add /exchanges ["repairs-csv"] · w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet" · w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein" · m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool","fixedAt"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"},{"column":"tool","is":"tool.title"},{"column":"fixed","is":"fixedAt"},{"column":"state","is":"state"}]}} | true | — |  |
| 292 | exports-no-exchange | manifest | cartridge | m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool","fixedAt"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"},{"column":"tool","is":"tool.title"},{"column":"fixed","is":"fixedAt"},{"column":"state","is":"state"}]}} | false | exports | exports.repairs-csv |
| 293 | exports-seat-field | manifest | cartridge | m: add /exchanges ["repairs-csv"] · w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet" · w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein" · m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","loggedBy"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fault","is":"fault"}]}} | false | exports | exports.repairs-csv.fields |
| 294 | exports-column-not-sent | manifest | cartridge | m: add /exchanges ["repairs-csv"] · w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet" · w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein" · m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault","tool"],"rows":{"when":"state = \"fixed\"","order":["fixedAt","id"]},"columns":[{"column":"fixed","is":"fixedAt"}]}} | false | exports | exports.repairs-csv.columns |
| 295 | exports-ics-fields | manifest | cartridge | m: add /exchanges ["repairs-ics"] · w: add /en/words/exchange.repairs-ics "Repairs, as a calendar" · w: add /ur/words/exchange.repairs-ics "مرمتیں، کیلنڈر میں" · w: add /ur-Latn/words/exchange.repairs-ics "Marammatein, calendar mein" · m: add /exports {"repairs-ics":{"as":"ics","file":"repairs.ics","object":"repair","fields":["fault"],"rows":{},"calendar":"Repairs"}} | false | exports | exports.repairs-ics.fields |
| 296 | exports-from-seats | manifest | cartridge | o.m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"} · m: add /exchanges ["repairs-csv"] · w: add /en/words/exchange.repairs-csv "Repairs, as a spreadsheet" · w: add /ur/words/exchange.repairs-csv "مرمتیں، اسپریڈشیٹ میں" · w: add /ur-Latn/words/exchange.repairs-csv "Marammatein, spreadsheet mein" · m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.csv","object":"repair","fields":["fault"],"rows":{"of":[{"from":"repair"},{"from":"seat","fields":["fault"],"compute":{"fault":"role"}}]},"columns":[{"column":"fault","is":"fault"}]}} | false | exports | exports.repairs-csv |
| 297 | reader-exports-file | manifest | cartridge | m: add /exports {"repairs-csv":{"as":"csv","file":"repairs.ics","object":"repair","fields":["fault"],"rows":{},"columns":[{"column":"fault","is":"fault"}]}} | false | reader | exports.repairs-csv |
| 298 | lint-10-rows-from-seats | manifest | cartridge | o.m: add /objects/seat {"about":"seat","fields":{"role":{"type":"role"},"name":{"type":"label"},"key":{"type":"label"}},"states":["taken"],"moves":["-> taken"],"term":"Kept with the ledger.","subject":"name"} · m: replace /views/repairs/rows {"of":[{"from":"repair"},{"from":"seat","fields":["fault"],"compute":{"fault":"role"}}]} | false | lint-10 | views.repairs |
| 299 | lint-14-order-by-a-computed-seat | manifest | module | m: replace /views/tools/rows {"compute":{"holder":"lentBy"},"order":["holder","id"]} | false | lint-14 | views.tools.rows.compute.holder |
| 300 | shape-foreign-ulid | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-ulid","refuse":"REPAIR_REFUSED","says":"a fault is named by the engine's own id"}] | true | — |  |
| 301 | reader-foreign-ulid-with-prefix | manifest | cartridge | m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-ulid","prefix":"eng","refuse":"REPAIR_REFUSED","says":"a fault is named by the engine's own id"}] | false | reader | acts.repair.log.does.checks[0] |
| 302 | shape-foreign-id | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-id","prefix":"eng","refuse":"REPAIR_REFUSED","says":"a fault is named by another part's id"}] | true | — |  |
| 303 | reader-foreign-id-without-prefix | manifest | cartridge | m: add /acts/repair.log/does/checks [{"input":"fault","shape":"foreign-id","refuse":"REPAIR_REFUSED","says":"a fault is named by another part's id"}] | false | reader | acts.repair.log.does.checks[0] |
| 304 | does-check-foreign-ulid-not-words | manifest | cartridge | m: add /refusals {"REPAIR_REFUSED":"refusal.repair"} · w: add /en/words/refusal.repair "That cannot be done to this repair." · w: add /ur/words/refusal.repair "اس مرمت پر یہ نہیں ہو سکتا۔" · w: add /ur-Latn/words/refusal.repair "Is marammat par yeh nahin ho sakta." · m: add /acts/repair.log/does/checks [{"input":"tool","shape":"foreign-ulid","refuse":"REPAIR_REFUSED","says":"a tool is named by the engine's own id"}] | false | does | acts.repair.log.does.checks[0] |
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
expect("§10.6: the cases", cases.length, 304);
expect("§10.6: the names, each unique", new Set(cases.map((c) => c.name)).size, 304);
expect("§10.6: the valid cases", count((c) => c.valid), 50);
expect("§10.6: the signed cases", count((c) => c.kind === "signed"), 20);
expect("§10.6: the manifest cases", count((c) => c.kind === "manifest"), 270);
expect("§10.6: the in-force cases", count((c) => c.kind === "in-force"), 10);
expect("§10.6: the words-doc cases", count((c) => c.kind === "words-doc"), 4);
for (const c of cases) if (c.valid !== (c.faults.length === 0)) throw new Error(`${c.name}: valid and faults disagree`);

const text = JSON.stringify({ format: "module-manifest/2", cases }, null, 2) + "\n";

// cases.json holds no private key material.
for (const key of [P, S]) for (const secret of key.secrets) if (text.includes(secret)) throw new Error("a private key would be written");

writeFileSync(new URL("./cases.json", import.meta.url), text);
console.log(`cases.json: ${cases.length} cases, ${Buffer.byteLength(text, "utf8")} bytes, SHA-256 ${sha256hex(utf8(text))}`);
