// make-cases.mjs: the conformance cases of module-manifest/3.
//
// It follows specs/module-manifest.md §13 and writes cases.json beside itself. Every case is one base, a small house in
// this format, with one change; its words are made again from §5.3's list of keys, so a refusal is the change's alone.
//
//   node make-cases.mjs
//
// Node 20 or later, not Bun (§9.4's last note). It uses only Node's built-in modules and imports none of this
// repository's code. It holds no private key: its one key comes from SHA-256 of a public label, so it stands behind
// nothing, and cases.json holds no seed.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const clone = (v) => JSON.parse(JSON.stringify(v));

// §0.3 JCS, for strings, integers, booleans, null, arrays and plain objects.
function jcs(value) {
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  if (isObject(value)) return `{${Object.keys(value).sort().map((n) => `${JSON.stringify(n)}:${jcs(value[n])}`).join(",")}}`;
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error(`not an integer: ${value}`);
  return JSON.stringify(value);
}
const sha256 = (b) => createHash("sha256").update(b).digest();
const hashOf = (v) => sha256(Buffer.from(jcs(v), "utf8")).toString("hex");

// §0.5 and §0.7: one Ed25519 key, from a public label.
const LABEL = "module-manifest/3 conformance cases";
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const seed = sha256(Buffer.from(LABEL, "utf8"));
const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58btc(bytes) {
  let n = BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
  let text = "";
  for (; n > 0n; n /= 58n) text = ALPHABET[Number(n % 58n)] + text;
  return text; // the first byte here is never zero
}
const PUBLISHER = `did:key:z${base58btc(Buffer.concat([Buffer.from([0xed, 0x01]), publicKey]))}`;

// §0.6
const TYPE = "application/vnd.kash.module-manifest+json";
function envelopeOf(manifest) {
  const body = Buffer.from(jcs(manifest), "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${TYPE.length} ${TYPE} ${body.length} `, "utf8"), body]);
  return { payloadType: TYPE, payload: body.toString("base64"), signatures: [{ keyid: PUBLISHER, sig: sign(null, pae, privateKey).toString("base64") }] };
}

// The base: rooms, what is used from a store, what is billed, and a room handed over by one seat and taken by another.
const act = (on, inputs, effect, who, more = {}) => ({ version: 1, on, inputs, effect, consequence: "routine", boundary: "inside", who, helper: "prepares", signs: ["actor"], rule: null, entry: "ledger-entry/2", ...more });
const kind = (about, id, fields, states, moves, subject) => ({ about, ...(id === null ? {} : { id }), fields, states, moves, term: "Kept.", ...(subject === undefined ? {} : { subject }) });
const ref = (k) => ({ type: "ref", kind: k });
const list = (object, fields, rows, more = {}) => ({ kind: "list", object, fields, groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows, ...more });

const BASE = {
  format: "module-manifest/3",
  id: "small-house",
  version: 1,
  kind: "module",
  publisher: PUBLISHER,
  requires: [],
  objects: {
    seat: kind("seat", null, { role: { type: "role" }, name: { type: "label" } }, ["taken"], ["-> taken"], "name"),
    room: kind("place", "rom", { name: { type: "label" } }, ["in-use"], ["-> in-use"], "name"),
    procedure: kind("organisation", null, { title: { type: "label" } }, ["in-force"], ["-> in-force"], "title"),
    "stock-item": kind("thing", "itm", { name: { type: "label" } }, ["defined"], ["-> defined"], "name"),
    store: kind("place", "sto", { name: { type: "label" } }, ["open"], ["-> open"], "name"),
    "stock-level": kind("thing", null, { item: ref("stock-item"), store: ref("store"), quantity: { type: "quantity" } }, ["on-hand"], ["-> on-hand"]),
    "reorder-rule": kind("organisation", "rru", { title: { type: "label" }, item: ref("stock-item"), store: ref("store"), level: { type: "quantity" } }, ["in-force"], ["-> in-force"], "title"),
    used: kind("thing", "use", { title: { type: "label" }, item: ref("stock-item"), room: ref("room"), amount: { type: "quantity" }, usedAt: { type: "time" }, usedBy: { type: "seat" } }, ["used"], ["-> used"], "title"),
    bill: kind("organisation", "bil", { reference: { type: "label" }, room: ref("room"), amount: { type: "label" }, currency: { type: "label" }, preparedAt: { type: "time" }, preparedBy: { type: "seat" } }, ["prepared"], ["-> prepared"], "reference"),
    turn: kind(
      "thing",
      "trn",
      { title: { type: "label" }, room: ref("room"), procedure: ref("procedure"), sort: { type: "label" }, from: { type: "seat" }, to: { type: "seat" }, samePerson: { type: "bool" }, allSigned: { type: "bool" }, urgent: { type: "bool" }, role: { type: "role" }, givenAt: { type: "time" }, takenAt: { type: "time" } },
      ["given", "done"],
      ["-> given", "given -> done"],
      "title",
    ),
  },
  acts: {
    "room.define": act("room", { room: { type: "new-id", kind: "room" }, name: { type: "label" } }, "-> in-use", ["lead"]),
    "turn.give": act("turn", { turn: { type: "new-id", kind: "turn" }, room: ref("room"), to: { type: "seat" } }, "-> given", ["keeper"]),
    "turn.take": act("turn", { turn: ref("turn") }, "given -> done", "named", { helper: "no" }),
  },
  roles: { lead: { acts: ["room.define"] }, keeper: { acts: ["turn.give"], usually: ["lead"] } },
  views: {
    low: list("reorder-rule", ["title", "item", "store", "level"], { look: { held: { in: ["stock-level"], by: "item", on: "item", also: [{ by: "store", on: "store" }], take: "quantity" } }, when: "held != null and held.value <= level.value", order: ["title", "id"] }),
  },
  totals: {
    "parts-used": { counts: "used", at: "used", time: "usedAt", keys: { "stock-item": "item" }, by: ["stock-item", "room", "month"], sum: { of: "amount" }, together: [["stock-item", "month"], ["room", "month"]] },
    billed: { counts: "bill", at: "prepared", time: "preparedAt", by: ["month"], sum: { of: "amount", in: "currency" } },
    "rooms-turned": { counts: "turn", at: "done", time: "takenAt", when: "urgent = false", by: ["room", "procedure", "period", "month"], together: [["room", "month"]] },
  },
};

// §5.3: the keys a manifest writes. No object here is written by an exchange alone, and no act is confirmed but one a case adds.
const LANGUAGES = ["en", "ur", "ur-Latn"];
function wordsOf(m) {
  const keys = new Set(["error", "at-risk", "reckless", "improvement"].map((c) => `class.${c}`));
  for (const c of ["read", "prepare", "routine", "reaches-out", "binds", "about-a-person"]) keys.add(`consequence.${c}`);
  for (const h of ["does", "prepares", "no"]) keys.add(`helper.${h}`);
  for (const g of ["nothing", "procedure", "place", "thing", "period"]) keys.add(`grouping.${g}`);
  for (const [o, d] of Object.entries(m.objects)) {
    keys.add(`object.${o}`);
    for (const f of Object.keys(d.fields)) keys.add(`field.${f}`);
    for (const s of d.states) keys.add(`state.${o}.${s}`);
  }
  for (const [a, d] of Object.entries(m.acts)) {
    keys.add(`act.${a}`);
    for (const i of Object.keys(d.inputs)) keys.add(`field.${i}`);
    if (d.consequence === "about-a-person") keys.add(`act.${a}.confirm`);
  }
  for (const r of Object.keys(m.roles)) keys.add(`role.${r}`);
  for (const [v, d] of Object.entries(m.views)) keys.add(`view.${v}`).add(`view.${v}.empty`).add(`grouping.${d.groupBy}`);
  for (const [t, d] of Object.entries(m.totals)) {
    keys.add(`total.${t}`);
    for (const g of Array.isArray(d.by) ? d.by : []) keys.add(`grouping.${g}`);
  }
  for (const k of Object.values(m.refusals ?? {})) keys.add(k);
  for (const x of m.exchanges ?? []) keys.add(`exchange.${x}`);
  return Object.fromEntries(
    LANGUAGES.map((lang) => [lang, { v: "words/1", lang, words: Object.fromEntries([...keys].sort().map((k) => [k, k.endsWith(".confirm") ? `${k}: ${Object.entries(m.acts[k.slice(4, -8)].inputs).filter(([, i]) => i.type !== "new-id").map(([n]) => `{${n}}`).join(" ")} (${lang})` : `${k} (${lang})`])) }]),
  );
}

// The cases: a name, what the checker must say (true, or the label), where, and the change.
const T = "totals.";
const turned = (when) => (m) => void (m.totals["rooms-turned"].when = when);
// Rule 3 said elsewhere: a line no act is on, and a task that waits for the signature on a turn.
const line = (fields) => (m) => {
  m.objects.line = kind("organisation", "lin", { title: { type: "label" }, since: { type: "time" }, ...fields }, ["waits"], ["-> waits"], "title");
  m.totals.lines = { counts: "line", at: "waits", time: "since", by: ["month"] };
};
const task = (at) => (m) => {
  m.objects.task = kind("organisation", "tsk", { title: { type: "label" }, openedAt: { type: "time" } }, ["doing", "in-review", "ready"], ["-> doing", "doing -> in-review", "in-review -> ready"], "title");
  m.acts["task.open"] = act("task", { task: { type: "new-id", kind: "task" }, title: { type: "label" } }, "-> doing", ["lead"]);
  m.roles.lead.acts.push("task.open");
  m.objects.turn.fields.task = ref("task");
  m.totals.tasks = { counts: "task", at, time: "openedAt", by: ["month"] };
};
const people = (name, fields = {}) => (m) => {
  m.objects[name] = kind("organisation", "ppl", { title: { type: "label" }, startsAt: { type: "time" }, ...fields }, ["kept"], ["-> kept"], "title");
  m.totals["of-people"] = { counts: name, at: "kept", time: "startsAt", by: ["month"] };
};
const by = (name, fields = {}) => (m) => {
  m.objects[name] = kind("organisation", "cpy", { name: { type: "label" }, ...fields }, ["kept"], ["-> kept"], "name");
  m.objects.bill.fields.whom = ref(name);
  m.totals.billed.by.push(name);
  m.totals.billed.keys = { [name]: "whom" };
};
const pairs = (...p) => (m) => void (m.totals["rooms-turned"].together = p);
const also = (v) => (m) => void (m.views.low.rows.look.held.also = v);
const LOOK = "views.low.rows.look.held";
const offered = (name, module) => (m) => {
  m.kind = module;
  for (const a of Object.values(m.acts)) a.does = {};
  m.acts["room.define"].does = { sets: { name: { input: "name" } } };
  m.acts["turn.give"].does = { sets: { room: { input: "room" }, from: { act: "by" }, to: { input: "to" }, givenAt: { act: "now" } } };
  m.acts["turn.take"].does = { checks: [{ named: "to", refuse: "NOT_YOURS", says: "the seat it was given to takes it" }], sets: { takenAt: { act: "now" } } };
  m.acts["room.mark"] = act("room", { room: ref("room") }, "in-use -> in-use", "anyone", { does: {} });
  m.refusals = { NOT_YOURS: "refusal.not-yours" };
  m.views.turns = list("turn", ["title", "room"], { offers: [{ act: name, to: "to" }] }, { acts: [name] });
};
/** A room's listing where visitors book, chosen from a list that another service brings in. */
const brought = (more = () => {}) => (m) => {
  offered("turn.take", "cartridge")(m);
  m.exchanges = ["days-and-listings"];
  m.refusals.LISTING_SHAPE = "refusal.listing";
  m.objects.room.fields.listing = { type: "label" };
  m.acts["room.define"].inputs.listing = { type: "label", optional: true, choose: { exchange: "days-and-listings", list: "listings" } };
  m.acts["room.define"].does = { checks: [{ input: "listing", shape: "foreign-uuid", refuse: "LISTING_SHAPE", says: "a listing is named by its id" }], sets: { name: { input: "name" }, listing: { input: "listing" } } };
  more(m);
};
/** How warm a place is: a reading, beside the limit it is held to. Both are measures, which may be in degrees. */
const measured = (more = () => {}) => (m) => {
  m.objects.limit = kind("organisation", "lmt", { title: { type: "label" }, room: ref("room"), most: { type: "measure" } }, ["in-force"], ["-> in-force"], "title");
  m.objects.reading = kind("thing", "rdg", { title: { type: "label" }, room: ref("room"), limit: ref("limit"), value: { type: "measure" }, readAt: { type: "time" } }, ["taken"], ["-> taken"], "title");
  m.acts["reading.take"] = act("reading", { reading: { type: "new-id", kind: "reading" }, limit: ref("limit"), value: { type: "measure" } }, "-> taken", ["keeper"]);
  m.roles.keeper.acts.push("reading.take");
  m.views.over = list("reading", ["title", "limit", "value"], { when: "value.unit = limit.most.unit and value.value > limit.most.value" });
  more(m);
};
const LISTING = "acts.room.define.inputs.listing.choose";
const listing = (edit) => brought((m) => edit(m.acts["room.define"].inputs.listing, m));
/** The same house in the first format, with none of this one's parts. */
const first = (m) => {
  m.format = "module-manifest/2";
  m.totals = { "rooms-turned": { counts: "turn", at: "done", time: "takenAt", by: ["room", "period"] } };
  delete m.roles.keeper.usually;
  delete m.views.low.rows.look.held.also;
};
const firstWith = (edit) => (m) => {
  first(m);
  edit(m);
};

const CASES = [
  ["base", true, null, () => {}],
  ["format-unknown", "reader", "manifest", (m) => void (m.format = "module-manifest/4")],
  ["member-unknown", "reader", "manifest", (m) => void (m.scores = {})],
  ["first-format-without-the-new-parts", true, null, first],
  ["first-format-sum", "reader", `${T}rooms-turned`, firstWith((m) => void (m.totals["rooms-turned"].sum = { of: "title" }))],
  ["first-format-together", "reader", `${T}rooms-turned`, firstWith((m) => void (m.totals["rooms-turned"].together = [["room", "month"]]))],
  ["first-format-month", "lint-3", `${T}rooms-turned`, firstWith((m) => void m.totals["rooms-turned"].by.push("month"))],
  ["first-format-hyphen", "reader", `${T}rooms-turned.by`, firstWith((m) => void (m.totals["rooms-turned"].by = ["stock-item"]))],
  ["first-format-look-up-also", "reader", LOOK, firstWith(also([{ by: "store", on: "store" }]))],
  ["first-format-usually", "reader", "roles.keeper", firstWith((m) => void (m.roles.keeper.usually = ["lead"]))],
  ["first-format-total-reads-a-yes-or-no-of-whose", true, null, firstWith((m) => void (m.totals["rooms-turned"].when = "samePerson = true"))],

  ["month-with-a-path", "totals", `${T}billed.keys.month`, (m) => void (m.totals.billed.keys = { month: "room" })],
  ["month-in-a-view", "lint-3", "views.low", (m) => void (m.views.low.groupBy = "month")],
  ["hyphen-path-to-another-kind", "totals", `${T}parts-used.by`, (m) => void (m.totals["parts-used"].keys["stock-item"] = "room")],
  ["hyphen-with-no-path", "totals", `${T}parts-used.by`, (m) => void delete m.totals["parts-used"].keys],
  ["grouping-not-a-name", "reader", `${T}parts-used.by`, (m) => void m.totals["parts-used"].by.push("Stock Item")],

  ["sum-not-an-object", "reader", `${T}billed`, (m) => void (m.totals.billed.sum = "amount")],
  ["sum-without-of", "reader", `${T}billed.sum`, (m) => void (m.totals.billed.sum = { in: "currency" })],
  ["sum-of-a-path", "reader", `${T}billed.sum`, (m) => void (m.totals.billed.sum.of = "room.name")],
  ["sum-average", "reader", `${T}billed.sum`, (m) => void (m.totals.billed.sum.average = true)],
  ["sum-quantity-with-a-unit-named", "totals", `${T}parts-used.sum`, (m) => void (m.totals["parts-used"].sum.in = "title")],
  ["sum-amount-without-currency", "totals", `${T}billed.sum`, (m) => void delete m.totals.billed.sum.in],
  ["sum-currency-is-the-amount", "totals", `${T}billed.sum`, (m) => void (m.totals.billed.sum.in = "amount")],
  ["sum-currency-not-a-label", "totals", `${T}billed.sum`, (m) => void (m.totals.billed.sum.in = "preparedAt")],
  ["sum-of-a-time", "totals", `${T}parts-used.sum`, (m) => void (m.totals["parts-used"].sum.of = "usedAt")],
  ["sum-of-a-yes-or-no", "totals", `${T}rooms-turned.sum`, (m) => void (m.totals["rooms-turned"].sum = { of: "urgent" })],
  ["sum-of-no-field", "totals", `${T}parts-used.sum`, (m) => void (m.totals["parts-used"].sum.of = "hoursOf")],
  ["sum-of-a-field-fewer-may-read", "readers", `${T}billed`, (m) => void (m.objects.bill.fields.amount.readers = { holding: "room.define" })],

  ["together-not-declared", "totals", `${T}rooms-turned.together`, pairs(["stock-item", "month"])],
  ["together-without-the-month", "totals", `${T}rooms-turned.together`, pairs(["room", "period"])],
  ["together-a-day-and-its-month", "totals", `${T}rooms-turned.together`, pairs(["period", "month"])],
  ["together-a-procedure", "totals", `${T}rooms-turned.together`, pairs(["procedure", "month"])],
  ["together-twice", "totals", `${T}rooms-turned.together`, pairs(["room", "month"], ["month", "room"])],
  ["together-three", "reader", `${T}rooms-turned`, pairs(["room", "period", "month"])],
  ["together-one-with-itself", "reader", `${T}rooms-turned`, pairs(["month", "month"])],
  ["together-none", "reader", `${T}rooms-turned`, pairs()],

  ["total-reads-a-seat", "totals", `${T}rooms-turned`, turned("from != null")],
  ["total-reads-a-role", "totals", `${T}rooms-turned`, turned('role = "keeper"')],
  ["total-reads-whether-one-did-both", "totals", `${T}rooms-turned`, turned("samePerson = true")],
  ["total-reads-whether-all-signed", "totals", `${T}rooms-turned`, turned("urgent = false and not(allSigned)")],
  ["total-reads-a-seat-through-a-reference", "totals", `${T}rooms-turned`, (m) => {
    m.objects.room.fields.allSigned = { type: "bool" };
    delete m.objects.turn.fields.allSigned;
    turned("room.allSigned = true")(m);
  }],
  ["total-reads-somebodys-name", "totals", `${T}rooms-turned`, (m) => {
    m.objects.turn.fields.doerName = { type: "label" };
    turned('doerName = "Ali"')(m);
  }],
  ["total-reads-a-word-in-quotation-marks", true, null, turned('sort = "from the store to the room"')],
  ["total-of-what-waits-on-a-named-seat", "totals", `${T}rooms-turned`, (m) => void Object.assign(m.totals["rooms-turned"], { at: "given", time: "givenAt" })],
  ["total-of-what-is-offered-to-a-seat", "totals", `${T}rooms-turned`, (m) => {
    m.acts["turn.take"].who = ["keeper"];
    m.roles.keeper.acts.push("turn.take");
    m.views.turns = list("turn", ["title"], { offers: [{ act: "turn.take", to: "to" }] }, { acts: ["turn.take"] });
    m.totals["rooms-turned"].at = "given";
  }],
  ["total-of-a-line-worked-out-with-a-seat", "totals", `${T}lines`, line({ to: { type: "seat" } })],
  ["total-of-a-line-worked-out-with-a-role", "totals", `${T}lines`, line({ waitsOn: { type: "role" } })],
  ["total-of-a-line-worked-out-from-what-a-seat-holds", "totals", `${T}lines`, line({ turn: ref("turn") })],
  ["total-of-a-line-worked-out-from-a-bill", true, null, line({ bill: ref("bill"), preparedBy: { type: "seat" } })],
  ["total-of-a-state-another-kinds-signatures-begin-and-end", "totals", `${T}tasks`, task("in-review")],
  ["total-of-the-state-before-it", true, null, task("doing")],
  ["total-of-the-state-after-it", true, null, task("ready")],
  ["total-of-shifts", "totals", `${T}of-people`, people("night-shift")],
  ["total-of-hours", "totals", `${T}of-people`, people("hours")],
  ["total-of-what-a-seat-holds", "totals", `${T}of-people`, people("duty", { holder: { type: "seat" } })],
  ["total-of-duties", true, null, people("duty")],
  ["total-of-what-is-judged-about-a-person", "totals", `${T}of-people`, (m) => {
    people("duty")(m);
    m.acts["duty.judge"] = act("duty", { duty: ref("duty") }, "kept -> kept", ["lead"], { consequence: "about-a-person", helper: "no" });
    m.roles.lead.acts.push("duty.judge");
  }],
  ["total-by-a-guest", "totals", `${T}billed`, by("day-guest")],
  ["total-by-customers", "totals", `${T}billed`, by("customers")],
  ["total-by-a-client", "totals", `${T}billed`, by("client")],
  ["total-by-a-mandate", "totals", `${T}billed`, by("mandate")],
  ["total-by-a-shift", "totals", `${T}billed`, by("shift")],
  ["total-by-what-a-seat-holds", "totals", `${T}billed`, by("locker", { holder: { type: "seat" } })],
  ["total-by-what-a-seat-signed", true, null, by("site", { openedBy: { type: "seat" } })],

  ["look-up-also-on-not-a-reference", "rows", LOOK, also([{ by: "store", on: "title" }])],
  ["look-up-also-by-not-a-reference", "rows", LOOK, also([{ by: "quantity", on: "store" }])],
  ["look-up-also-of-two-kinds", "rows", LOOK, also([{ by: "store", on: "id" }])],
  ["look-up-also-the-first-again", "rows", LOOK, also([{ by: "item", on: "item" }])],
  ["look-up-also-none", "reader", LOOK, also([])],
  ["look-up-also-more", "reader", `${LOOK}.also[0]`, also([{ by: "store", on: "store", take: "quantity" }])],
  ["look-up-also-a-field-fewer-may-read", "readers", LOOK, (m) => void (m.objects["stock-level"].fields.store.readers = { holding: "room.define" })],

  ["usually-no-such-role", "refs", "roles.keeper.usually", (m) => void (m.roles.keeper.usually = ["cook"])],
  ["usually-itself", "refs", "roles.keeper.usually", (m) => void (m.roles.keeper.usually = ["keeper"])],
  ["usually-none", "reader", "roles.keeper", (m) => void (m.roles.keeper.usually = [])],
  ["usually-gives-nothing", "refs", "acts.room.define", (m) => void (m.acts["room.define"].who = ["lead", "keeper"])],

  ["cartridge-offer-on-its-own-kind", true, null, offered("turn.take", "cartridge")],
  ["cartridge-offer-by-an-act-on-another-kind", "offers", "views.turns.rows.offers[0]", offered("room.mark", "cartridge")],
  ["module-offer-by-an-act-on-another-kind", true, null, offered("room.mark", "module")],
  ["shape-host", true, null, (m) => {
    offered("turn.take", "cartridge")(m);
    m.acts["room.define"].does.checks = [{ input: "name", shape: "host", refuse: "NOT_YOURS", says: "a host's name" }];
  }],
  ["first-format-shape-host", "reader", "acts.room.define.does.checks[0]", firstWith((m) => void (m.acts["room.define"].does = { checks: [{ input: "name", shape: "host", refuse: "NOT_YOURS", says: "a host's name" }] }))],

  ["choice-brought-in", true, null, brought()],
  ["choice-brought-in-no-list", "reader", LISTING, listing((i) => void delete i.choose.list)],
  ["choice-brought-in-and-a-view", "reader", LISTING, listing((i) => void (i.choose.view = "turns"))],
  ["choice-brought-in-the-only-way", "reader", LISTING, listing((i) => void (i.choose.only = true))],
  ["choice-brought-in-beside-a-closed-choice", "lint-14", LISTING, listing((i) => void (i.oneOf = ["one", "two"]))],
  ["choice-brought-in-by-no-exchange", "lint-14", LISTING, listing((i) => void (i.choose.exchange = "days"))],
  ["choice-from-an-exchange-that-gives-out", "lint-14", LISTING, listing((_i, m) => void (m.exports = { "days-and-listings": { as: "csv", file: "rooms.csv", object: "room", fields: ["name"], rows: {}, columns: [{ column: "room", is: "name" }] } }))],
  ["choice-brought-in-with-no-shape", "lint-14", LISTING, listing((_i, m) => void delete m.acts["room.define"].does.checks)],
  ["choice-brought-in-with-a-shape-that-holds-no-id", "lint-14", LISTING, listing((_i, m) => void (m.acts["room.define"].does.checks[0].shape = "no-link"))],
  ["choice-brought-in-of-guests", "lint-14", LISTING, listing((i) => void (i.choose.list = "guests"))],
  ["choice-brought-in-of-bookings", "lint-14", LISTING, listing((i) => void (i.choose.list = "bookings"))],
  ["choice-brought-in-written-to-a-tenant", "lint-14", LISTING, listing((_i, m) => {
    m.objects.room.fields.tenant = { type: "label" };
    m.acts["room.define"].does.sets.tenant = { input: "listing" };
  })],
  ["choice-brought-in-whose-word-fills-a-field", "refs", "acts.room.define.inputs.name.fills", listing((_i, m) => void (m.acts["room.define"].inputs.name.fills = { from: "choice", input: "listing", field: "title" }))],
  ["first-format-choice-brought-in", "reader", LISTING, firstWith((m) => void (m.acts["room.define"].inputs.listing = { type: "label", choose: { exchange: "days-and-listings", list: "listings" } }))],
  ["measure", true, null, measured()],
  ["measure-below-nought-and-in-tenths-in-a-condition", true, null, measured((m) => void (m.views.over.rows.when = 'value.unit = "C" and value.value > -18.5'))],
  ["measure-read-past-its-two-members", "lint-14", "views.over.rows.when", measured((m) => void (m.views.over.rows.when = "value.degrees > 5"))],
  ["measure-with-its-units-listed", "reader", "acts.reading.take.inputs.value", measured((m) => void (m.acts["reading.take"].inputs.value.units = ["C"]))],
  ["measure-orders-rows", "rows", "views.over.rows.order", measured((m) => void (m.views.over.rows.order = ["value", "id"]))],
  ["measure-sent-as-a-quantity", "rows", "views.over.rows.compute.amount", measured((m) => {
    m.objects.reading.fields.amount = { type: "quantity" };
    m.views.over.fields.push("amount");
    m.views.over.rows.compute = { amount: "value" };
  })],
  ["measure-summed-by-a-total", "totals", `${T}warmth.sum`, measured((m) => void (m.totals.warmth = { counts: "reading", at: "taken", time: "readAt", by: ["month"], sum: { of: "value" } }))],
  ["measure-counted-and-not-summed", true, null, measured((m) => void (m.totals.warmth = { counts: "reading", at: "taken", time: "readAt", when: 'value.unit = "C" and value.value > 8', by: ["month"] }))],
  ["measure-summed-by-a-look-up", "rows", "views.over.rows.look.before", measured((m) => void (m.views.over.rows.look = { before: { in: ["reading"], by: "limit", on: "limit", take: "value", sum: true } }))],
  ["measure-of-a-seat-read-by-a-total", "totals", `${T}warmth`, measured((m) => {
    m.objects.reading.fields.seatWarmth = { type: "measure" };
    m.totals.warmth = { counts: "reading", at: "taken", time: "readAt", when: "seatWarmth.value > 38", by: ["month"] };
  })],
  ["first-format-measure-input", "reader", "acts.room.define.inputs.warmth", firstWith((m) => void (m.acts["room.define"].inputs.warmth = { type: "measure", optional: true }))],
  ["first-format-measure-field", "reader", "objects.room.fields.warmth", firstWith((m) => void (m.objects.room.fields.warmth = { type: "measure" }))],
  ["first-format-shape-foreign-uuid", "reader", "acts.room.define.does.checks[0]", firstWith((m) => void (m.acts["room.define"].does = { checks: [{ input: "name", shape: "foreign-uuid", refuse: "NOT_YOURS", says: "an id" }] }))],
];

function sortMembers(value) {
  if (Array.isArray(value)) return value.map(sortMembers);
  return isObject(value) ? Object.fromEntries(Object.keys(value).sort().map((n) => [n, sortMembers(value[n])])) : value;
}
function built(edit) {
  const manifest = clone(BASE);
  edit(manifest);
  const words = wordsOf(manifest);
  manifest.words = Object.fromEntries(LANGUAGES.map((l) => [l, hashOf(words[l])]));
  return { manifest, words };
}
const inForce = { classes: {}, confirmed: [] };
const cases = CASES.map(([name, verdict, at, edit]) => ({
  name,
  kind: "manifest",
  input: sortMembers({ ...built(edit), inForce, others: [] }),
  valid: verdict === true,
  faults: verdict === true ? [] : [verdict],
  ...(at === null ? {} : { at }),
}));
{
  const { manifest, words } = built(() => {});
  const signed = (name, envelope, valid, faults) => cases.push({ name, kind: "signed", input: sortMembers({ envelope, words, trusted: [PUBLISHER], inForce, others: [] }), valid, faults });
  const envelope = envelopeOf(manifest);
  signed("signed", envelope, true, []);
  // The bytes signed for one format do not pass for the other: the id is inside them.
  signed("signed-then-called-the-first-format", { ...envelope, payload: Buffer.from(Buffer.from(envelope.payload, "base64").toString("utf8").replace("module-manifest/3", "module-manifest/2"), "utf8").toString("base64") }, false, ["reader"]);
}
if (new Set(cases.map((c) => c.name)).size !== cases.length) throw new Error("a name is used twice");

const text = JSON.stringify({ format: "module-manifest/3", cases }) .replaceAll('{"name":', '\n{"name":') + "\n";
for (const secret of [seed.toString("hex"), seed.toString("base64"), seed.toString("base64url")]) if (text.includes(secret)) throw new Error("a private key would be written");
writeFileSync(new URL("./cases.json", import.meta.url), text);
console.log(`cases.json: ${cases.length} cases (${cases.filter((c) => c.valid).length} valid), ${Buffer.byteLength(text, "utf8")} bytes, SHA-256 ${sha256(Buffer.from(text, "utf8")).toString("hex")}`);
