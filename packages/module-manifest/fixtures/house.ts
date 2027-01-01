// SAMPLE — a small house in `module-manifest/3` (OS-M1 (2/2)): rooms, what is used from a store, what is billed, and each
// of the things the second format adds, once. Not built. It is the manifest the house of two seats is tried on.
import type { Manifest } from "../src/index.ts";
import { PLACEHOLDER_HASHES } from "./helpers.ts";

const signed = { boundary: "inside", helper: "prepares", signs: ["actor"], rule: null, entry: "ledger-entry/2", version: 1 } as const;

export const HOUSE_SAMPLE: Manifest = {
  format: "module-manifest/3",
  id: "house-sample",
  version: 1,
  kind: "module",
  publisher: "sample-publisher",
  requires: [],
  objects: {
    seat: { about: "seat", fields: { role: { type: "role" }, name: { type: "label" } }, states: ["taken"], moves: ["-> taken"], term: "Kept.", subject: "name" },
    room: { about: "place", id: "rom", fields: { name: { type: "label" } }, states: ["in-use"], moves: ["-> in-use"], term: "Kept.", subject: "name" },
    "stock-item": { about: "thing", id: "itm", fields: { name: { type: "label" } }, states: ["defined"], moves: ["-> defined"], term: "Kept.", subject: "name" },
    store: { about: "place", id: "sto", fields: { name: { type: "label" } }, states: ["open"], moves: ["-> open"], term: "Kept.", subject: "name" },
    "stock-level": { about: "thing", fields: { item: { type: "ref", kind: "stock-item" }, store: { type: "ref", kind: "store" }, quantity: { type: "quantity" } }, states: ["on-hand"], moves: ["-> on-hand"], term: "Worked out each time." },
    "reorder-rule": {
      about: "organisation",
      id: "rru",
      fields: { title: { type: "label" }, item: { type: "ref", kind: "stock-item" }, store: { type: "ref", kind: "store" }, level: { type: "quantity" } },
      states: ["in-force"],
      moves: ["-> in-force"],
      term: "Kept.",
      subject: "title",
    },
    used: {
      about: "thing",
      id: "use",
      fields: { title: { type: "label" }, item: { type: "ref", kind: "stock-item" }, room: { type: "ref", kind: "room" }, amount: { type: "quantity" }, usedAt: { type: "time" }, usedBy: { type: "seat" } },
      states: ["used"],
      moves: ["-> used"],
      term: "Kept.",
      subject: "title",
    },
    bill: {
      about: "organisation",
      id: "bil",
      fields: { reference: { type: "label" }, room: { type: "ref", kind: "room" }, amount: { type: "label" }, currency: { type: "label" }, preparedAt: { type: "time" }, preparedBy: { type: "seat" } },
      states: ["prepared"],
      moves: ["-> prepared"],
      term: "Kept.",
      subject: "reference",
    },
    turn: {
      about: "thing",
      id: "trn",
      fields: {
        title: { type: "label" },
        room: { type: "ref", kind: "room" },
        kindOf: { type: "label" },
        from: { type: "seat" },
        to: { type: "seat" },
        samePerson: { type: "bool" },
        allSigned: { type: "bool" },
        urgent: { type: "bool" },
        role: { type: "role" },
        givenAt: { type: "time" },
        takenAt: { type: "time" },
      },
      states: ["given", "done"],
      moves: ["-> given", "given -> done"],
      term: "Kept.",
      subject: "title",
    },
  },
  acts: {
    "room.define": { ...signed, on: "room", inputs: { room: { type: "new-id", kind: "room" }, name: { type: "label" } }, effect: "-> in-use", consequence: "routine", who: ["lead"] },
    "turn.give": { ...signed, on: "turn", inputs: { turn: { type: "new-id", kind: "turn" }, room: { type: "ref", kind: "room" }, to: { type: "seat" } }, effect: "-> given", consequence: "routine", who: ["keeper"] },
    "turn.take": { ...signed, on: "turn", inputs: { turn: { type: "ref", kind: "turn" } }, effect: "given -> done", consequence: "routine", who: "named", helper: "no" },
  },
  roles: { lead: { acts: ["room.define"] }, keeper: { acts: ["turn.give"], usually: ["lead"] } },
  views: {
    low: {
      kind: "list",
      object: "reorder-rule",
      fields: ["title", "item", "store", "level"],
      groupBy: "nothing",
      acts: [],
      params: [],
      readers: "every-seat",
      // What is down to its level: the count of that item at that store, and no other store's.
      rows: { look: { held: { in: ["stock-level"], by: "item", on: "item", also: [{ by: "store", on: "store" }], take: "quantity" } }, when: "held != null and held.value <= level.value", order: ["title", "id"] },
    },
  },
  totals: {
    "parts-used": { counts: "used", at: "used", time: "usedAt", keys: { "stock-item": "item" }, by: ["stock-item", "room", "month"], sum: { of: "amount" }, together: [["stock-item", "month"], ["room", "month"]] },
    billed: { counts: "bill", at: "prepared", time: "preparedAt", by: ["month"], sum: { of: "amount", in: "currency" } },
    "rooms-turned": { counts: "turn", at: "done", time: "takenAt", when: "urgent = false", by: ["room", "period", "month"], together: [["room", "month"]] },
  },
  words: PLACEHOLDER_HASHES,
};
