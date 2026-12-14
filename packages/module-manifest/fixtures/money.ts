// SAMPLE — money, as §3.4 limits it: a period's statement, and a payment note set once. Never a balance, a payout, a
// split or a fee; nothing here holds or moves money. Not built.
import type { Manifest } from "../src/index.ts";
import { PLACEHOLDER_HASHES } from "./helpers.ts";

export const MONEY_SAMPLE: Manifest = {
  format: "module-manifest/2",
  id: "money-sample",
  version: 1,
  kind: "module",
  publisher: "sample-publisher",
  requires: [],
  objects: {
    books: {
      about: "organisation",
      fields: { paymentNote: { type: "label" } },
      states: ["set"],
      moves: ["-> set", "set -> set"],
      term: "Kept with the ledger.",
    },
    statement: {
      about: "organisation",
      id: "stm",
      fields: {
        period: { type: "label" },
        summary: { type: "text" },
        preparedAt: { type: "time" },
        preparedBy: { type: "seat" },
      },
      states: ["prepared"],
      moves: ["-> prepared"],
      term: "Kept with the ledger.",
      subject: "period",
    },
  },
  acts: {
    "note.set": {
      version: 1,
      on: "books",
      inputs: { note: { type: "label" } },
      effect: "-> set",
      consequence: "binds",
      boundary: "inside",
      who: ["bookkeeper"],
      helper: "no",
      signs: ["actor"],
      rule: null,
      entry: "ledger-entry/2",
    },
    "statement.make": {
      version: 1,
      on: "statement",
      inputs: { statement: { type: "new-id", kind: "statement" }, period: { type: "label" }, summary: { type: "text" } },
      effect: "-> prepared",
      consequence: "routine",
      boundary: "inside",
      who: ["bookkeeper"],
      helper: "does",
      signs: ["actor"],
      rule: null,
      entry: "ledger-entry/2",
    },
  },
  roles: { bookkeeper: { acts: ["note.set", "statement.make"] } },
  views: {
    books: { kind: "list", object: "books", fields: ["paymentNote"], groupBy: "nothing", acts: ["note.set"], params: [], readers: "every-seat", whenEmpty: ["note.set"], rows: {}, offer: ["note.set"] },
    statements: {
      kind: "list",
      object: "statement",
      fields: ["period", "summary", "preparedAt", "preparedBy"],
      groupBy: "nothing",
      acts: ["statement.make"],
      params: [],
      readers: "every-seat",
      rows: { order: ["preparedAt", "id"] },
      offer: ["statement.make"],
    },
  },
  totals: { "statements-made": { counts: "statement", at: "prepared", time: "preparedAt", by: ["period"] } },
  settings: {
    "payment-note": { topic: "connections", act: "note.set", view: "books" },
  },
  setup: {
    "payment-note-first": { act: "note.set", done: { view: "books", when: "count(rows) > 0" } },
    "first-statement": { act: "statement.make", done: { view: "statements", when: "count(rows) > 0" }, after: "payment-note-first" },
  },
  words: PLACEHOLDER_HASHES,
};
