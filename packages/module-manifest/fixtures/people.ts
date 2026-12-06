// SAMPLE — people, as §3.4 limits them: a shift offered and accepted, never a score, a rank or a count. Not built.
import type { Manifest } from "../src/index.ts";
import { PLACEHOLDER_HASHES } from "./helpers.ts";

export const PEOPLE_SAMPLE: Manifest = {
  format: "module-manifest/2",
  id: "people-sample",
  version: 1,
  kind: "module",
  publisher: "sample-publisher",
  requires: [],
  objects: {
    shift: {
      about: "organisation",
      id: "shf",
      fields: {
        what: { type: "label" },
        onDay: { type: "day" },
        offeredAt: { type: "time" },
        offeredBy: { type: "seat" },
        acceptedAt: { type: "time" },
      },
      states: ["offered", "accepted"],
      moves: ["-> offered", "offered -> accepted"],
      term: "Kept for the season, then let go.",
      subject: "what",
      madeBy: { offered: ["shift.offer"], accepted: ["shift.offer", "shift.accept"] },
    },
  },
  acts: {
    "shift.offer": {
      version: 1,
      on: "shift",
      inputs: { shift: { type: "new-id", kind: "shift" }, what: { type: "label" }, onDay: { type: "day", starts: 7 } },
      effect: "-> offered",
      consequence: "prepare",
      boundary: "inside",
      who: ["steward"],
      helper: "prepares",
      signs: ["actor"],
      rule: null,
      entry: "ledger-entry/2",
    },
    "shift.accept": {
      version: 1,
      on: "shift",
      inputs: { shift: { type: "ref", kind: "shift", fills: { from: "row" } } },
      effect: "offered -> accepted",
      consequence: "routine",
      boundary: "inside",
      who: "named",
      helper: "no",
      signs: ["receiver"],
      rule: null,
      entry: "ledger-entry/2",
    },
  },
  roles: { steward: { acts: ["shift.offer"] } },
  views: {
    shifts: {
      kind: "list",
      object: "shift",
      fields: ["what", "onDay", "offeredAt", "offeredBy", "acceptedAt"],
      groupBy: "nothing",
      acts: ["shift.offer", "shift.accept"],
      params: [],
      readers: "every-seat",
      whenEmpty: ["shift.offer"],
      rows: { order: ["onDay", "id"] },
    },
  },
  totals: {},
  words: PLACEHOLDER_HASHES,
};
