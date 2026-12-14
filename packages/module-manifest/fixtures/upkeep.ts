// SAMPLE — upkeep, in a workshop's words (§3.4): a check that falls due, derived at read time. Not built.
import type { Manifest } from "../src/index.ts";
import { PLACEHOLDER_HASHES } from "./helpers.ts";

export const UPKEEP_SAMPLE: Manifest = {
  format: "module-manifest/2",
  id: "upkeep-sample",
  version: 1,
  kind: "module",
  publisher: "sample-publisher",
  requires: [],
  objects: {
    machine: {
      about: "thing",
      id: "mach",
      fields: {
        name: { type: "label" },
        dueBy: { type: "day" },
        lastCheckedAt: { type: "time" },
        lastCheckedBy: { type: "seat" },
      },
      states: ["kept", "due"],
      moves: ["-> kept", "kept -> due", "due -> kept"],
      term: "Kept while the workshop keeps the machine.",
      subject: "name",
    },
  },
  acts: {
    "machine.add": {
      version: 1,
      on: "machine",
      inputs: { machine: { type: "new-id", kind: "machine" }, name: { type: "label" }, dueBy: { type: "day", starts: 90 } },
      effect: "-> kept",
      consequence: "routine",
      boundary: "inside",
      who: ["keeper"],
      helper: "prepares",
      signs: ["actor"],
      rule: null,
      entry: "ledger-entry/2",
    },
    "machine.check": {
      version: 1,
      on: "machine",
      inputs: { machine: { type: "ref", kind: "machine", fills: { from: "row" } }, dueBy: { type: "day", starts: 90, optional: true }, note: { type: "text", optional: true } },
      effect: "due -> kept",
      consequence: "routine",
      boundary: "inside",
      who: ["keeper"],
      helper: "no",
      signs: ["actor"],
      rule: null,
      entry: "ledger-entry/2",
    },
  },
  roles: { keeper: { acts: ["machine.add", "machine.check"] } },
  views: {
    machines: {
      kind: "list",
      object: "machine",
      fields: ["name", "dueBy", "lastCheckedAt", "lastCheckedBy"],
      groupBy: "nothing",
      acts: ["machine.add", "machine.check"],
      params: [],
      readers: "every-seat",
      whenEmpty: ["machine.add"],
      rows: {
        order: ["dueBy", "id"],
        state: [
          { is: "due", when: "dueBy != null and dueBy <= asOf" },
          { is: "kept", when: "true" },
        ],
        offers: [{ act: "machine.check", when: 'state = "due"' }],
      },
      offer: ["machine.add"],
    },
  },
  totals: { "checks-done": { counts: "machine", at: "kept", time: "lastCheckedAt", by: ["period"] } },
  setup: {
    "first-machine": { act: "machine.add", done: { view: "machines", when: "count(rows) > 0" } },
  },
  words: PLACEHOLDER_HASHES,
};
