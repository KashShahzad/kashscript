/**
 * Every lint as code, each with a planted violation that must fail it (OS-4; OS-11 adds the floor, the frame, the
 * subject, the state-word check, the confirm sentences, the conditions, and settings); then the format's own checks,
 * the strict reader, and a manifest signed by its publisher under a trusted list (R3).
 */
import { describe, expect, test } from "bun:test";

import { deriveDid, generateKeyPair } from "@kashscript/identity-core";

import { checkSignedManifest, evaluateCondition, type Language, lintManifest, type Manifest, NONE_IN_FORCE, readManifest, rowsAsFeel, signManifest, type Words, wordKeysOf, confirmSlotsOf, wordsDocsOf, wordsHashesOf } from "../src/index.ts";

/** A small module: places, work and its steps, the stop; every word it needs, synthesised in all three languages. */
function fixture(): any {
  const m: any = {
    format: "module-manifest/2",
    id: "fixture",
    version: 1,
    kind: "module",
    publisher: "fixture-publisher",
    requires: [],
    objects: {
      place: { about: "place", id: "place", fields: { name: { type: "label" } }, states: ["defined"], moves: ["-> defined"], term: "kept", subject: "name" },
      work: {
        about: "work",
        id: "work",
        fields: { title: { type: "label" }, place: { type: "ref", kind: "place" }, due: { type: "day" }, steps: { type: "rows", kind: "step" } },
        states: ["open", "stopped", "done"],
        moves: ["-> open", "open -> stopped", "stopped -> open", "open -> done"],
        term: "kept",
        subject: "title",
      },
      step: { about: "work", fields: { text: { type: "text" }, doneBy: { type: "seat" } }, states: ["ready", "done"], moves: ["-> ready", "ready -> done"], term: "kept", subject: "text" },
      seat: { about: "seat", fields: { role: { type: "role" }, name: { type: "label" } }, states: ["taken"], moves: ["-> taken"], term: "kept", subject: "name" },
    },
    acts: {
      "place.define": { version: 1, on: "place", inputs: { place: { type: "new-id", kind: "place" }, name: { type: "label" } }, effect: "-> defined", consequence: "routine", boundary: "inside", who: ["lead"], helper: "prepares", signs: ["actor"], rule: null, entry: "ledger-entry/2" },
      "work.open": { version: 1, on: "work", inputs: { work: { type: "new-id", kind: "work" } }, effect: "-> open", consequence: "routine", boundary: "inside", who: ["lead"], helper: "does", signs: ["actor"], rule: "procedure", entry: "ledger-entry/2" },
      "step.do": { version: 1, on: "step", inputs: { work: { type: "ref", kind: "work" }, step: { type: "step" } }, effect: "ready -> done", consequence: "routine", boundary: "inside", who: ["lead"], helper: "does", signs: ["actor"], rule: "procedure", entry: "ledger-entry/2" },
      stop: { version: 1, on: "work", inputs: { work: { type: "ref", kind: "work" } }, effect: "open -> stopped", consequence: "routine", boundary: "inside", who: "anyone", helper: "does", signs: ["actor"], rule: "procedure", entry: "ledger-entry/2" },
      "rule.publish": { version: 1, on: "place", inputs: {}, effect: "-> defined", consequence: "binds", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: null, entry: "ledger-entry/2" },
    },
    roles: { lead: { acts: ["place.define", "work.open", "step.do", "rule.publish"] } },
    views: {
      work: { kind: "list", object: "work", fields: ["title", "place"], groupBy: "nothing", acts: ["work.open", "stop"], params: [], readers: "every-seat" },
      "work.detail": { kind: "detail", object: "work", fields: ["title", "steps"], groupBy: "nothing", acts: ["step.do", "stop"], params: ["work"], readers: "every-seat" },
    },
    totals: { "work-opened": { counts: "work", at: "open", by: ["place", "period"] } },
    words: { en: "0".repeat(64), ur: "1".repeat(64), "ur-Latn": "2".repeat(64) },
  };
  return m;
}

/** The fixture's words, synthesised fresh from the (possibly edited) manifest, then edited themselves. */
function tableFor(m: any, editWords?: (t: Record<string, Record<Language, string>>) => void): Words {
  const t: Record<string, Record<Language, string>> = {};
  for (const k of wordKeysOf(m as Manifest, [], NONE_IN_FORCE)) {
    const base = k.endsWith(".confirm") ? `${k.slice(4, -8)}: ${confirmSlotsOf(m as Manifest, k.slice(4, -8)).map((s) => `{${s}}`).join(" ")}` : k;
    t[k] = { en: `${base} (en)`, ur: `${base} (ur)`, "ur-Latn": `${base} (ur-Latn)` };
  }
  editWords?.(t);
  return t;
}

const lints = (m: unknown, editWords?: (t: Record<string, Record<Language, string>>) => void): string[] => lintManifest(m as Manifest, { words: tableFor(m, editWords), inForce: NONE_IN_FORCE });
const plant = (edit: (m: any) => void, editWords?: (t: Record<string, Record<Language, string>>) => void): string[] => {
  const m = fixture();
  edit(m);
  return lints(m, editWords);
};

describe("the fixture itself reads and lints clean (so each failure below is the planted one)", () => {
  test("it reads, and breaks no lint", () => {
    const read = readManifest(fixture());
    expect(read.ok ? [] : read.problems).toEqual([]);
    expect(lints(fixture())).toEqual([]);
  });
});

describe("lint 1 — no object is about a person, and a seat's fields are a closed list", () => {
  test("an object about a person", () => expect(plant((m) => (m.objects.place.about = "person"))).not.toEqual([]));
  test("anything on a seat beyond its role, name, mandate and end", () => expect(plant((m) => (m.objects.seat.fields.email = { type: "label" }))).not.toEqual([]));
  test("another object kept about a seat", () => expect(plant((m) => (m.objects.notes = { about: "seat", fields: {}, states: ["kept"], moves: ["-> kept"], term: "kept" }))).not.toEqual([]));
});

describe("lint 2 — no score, rank, rating, percentage, speed or count of errors", () => {
  test("a score field", () => expect(plant((m) => (m.objects.step.fields.score = { type: "label" }))).not.toEqual([]));
  test("an error count", () => expect(plant((m) => (m.objects.work.fields.errorCount = { type: "label" }))).not.toEqual([]));
  test("a speed", () => expect(plant((m) => (m.objects.step.fields.speed = { type: "label" }))).not.toEqual([]));
  test("a rank, as an act", () => expect(plant((m) => (m.acts["rank.update"] = { ...m.acts["place.define"] }))).not.toEqual([]));
  test("a conformance rate, as a total", () => expect(plant((m) => (m.totals["conformance-rate"] = { counts: "work", at: "done", by: ["period"] }))).not.toEqual([]));
  test("a score, as a setting", () => expect(plant((m) => (m.settings = { "team-score": { topic: "your-business", act: "place.define", view: "work" } }))).not.toEqual([]));
});

describe("lint 3 — no position, and nothing grouped by a seat", () => {
  test("a position field", () => expect(plant((m) => (m.objects.step.fields.lat = { type: "label" }))).not.toEqual([]));
  test("a location input", () => expect(plant((m) => (m.acts["step.do"].inputs.location = { type: "label" }))).not.toEqual([]));
  test("a view grouped by a seat", () => expect(plant((m) => (m.views.work.groupBy = "seat"))).not.toEqual([]));
  test("a view asked for by a seat", () => expect(plant((m) => (m.views.work.params = ["seat"]))).not.toEqual([]));
  test("a total grouped by a person", () => expect(plant((m) => (m.totals["work-opened"].by = ["person"]))).not.toEqual([]));
});

describe("lint 4 — no helper does an act that binds; none touches one about a person (read with §4.1, §4.5 at OS-6)", () => {
  test("a helper doing a binding act", () => expect(plant((m) => (m.acts["rule.publish"].helper = "does"))).not.toEqual([]));
  test("a helper preparing a judgement about a person", () => expect(plant((m) => Object.assign(m.acts["step.do"], { consequence: "about-a-person", helper: "prepares" }))).not.toEqual([]));
  test("a helper doing a judgement about a person", () => expect(plant((m) => Object.assign(m.acts["step.do"], { consequence: "about-a-person", helper: "does" }))).not.toEqual([]));
  test("a helper laying out a binding act's exact bytes for a person to sign is the plan's own design, and passes", () => expect(plant((m) => (m.acts["rule.publish"].helper = "prepares"))).toEqual([]));
});

describe("lint 5 — no balance, payout, split or fee", () => {
  test("a balance", () => expect(plant((m) => (m.objects.work.fields.balance = { type: "label" }))).not.toEqual([]));
  test("a fee, as an input", () => expect(plant((m) => (m.acts["work.open"].inputs.fee = { type: "label" }))).not.toEqual([]));
});

describe("lint 6 — every act under a rule names its rule", () => {
  test("an act on work under no rule", () => expect(plant((m) => (m.acts["step.do"].rule = null))).not.toEqual([]));
});

describe("lint 7 — a stop is offered wherever work is", () => {
  test("a view of work without the stop", () => expect(plant((m) => (m.views.work.acts = ["work.open"]))).not.toEqual([]));
  test("work shown, and no stop declared", () =>
    expect(
      plant((m) => {
        delete m.acts.stop;
        for (const v of Object.values(m.views) as any[]) v.acts = v.acts.filter((a: string) => a !== "stop");
      }),
    ).not.toEqual([]));
});

describe("lint 8 — every name says what a thing does, never who powers it", () => {
  test("a word naming a product", () => expect(plant(() => {}, (t) => (t["view.work"]!.en = "Oreoasis work"))).not.toEqual([]));
  test("an act named for a model's maker", () => expect(plant((m) => (m.acts["claude.ask"] = { ...m.acts["place.define"] }))).not.toEqual([]));
  test("F5: product, score, and personal words in term, oneOf, exchanges, devices, entry/joint/receipt, and compute", () => {
    expect(plant((m) => (m.objects.place.term = "Kept by Oreoasis."))).not.toEqual([]);
    expect(plant((m) => (m.acts["place.define"].inputs.name = { type: "label", oneOf: ["a", "claude"] }))).not.toEqual([]);
    expect(plant((m) => (m.acts["place.define"].inputs.name = { type: "label", oneOf: ["a", "score"] }))).not.toEqual([]);
    expect(plant((m) => (m.acts["place.define"].inputs.name = { type: "label", oneOf: ["a", "phone"] }))).not.toEqual([]);
    expect(plant((m) => (m.exchanges = ["duedale-sync"]))).not.toEqual([]);
    expect(plant((m) => (m.exchanges = ["rank-export"]))).not.toEqual([]);
    expect(plant((m) => (m.devices = ["gps-tracker"]))).not.toEqual([]);
    expect(plant((m) => (m.devices = ["email-reader"]))).not.toEqual([]);
    expect(plant((m) => (m.acts["place.define"].entry = "oreoasis-entry/1"))).not.toEqual([]);
    expect(plant((m) => (m.acts["place.define"].joint = "duedale_draft"))).not.toEqual([]);
    expect(plant((m) => Object.assign(m.acts["place.define"], { consequence: "binds", boundary: { receipt: "indusland.booking/1", side: "issuer" } }))).not.toEqual([]);
    expect(plant((m) => (m.views.work.rows = { compute: { title: '"Powered by Oreoasis"' } }))).not.toEqual([]);
    expect(
      plant((m) => {
        m.views["work.detail"].rows = { nest: { steps: { kind: "step", compute: { text: '"Made with Claude"' } } } };
      }),
    ).not.toEqual([]);
  });
});

describe("lint 9 — no act declares a consequence below its floor (R3)", () => {
  test("granting a mandate, declared routine", () =>
    expect(
      plant((m) => {
        m.acts["grant.toy"] = { version: 1, on: "place", inputs: { mandate: { type: "mandate" } }, effect: "-> defined", consequence: "routine", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: null, entry: "ledger-entry/2", frame: true };
        m.roles.lead.acts.push("grant.toy");
      }),
    ).not.toEqual([]));
  test("a judgement's class, declared routine", () =>
    expect(
      plant((m) => {
        m.acts["judge.toy"] = { version: 1, on: "step", inputs: { step: { type: "step" }, class: { type: "class" } }, effect: "ready -> done", consequence: "routine", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: "procedure", entry: "ledger-entry/2" };
        m.roles.lead.acts.push("judge.toy");
      }),
    ).not.toEqual([]));
  test("a receipt's boundary, declared prepare", () => expect(plant((m) => Object.assign(m.acts["work.open"], { boundary: { receipt: "job.done/1", side: "issuer" }, consequence: "prepare" }))).not.toEqual([]));
});

describe("lint 10 — the frame's own stay the frame's (R5)", () => {
  test("a view over seats, not declared frame", () => expect(plant((m) => (m.views.seats = { kind: "list", object: "seat", fields: ["role", "name"], groupBy: "nothing", acts: [], params: [], readers: "every-seat" }))).not.toEqual([]));
  test("an act that opens authority, not declared frame", () =>
    expect(
      plant((m) => {
        m.acts["invite.toy"] = { version: 1, on: "place", inputs: { invitation: { type: "invitation" } }, effect: "-> defined", consequence: "prepare", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: null, entry: "ledger-entry/2" };
        m.roles.lead.acts.push("invite.toy");
      }),
    ).not.toEqual([]));
  test("a frame act offered on an ordinary view", () =>
    expect(
      plant((m) => {
        m.acts["invite.toy"] = { version: 1, on: "place", inputs: { invitation: { type: "invitation" } }, effect: "-> defined", consequence: "prepare", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: null, entry: "ledger-entry/2", frame: true };
        m.roles.lead.acts.push("invite.toy");
        m.views.work.acts = [...m.views.work.acts, "invite.toy"];
      }),
    ).not.toEqual([]));
});

describe("lint 11 — a seat is shown only beside its row's subject (R6)", () => {
  test("an object showing a seat, with no subject", () => expect(plant((m) => delete m.objects.step.subject)).not.toEqual([]));
  test("a view showing a seat without the row's subject", () => expect(plant((m) => (m.views.steps = { kind: "list", object: "step", fields: ["doneBy"], groupBy: "nothing", acts: [], params: [], readers: "every-seat" }))).not.toEqual([]));
});

describe("lint 12 — no heading's word is a state's word, in any language (R7)", () => {
  test("a field whose word reads as a state", () => expect(plant(() => {}, (t) => (t["field.place"]!.en = t["state.work.done"]!.en))).not.toEqual([]));
  test("in Urdu alone too", () => expect(plant(() => {}, (t) => (t["object.work"]!.ur = t["state.step.ready"]!.ur))).not.toEqual([]));
});

describe("lint 13 — every confirmed act says its sentence, covering what it records (R8)", () => {
  test("a second signature's act with no sentence", () =>
    expect(plant((m) => (m.objects.work.madeBy = { done: ["work.open", "step.do"] }), (t) => delete t["act.step.do.confirm"])).not.toEqual([]));
  test("a sentence that leaves a recorded input out", () =>
    expect(
      plant(
        (m) => (m.acts["rule.publish"].inputs.note = { type: "text" }),
        (t) => (t["act.rule.publish.confirm"] = { en: "Publish.", ur: "x", "ur-Latn": "x" }),
      ),
    ).not.toEqual([]));
});

describe("lint 14 — conditions: the FEEL subset, never over who somebody is", () => {
  test("a condition that does not parse", () => expect(plant((m) => (m.views.work.rows = { when: "title != (" }))).not.toEqual([]));
  test("a condition reading a seat", () => expect(plant((m) => {
    m.views.steps = { kind: "list", object: "step", fields: ["text", "doneBy"], groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows: { when: "doneBy != null" } };
  })).not.toEqual([]));
  test("a computed field the object does not have", () => expect(plant((m) => (m.views.work.rows = { compute: { missing: '"x"' } }))).not.toEqual([]));
  test("rows ordered by a seat", () => expect(plant((m) => {
    m.views.steps = { kind: "list", object: "step", fields: ["text", "doneBy"], groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows: { order: ["doneBy"] } };
  })).not.toEqual([]));
  test("a derived state the object does not have", () => expect(plant((m) => (m.views.work.rows = { state: [{ is: "perfect", when: "true" }] }))).not.toEqual([]));
  test("a nest over the wrong kind", () => expect(plant((m) => (m.views["work.detail"].rows = { nest: { steps: { kind: "place" } } }))).not.toEqual([]));
  test("a sound declaration passes: filter, order, a derived state and a nest", () =>
    expect(
      plant((m) => {
        m.views.work.rows = { when: "due = null or due > asOf", order: ["due", "id"], nest: { steps: { kind: "step", when: "text != null" } } };
      }),
    ).toEqual([]));
  test("a choice narrowed by who somebody is", () =>
    expect(plant((m) => (m.acts["step.do"].inputs.work.choose = { view: "work.detail", at: "steps", when: "doneBy != null" }))).not.toEqual([]));
  test("a choice from a view that does not exist", () => expect(plant((m) => (m.acts["work.open"].inputs.work.choose = { view: "nowhere" }))).not.toEqual([]));
  test("F6: conditions over objects.seat cannot filter by name, key, or id, while count(rows) and state/role still pass", () => {
    const withSeats = (m: any, extra?: (m: any) => void) => {
      m.objects.seat.fields.key = { type: "label" };
      m.views.seats = { kind: "list", object: "seat", frame: true, fields: ["role", "name", "key"], groupBy: "nothing", acts: [], params: [], readers: "every-seat" };
      extra?.(m);
    };
    expect(plant((m) => withSeats(m, (x) => (x.views.seats.rows = { when: 'name = "Alice"' })))).not.toEqual([]);
    expect(plant((m) => withSeats(m, (x) => (x.views.seats.rows = { when: 'key = "did:kash:abc"' })))).not.toEqual([]);
    expect(plant((m) => withSeats(m, (x) => (x.views.seats.rows = { when: 'id = "seat_1"' })))).not.toEqual([]);
    expect(plant((m) => withSeats(m, (x) => (x.acts["place.define"].inputs.name.choose = { view: "seats", when: 'name = "Alice"' })))).not.toEqual([]);
    expect(plant((m) => withSeats(m, (x) => (x.setup = { s1: { view: "seats", done: { view: "seats", when: 'some r in rows satisfies r.name = "Alice"' } } })))).not.toEqual([]);
    expect(plant((m) => withSeats(m, (x) => (x.setup = { s1: { view: "seats", done: { view: "seats", when: 'some r in rows satisfies r.key = "did:kash:abc"' } } })))).not.toEqual([]);
    // Counting seats and checking role/state remain allowed.
    expect(plant((m) => withSeats(m, (x) => {
      x.views.seats.rows = { when: 'state = "taken" and role = "lead"' };
      x.setup = { s1: { view: "seats", done: { view: "seats", when: "count(rows) >= 2" } } };
    }))).toEqual([]);
    // Runtime defense-in-depth: rowsAsFeel strips id, name, and key on seat rows.
    const f = fixture();
    f.objects.seat.fields.key = { type: "label" };
    const feelRows = rowsAsFeel([{ id: "seat_1", state: "taken", fields: { role: "lead", name: "Alice", key: "did:kash:abc" } }], f.objects.seat);
    expect(evaluateCondition('some r in rows satisfies r.name = "Alice"', { rows: feelRows })).not.toBe(true);
    expect(evaluateCondition('some r in rows satisfies r.key = "did:kash:abc"', { rows: feelRows })).not.toBe(true);
    expect(evaluateCondition('some r in rows satisfies r.id = "seat_1"', { rows: feelRows })).not.toBe(true);
    expect(evaluateCondition("count(rows) >= 1", { rows: feelRows })).toBe(true);
  });
});

describe("lint 15 — settings and set-up", () => {
  test("a setting changed by no declared act", () => expect(plant((m) => (m.settings = { opening: { topic: "your-business", act: "nothing.here", view: "work" } }))).not.toEqual([]));
  test("a set-up step done by a measure that cannot be read", () => expect(plant((m) => (m.setup = { first: { act: "place.define", done: { view: "work", when: "percent(" } } }))).not.toEqual([]));
  test("a step after itself", () => expect(plant((m) => (m.setup = { first: { act: "place.define", done: { view: "work", when: "count(rows) > 0" }, after: "first" } }))).not.toEqual([]));
  test("a sound setting and set-up pass", () =>
    expect(plant((m) => {
      m.settings = { opening: { topic: "your-business", act: "place.define", view: "work" } };
      m.setup = { first: { act: "place.define", done: { view: "work", when: "count(rows) > 0" } } };
    })).toEqual([]));
});

describe("what a fresh review found, planted", () => {
  test("renamed scores, positions and money are still refused", () => {
    for (const name of ["totalDeviations", "numErrors", "accuracy", "completionRate", "geohash", "payOut", "escrowed", "efficiency", "grade"]) {
      const m = fixture();
      m.objects.work.fields[name] = { type: "label" };
      expect(`${name}: ${lints(m).length > 0}`).toBe(`${name}: true`);
    }
  });
  test("a view asked for by a seat under another name", () => expect(plant((m) => (m.views["work.detail"].params = ["doneBy"]))).not.toEqual([]));
  test("an act that asks for a receipt, declared routine", () => expect(plant((m) => (m.acts["work.open"].boundary = { receipt: "job.done/1", side: "issuer" }))).not.toEqual([]));
  test("an act on a place that names a step, under no rule", () => expect(plant((m) => (m.acts["place.define"].inputs.step = { type: "step" }))).not.toEqual([]));
  test("a view that nests work without the stop", () =>
    expect(
      plant((m) => {
        m.objects.place.fields.work = { type: "rows", kind: "work" };
        m.views.places = { kind: "list", object: "place", fields: ["name", "work"], groupBy: "nothing", acts: ["place.define"], params: [], readers: "every-seat" };
      }),
    ).not.toEqual([]));
  test("a phone kept on the organisation, or a father's name", () => {
    expect(plant((m) => (m.objects.place.fields.phone = { type: "label" }))).not.toEqual([]);
    expect(plant((m) => (m.objects.place.fields.telephone = { type: "label" }))).not.toEqual([]);
    expect(plant((m) => (m.objects.place.fields.fatherName = { type: "label" }))).not.toEqual([]);
  });
  test("work listed with no state for the Stop", () =>
    expect(
      plant((m) => {
        m.objects.job = { about: "work", id: "job", fields: { title: { type: "label" } }, states: ["open", "done"], moves: ["-> open", "open -> done"], term: "kept" };
        m.views.jobs = { kind: "list", object: "job", fields: ["title"], groupBy: "nothing", acts: ["stop"], params: [], readers: "every-seat" };
      }),
    ).not.toEqual([]));
  test("more renames: time taken, a cut, a held amount, a plus code", () => {
    for (const name of ["minutesTaken", "platformCut", "heldAmount", "serviceCharge", "tardiness", "plusCode"]) {
      const m = fixture();
      m.objects.work.fields[name] = { type: "label" };
      expect(`${name}: ${lints(m).length > 0}`).toBe(`${name}: true`);
    }
  });
  test("a manifest named for who powers it, or a word asking a model by name", () => {
    expect(plant((m) => (m.id = "hudhud-helpers"))).not.toEqual([]);
    expect(plant(() => {}, (t) => (t["act.stop"]!.en = "Ask GPT"))).not.toEqual([]);
  });
});

describe("the format's own checks", () => {
  test("a word not written", () => expect(plant(() => {}, (t) => delete t["act.stop"])).not.toEqual([]));
  test("an act on an object that does not exist", () => expect(plant((m) => (m.acts["step.do"].on = "nothing"))).not.toEqual([]));
  test("an effect naming a state the object does not have", () => expect(plant((m) => (m.acts["step.do"].effect = "ready -> perfect"))).not.toEqual([]));
  test("who names a role that does not hold the act", () => expect(plant((m) => (m.roles.lead.acts = m.roles.lead.acts.filter((a: string) => a !== "step.do")))).not.toEqual([]));
  test("a view showing a field its object does not have", () => expect(plant((m) => m.views.work.fields.push("doneCount"))).not.toEqual([]));
  test("a total counting deviations, or stops", () => {
    expect(plant((m) => (m.objects.deviation = { about: "work", fields: {}, states: ["recorded"], moves: ["-> recorded"], term: "kept" }) && (m.totals.mix = { counts: "deviation", at: "recorded", by: ["period"] }))).not.toEqual([]);
    expect(plant((m) => (m.totals.halts = { counts: "work", at: "stopped", by: ["period"] }))).not.toEqual([]);
  });
  test("two kinds of object sharing an id prefix", () => expect(plant((m) => (m.objects.step.id = "work"))).not.toEqual([]));
  test("madeBy naming an act of another object, or a state the object lacks", () => {
    expect(plant((m) => (m.objects.work.madeBy = { done: ["place.define"] }))).not.toEqual([]);
    expect(plant((m) => (m.objects.work.madeBy = { perfect: ["work.open"] }))).not.toEqual([]);
  });
  test("over naming a state the object lacks", () => expect(plant((m) => (m.objects.work.over = ["perfect"]))).not.toEqual([]));
  test("opens pointing nowhere, or past the target's params", () => {
    expect(plant((m) => (m.views.work.opens = { view: "nowhere", with: "work" }))).not.toEqual([]);
    expect(plant((m) => (m.views.work.opens = { view: "work.detail", with: "place" }))).not.toEqual([]);
  });
  test("whenEmpty offering an act the view does not", () => expect(plant((m) => (m.views.work.whenEmpty = ["step.do"]))).not.toEqual([]));
  test("exchanges the manifest does not declare", () => expect(plant((m) => (m.views.work.exchanges = ["csv-of-everything"]))).not.toEqual([]));
  test("ruleFrom naming an input that carries no rule", () => expect(plant((m) => (m.acts["work.open"].ruleFrom = "work"))).not.toEqual([]));
  test("exactlyOne over inputs that are not optional", () => expect(plant((m) => (m.acts["step.do"].exactlyOne = ["work", "step"]))).not.toEqual([]));
  test("samePerson on an act that names no seat", () => expect(plant((m) => (m.acts["work.open"].samePerson = true))).not.toEqual([]));
  test("rows ordered by a quantity", () =>
    expect(
      plant((m) => {
        m.objects.work.fields.amount = { type: "quantity" };
        m.views.work.rows = { order: ["amount"] };
      }),
    ).not.toEqual([]));
});

describe("the reader is strict", () => {
  test("a key the format does not name is refused, at any level", () => {
    expect(readManifest({ ...fixture(), extra: 1 }).ok).toBe(false);
    const m = fixture();
    m.acts.stop.priority = "high";
    expect(readManifest(m).ok).toBe(false);
    const n = fixture();
    n.words = { en: "0".repeat(64), ur: "1".repeat(64) };
    expect(readManifest(n).ok).toBe(false);
  });
  test("a queue view without its slots", () => {
    const m = fixture();
    m.views.queue = { kind: "queue", object: "work", fields: ["title"], groupBy: "nothing", acts: ["stop"], params: [], readers: "every-seat" };
    expect(readManifest(m).ok).toBe(false);
    m.views.queue.slots = { what: "title" };
    expect(readManifest(m).ok).toBe(true);
  });
  test("starts on a label, next off a version, a one-of of one", () => {
    const m = fixture();
    m.acts["place.define"].inputs.name.starts = 7;
    expect(readManifest(m).ok).toBe(false);
    const n = fixture();
    n.acts["place.define"].inputs.name.fills = { from: "row", next: true };
    expect(readManifest(n).ok).toBe(false);
    const o = fixture();
    o.acts["place.define"].inputs.name.oneOf = ["only"];
    expect(readManifest(o).ok).toBe(false);
  });
  test("a setting under a topic of a part's own", () => {
    const m = fixture();
    m.settings = { opening: { topic: "billing", act: "place.define", view: "work" } };
    expect(readManifest(m).ok).toBe(false);
  });
});

describe("a manifest from outside is signed by a publisher this release trusts (R3)", () => {
  async function signable(did: string) {
    const m = fixture();
    m.publisher = did;
    const table = tableFor(m);
    const docs = wordsDocsOf(table);
    m.words = await wordsHashesOf(docs);
    return { manifest: m as Manifest, docs };
  }
  test("signed by the key its publisher names, on the trusted list: it checks; altered, another key, or off the list: refused", async () => {
    const key = await generateKeyPair();
    const did = deriveDid(key.publicKey);
    const { manifest: m, docs } = await signable(did);
    const env = await signManifest(m, { keyid: did, privateKey: key.privateKey, publicKey: key.publicKey });
    expect((await checkSignedManifest(env, { words: docs, trusted: [did], inForce: NONE_IN_FORCE })).ok).toBe(true);
    const altered = { ...env, payload: btoa(new TextDecoder().decode(Uint8Array.from(atob(env.payload), (c) => c.charCodeAt(0))).replace('"fixture"', '"fixturf"')) };
    expect((await checkSignedManifest(altered, { words: docs, trusted: [did], inForce: NONE_IN_FORCE })).ok).toBe(false);
    const other = await generateKeyPair();
    const otherDid = deriveDid(other.publicKey);
    await expect(signManifest(m, { keyid: otherDid, privateKey: other.privateKey, publicKey: other.publicKey })).rejects.toThrow(/publisher names/);
    const { manifest: lyingM, docs: lyingDocs } = await signable(otherDid);
    const lying = await signManifest(lyingM, { keyid: otherDid, privateKey: other.privateKey, publicKey: other.publicKey });
    const swapped = { ...lying, payload: env.payload };
    expect((await checkSignedManifest(swapped, { words: lyingDocs, trusted: [did, otherDid], inForce: NONE_IN_FORCE })).ok).toBe(false);
    // R3's planted violation: a VALID signature by a key that is not on the list — with five acts lowered or not, it is refused whole.
    const offList = await checkSignedManifest(lying, { words: lyingDocs, trusted: [did], inForce: NONE_IN_FORCE });
    expect(offList.ok).toBe(false);
    if (!offList.ok) expect(offList.problems.join(" ")).toContain("not one this release trusts");
  });
  test("a practice publisher's signature is a practice signature: off the real list, it is refused", async () => {
    // A host keeps its own practice publisher, whose key is public on purpose; this package ships none.
    const practice = await generateKeyPair();
    const practiceDid = deriveDid(practice.publicKey);
    const { manifest: m, docs } = await signable(practiceDid);
    const env = await signManifest(m, { keyid: practiceDid, privateKey: practice.privateKey, publicKey: practice.publicKey });
    expect((await checkSignedManifest(env, { words: docs, trusted: [practiceDid], inForce: NONE_IN_FORCE })).ok).toBe(true);
    expect((await checkSignedManifest(env, { words: docs, trusted: [], inForce: NONE_IN_FORCE })).ok).toBe(false);
  });
  test("words that are not the ones the manifest names are refused", async () => {
    const key = await generateKeyPair();
    const did = deriveDid(key.publicKey);
    const { manifest: m, docs } = await signable(did);
    const env = await signManifest(m, { keyid: did, privateKey: key.privateKey, publicKey: key.publicKey });
    const edited = { ...docs, en: { ...docs.en, words: { ...docs.en.words, "act.stop": "Halt everything" } } };
    expect((await checkSignedManifest(env, { words: edited, trusted: [did], inForce: NONE_IN_FORCE })).ok).toBe(false);
  });
});

describe("refusals by code (WS-10, 3 of 3): each declared with its words, by one manifest in force", () => {
  const withRefusals = (m: any): any => Object.assign(m, { refusals: { NOT_HERE: "refusal.not-here", PLACE_TAKEN: "refusal.not-here" } });
  test("a manifest declares codes with the keys of their words, which its words write in every language", () => {
    const m = withRefusals(fixture());
    const read = readManifest(m);
    expect(read.ok ? [] : read.problems).toEqual([]);
    expect(wordKeysOf(m as Manifest, [], NONE_IN_FORCE)).toContain("refusal.not-here");
    expect(lints(m)).toEqual([]);
    expect(lints(m, (t) => delete t["refusal.not-here"])).toEqual(['words: "refusal.not-here" is not written']);
  });
  test("the reader refuses a code that is not capitals, and words not keyed refusal.<words>", () => {
    for (const refusals of [{ notHere: "refusal.not-here" }, { NOT_HERE: "act.stop" }, { NOT_HERE: 3 }, ["NOT_HERE"]]) {
      const read = readManifest(Object.assign(fixture(), { refusals }));
      expect([refusals, read.ok]).toEqual([refusals, false]);
    }
  });
  test("a code another manifest in force declares is refused, so a page finds one sentence for it", () => {
    const core = withRefusals(fixture());
    const other = withRefusals(Object.assign(fixture(), { id: "other" }));
    const problems = lintManifest(other as Manifest, { others: [core as Manifest], words: tableFor(other), othersWords: tableFor(core), inForce: NONE_IN_FORCE });
    expect(problems.filter((p) => p.startsWith("refusals."))).toEqual(["refusals.NOT_HERE: fixture declares it too: a code is one manifest's, so a page finds one sentence for it", "refusals.PLACE_TAKEN: fixture declares it too: a code is one manifest's, so a page finds one sentence for it"]);
  });
});
