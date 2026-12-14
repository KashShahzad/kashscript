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
        fields: { title: { type: "label" }, place: { type: "ref", kind: "place" }, due: { type: "day" }, openedAt: { type: "time" }, doneAt: { type: "time" }, steps: { type: "rows", kind: "step" } },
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
      work: { kind: "list", object: "work", fields: ["title", "place"], groupBy: "nothing", acts: ["work.open", "stop"], params: [], readers: "every-seat", rows: { order: ["title", "id"], offers: [{ act: "stop", when: 'state = "open"' }] }, offer: ["work.open"] },
      "work.detail": {
        kind: "detail",
        object: "work",
        fields: ["title", "steps"],
        groupBy: "nothing",
        acts: ["step.do", "stop"],
        params: ["work"],
        readers: "every-seat",
        rows: { when: "id = work", nest: { steps: { kind: "step", offers: [{ act: "step.do", when: 'state = "ready" and parent.state = "open"' }] } }, offers: [{ act: "stop", when: 'state = "open"' }] },
      },
    },
    totals: { "work-opened": { counts: "work", at: "open", time: "openedAt", by: ["place", "period"] } },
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
  test("a conformance rate, as a total", () => expect(plant((m) => (m.totals["conformance-rate"] = { counts: "work", at: "done", time: "doneAt", by: ["period"] }))).not.toEqual([]));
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
  test("a view over seats, not declared frame", () => expect(plant((m) => (m.views.seats = { kind: "list", object: "seat", fields: ["role", "name"], groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows: {} }))).not.toEqual([]));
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
  test("a view showing a seat without the row's subject", () => expect(plant((m) => (m.views.steps = { kind: "list", object: "step", fields: ["doneBy"], groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows: {} }))).not.toEqual([]));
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
        m.views.work.fields = [...m.views.work.fields, "steps"];
        m.views.work.rows = { when: "due = null or due > asOf", order: ["due", "id"], nest: { steps: { kind: "step", when: "text != null" } }, offers: [{ act: "stop", when: 'state = "open"' }] };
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

/**
 * OS-13 (ADR-0040, ADR-0041): every view declared, and each addition to the format with its lint — each violation
 * planted alone, and caught for its own reason (the sentence it is refused with), never for another's.
 */
describe("OS-13 — every view declared, and each addition linted", () => {
  const says = (problems: readonly string[], words: string): boolean => problems.some((p) => p.includes(words));
  const plants = (edit: (m: any) => void, words: string): void => {
    const problems = plant(edit);
    expect([words, says(problems, words)]).toEqual([words, true]);
  };
  const reads = (edit: (m: any) => void): boolean => {
    const m = fixture();
    edit(m);
    return readManifest(m).ok;
  };

  test("a view with no rows: no code computes one any more", () => plants((m) => delete m.views.work.rows, "a view declares its rows"));

  describe("refs followed (the gap: two hops away)", () => {
    const within = (m: any) => (m.objects.place.fields.within = { type: "ref", kind: "place" });
    test("a ref's row is read through, two hops deep", () =>
      expect(plant((m) => (within(m), (m.views.work.rows.when = "place.name != null and place.within.name != null")))).toEqual([]));
    test("a third hop reads nothing but the ref's id", () => plants((m) => (within(m), (m.views.work.rows.when = "place.within.within.name != null")), 'there is no field "name" here'));
    test("a field the ref's row does not have", () => expect(plant((m) => (m.views.work.rows.when = "place.nope != null"))).not.toEqual([]));
    test("two seats compared through a ref's row are refused for the seat", () =>
      plants((m) => {
        m.objects.work.fields.lastStep = { type: "ref", kind: "step" };
        m.objects.work.fields.firstStep = { type: "ref", kind: "step" };
        m.views.work.rows.when = "lastStep.doneBy = firstStep.doneBy";
      }, "a seat in a condition is said to be there or not"));
  });

  describe("offers, an ordered list (OS-13)", () => {
    const steps = (m: any) => m.views["work.detail"].rows.nest.steps;
    test("an act the view does not declare", () => plants((m) => m.views.work.rows.offers.push({ act: "step.do" }), 'offers "step.do", which the view does not declare'));
    test("to, naming no seat", () => plants((m) => (steps(m).offers = [{ act: "step.do", to: "text" }]), 'to "text" is not a seat field of step'));
    test("role, reading no role", () => plants((m) => (steps(m).offers = [{ act: "step.do", role: "text" }]), 'role "text" does not read a role'));
    test("row, on rows that are not seats", () => plants((m) => m.views.work.rows.offers.push({ act: "stop", row: "own-seat" }), "rows of seats alone"));
    test("by, naming no role", () => plants((m) => m.views.work.rows.offers.push({ act: "stop", by: ["role:nobody"] }), 'no role "nobody"'));
    test("a named act offered to nobody in particular", () =>
      plants((m) => {
        m.acts["step.take"] = { ...m.acts["step.do"], who: "named", signs: ["receiver"] };
        m.views["work.detail"].acts.push("step.take");
        steps(m).offers = [{ act: "step.take" }];
      }, '"step.take" is a named act'));
    test("the host's own act, offered from a row", () =>
      plants((m) => {
        m.acts["place.mark"] = { ...m.acts["place.define"], who: "host" };
        m.views.work.acts.push("place.mark");
        m.views.work.rows.offers.push({ act: "place.mark" });
      }, "the host's own act"));
    test("an offer's condition reading a seat", () => plants((m) => (steps(m).offers = [{ act: "step.do", when: "doneBy != null" }]), 'never reads "doneBy"'));
    test("the view's own offer, of an act it does not declare", () => plants((m) => (m.views.work.offer = ["step.do"]), 'offers "step.do", which the view does not declare'));
    test("an act drawn when there are no rows, which the view does not offer from itself", () =>
      plants((m) => {
        m.views.work.whenEmpty = ["work.open"];
        m.views.work.offer = [];
      }, "drawn when there are no rows"));
    test("rows of work that can be stopped, without the stop (d43)", () => plants((m) => (m.views.work.rows.offers = []), "rows of work that can be stopped offer the stop"));
    test("the reader: offers are a list, with the format's keys alone", () => {
      expect(reads((m) => (m.views.work.rows.offers = { stop: {} }))).toBe(false);
      expect(reads((m) => (m.views.work.rows.offers = [{ act: "stop", priority: 1 }]))).toBe(false);
      expect(reads((m) => (m.views.work.rows.offers = [{ act: "stop", row: "anyone" }]))).toBe(false);
      expect(reads((m) => (m.views.work.offer = "work.open"))).toBe(false);
    });
  });

  describe("days where the business is (OS-13)", () => {
    test("a day of a time field, and of now, compared", () =>
      expect(plant((m) => Object.assign(m.views.work.rows, { days: { dueDay: { of: "due", zone: "at" }, thisDay: { of: "asOf", zone: "now" } }, when: "dueDay = null or dueDay >= thisDay" }))).toEqual([]));
    test("a day of a field that is not a time", () => plants((m) => (m.views.work.rows.days = { d: { of: "title", zone: "at" } }), 'of "title" is not a time field of work'));
    test("a day named as a field the row already has", () => plants((m) => (m.views.work.rows.days = { title: { of: "due", zone: "at" } }), '"title" is a name the row already has'));
    test("the reader: a zone the format does not name", () => expect(reads((m) => (m.views.work.rows.days = { d: { of: "due", zone: "elsewhere" } }))).toBe(false));
  });

  describe("look-ups, and a quantity summed (OS-13)", () => {
    const look = (l: any) => (m: any) => (m.views["work.detail"].rows.nest.steps.look = { found: l });
    test("on, naming no ref", () => plants(look({ in: ["work"], by: "place", on: "text", take: "title" }), 'on "text" is not a ref field of step, nor id'));
    test("by, a ref to another kind", () =>
      plants((m) => {
        m.objects.step.fields.work = { type: "ref", kind: "work" };
        look({ in: ["work"], by: "place", on: "work", take: "title" })(m);
      }, 'by "place" is not a ref of work to what "work" names'));
    test("take, a field the kind does not have", () =>
      plants((m) => {
        m.objects.step.fields.work = { type: "ref", kind: "work" };
        look({ in: ["work"], by: "id", on: "work", take: "nope" })(m);
      }, 'take "nope" is not a field of work'));
    test("a sum of anything but a quantity", () =>
      plants((m) => {
        m.objects.step.fields.place = { type: "ref", kind: "place" };
        look({ in: ["work"], by: "place", on: "place", take: "title", sum: true })(m);
      }, "only a quantity is summed"));
    test("a look-up named as a field the row already has", () =>
      plants((m) => {
        m.objects.step.fields.place = { type: "ref", kind: "place" };
        m.views["work.detail"].rows.nest.steps.look = { text: { in: ["work"], by: "place", on: "place", take: "title" } };
      }, '"text" is a name the row already has'));
    test("the reader: a look-up's keys are the format's alone", () => expect(reads(look({ in: ["work"], by: "place", on: "place", take: "title", max: true }))).toBe(false));
  });

  describe("unions, cases, present, self and what a row sends", () => {
    const union = (m: any, parts: any[], order?: string[]) => (m.views.work.rows = { of: parts, ...(order === undefined ? {} : { order }) });
    const stop = [{ act: "stop", when: 'state = "open"' }];
    test("a sound union: two parts, each its own rows, ordered by what every part gives", () =>
      expect(plant((m) => union(m, [{ from: "work", when: "due = null", offers: stop }, { from: "work", when: "due != null", offers: stop }], ["title", "id"]))).toEqual([]));
    test("an order key one part does not give", () =>
      plants((m) => union(m, [{ from: "work", offers: stop, compute: { sortKey: "title" } }, { from: "work", offers: stop }], ["sortKey", "id"]), '"sortKey" is not given by every part'));
    test("the reader: a union of one part, or a part that names no kind", () => {
      expect(reads((m) => union(m, [{ from: "work" }]))).toBe(false);
      expect(reads((m) => union(m, [{ from: "work" }, { when: "true" }]))).toBe(false);
    });
    test("a computed value no row sends only orders the rows", () => plants((m) => (m.views.work.rows.compute = { hidden: "title" }), "a value no row sends only orders the rows"));
    test("the reader: cases are a list of at least one, each a condition and a value", () => {
      expect(reads((m) => (m.views.work.rows.compute = { title: [] }))).toBe(false);
      expect(reads((m) => (m.views.work.rows.compute = { title: [{ when: "true" }] }))).toBe(false);
    });
    test("a field sent while a condition holds, that no row sends", () => plants((m) => (m.views.work.rows.present = { due: "due != null" }), "only a field the row sends"));
    test("self, on rows that are not seats", () => plants((m) => (m.views.work.rows.self = true), "rows of seats alone"));
    test("a field sent from nowhere", () =>
      plants((m) => {
        m.objects.work.fields.extra = { type: "label" };
        union(m, [{ from: "step", fields: ["title"], compute: { title: "text" }, offers: stop }, { from: "work", offers: stop }]);
        m.views.work.fields = ["title", "extra"];
        m.views.work.rows.of[0].fields = ["title", "extra"];
      }, '"extra" is sent from nowhere'));
  });

  test("a fill reading a field no row offering the act sends (the gap: OS-11r)", () =>
    plants((m) => (m.acts["step.do"].inputs.work.fills = { from: "parent", field: "nope" }), 'reads "nope" from the row it is nested in where it is offered'));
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
        m.views.places = { kind: "list", object: "place", fields: ["name", "work"], groupBy: "nothing", acts: ["place.define"], params: [], readers: "every-seat", rows: { nest: { work: { kind: "work" } } } };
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
        m.views.jobs = { kind: "list", object: "job", fields: ["title"], groupBy: "nothing", acts: ["stop"], params: [], readers: "every-seat", rows: { offers: [{ act: "stop" }] } };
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
    expect(plant((m) => (m.objects.deviation = { about: "work", fields: { at: { type: "time" } }, states: ["recorded"], moves: ["-> recorded"], term: "kept" }) && (m.totals.mix = { counts: "deviation", at: "recorded", time: "at", by: ["period"] }))).not.toEqual([]);
    expect(plant((m) => (m.totals.halts = { counts: "work", at: "stopped", time: "doneAt", by: ["period"] }))).not.toEqual([]);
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

describe("OS-13, 2 of 4 — a total is counted from its declaration alone, each rule planted", () => {
  /** Steps that name their work, and when each was done: a total counted through a ref. */
  const steps = (m: any, total: Record<string, unknown>): void => {
    m.objects.step.fields.work = { type: "ref", kind: "work" };
    m.objects.step.fields.doneAt = { type: "time" };
    m.totals["steps-done"] = { counts: "step", at: "done", time: "doneAt", ...total };
  };
  test("a total counted at the place its work is, through a ref, with a condition, lints clean", () =>
    expect(plant((m) => steps(m, { when: "work.state != \"stopped\"", keys: { place: "work.place" }, by: ["place", "period"] }))).toEqual([]));
  test("a time that is not a time field, or no field at all", () => {
    expect(plant((m) => (m.totals["work-opened"].time = "title"))).toEqual(['totals.work-opened.time: "title" is not a time field of work']);
    expect(plant((m) => (m.totals["work-opened"].time = "closedAt"))).toEqual(['totals.work-opened.time: "closedAt" is not a time field of work']);
    expect(plant((m) => (m.totals["work-opened"].time = "due"))).toEqual(['totals.work-opened.time: "due" is not a time field of work']);
  });
  test("a grouping nothing on the row says, and a path that names no ref of its kind", () => {
    expect(plant((m) => (m.totals["work-opened"].by = ["thing", "period"]))).toEqual(['totals.work-opened.by: "thing" is not a ref of work to a thing: nothing says which thing a row is counted at']);
    expect(plant((m) => (m.totals["work-opened"].keys = { place: "title" }))).toEqual(['totals.work-opened.by: "title" is not a ref of work to a place: nothing says which place a row is counted at']);
    expect(plant((m) => steps(m, { keys: { place: "work.title" }, by: ["place", "period"] }))).toEqual(['totals.steps-done.by: "work.title" is not a ref of step to a place: nothing says which place a row is counted at']);
  });
  test("a key for a grouping the total does not declare, or for the period", () => {
    expect(plant((m) => (m.totals["work-opened"].keys = { thing: "place" }))).toEqual(['totals.work-opened.keys.thing: "thing" is not a grouping the total declares']);
    expect(plant((m) => (m.totals["work-opened"].keys = { period: "openedAt" }))).toEqual(["totals.work-opened.keys.period: a period is the day of the total's time: it has no path of its own"]);
  });
  test("a condition that is not a yes or no, that reads what the row lacks, or that reads a seat at all", () => {
    expect(plant((m) => (m.totals["work-opened"].when = "title"))).not.toEqual([]);
    expect(plant((m) => (m.totals["work-opened"].when = "colour = \"red\""))).not.toEqual([]);
    expect(plant((m) => steps(m, { when: "doneBy = doneBy", by: ["period"] }))).not.toEqual([]);
    expect(plant((m) => steps(m, { when: "doneBy != null", by: ["period"] }))).toEqual(['totals.steps-done.when: a condition never reads "doneBy": nothing here is narrowed by who somebody is']);
  });
  test("a condition, a time or a path reading what fewer seats may read than what is counted", () => {
    expect(
      plant((m) => {
        m.objects.work.fields.flagged = { type: "bool", readers: { holding: "step.do" } };
        m.totals["work-opened"].when = "flagged";
      }),
    ).toEqual(["totals.work-opened: reads work.flagged, which fewer seats may read than work"]);
    expect(
      plant((m) => {
        m.objects.work.fields.closedAt = { type: "time", readers: { holding: "step.do" } };
        m.totals["work-opened"].time = "closedAt";
      }),
    ).toEqual(["totals.work-opened: reads work.closedAt, which fewer seats may read than work"]);
    expect(
      plant((m) => {
        m.objects.work.fields.code = { type: "label", readers: { holding: "step.do" } };
        steps(m, { when: "work.code = \"A\"", by: ["period"] });
      }),
    ).toEqual(["totals.steps-done: reads work.code through a ref, which fewer seats may read than step"]);
  });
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
  test("a total without the time that says when, with keys that are not paths, or with a key the format does not name (OS-13, 2 of 4)", () => {
    const m = fixture();
    delete m.totals["work-opened"].time;
    expect(readManifest(m).ok).toBe(false);
    const n = fixture();
    n.totals["work-opened"].keys = { place: 7 };
    expect(readManifest(n).ok).toBe(false);
    const o = fixture();
    o.totals["work-opened"].filter = "true";
    expect(readManifest(o).ok).toBe(false);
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

describe("a name is one manifest's in force (OS-13, 4 of 4): a cartridge is a file a host loads beside others", () => {
  const SAME = "declares it too: a name is one manifest's, so the host and a page read one declaration";
  /** A manifest standing on the fixture that declares nothing of its own: what each case plants one name into. */
  const empty = (): any => ({ format: "module-manifest/2", id: "other", version: 1, kind: "module", publisher: "fixture-publisher", requires: ["fixture@1"], objects: {}, acts: {}, roles: {}, views: {}, totals: {}, words: { en: "3".repeat(64), ur: "4".repeat(64), "ur-Latn": "5".repeat(64) } });
  const against = (core: any, other: any, words: Words = {}): string[] => lintManifest(other as Manifest, { others: [core as Manifest], words, othersWords: tableFor(core), inForce: NONE_IN_FORCE });

  test("a manifest whose names and words are its own lints clean beside the one it stands on", () => {
    const read = readManifest(empty());
    expect(read.ok ? [] : read.problems).toEqual([]);
    expect(against(fixture(), empty())).toEqual([]);
  });

  test("★ an object, an act, a role, a view or a total another manifest in force declares is refused, each for its own reason alone", () => {
    const core = fixture();
    for (const [part, name] of [["objects", "place"], ["acts", "work.open"], ["roles", "lead"], ["views", "work"], ["totals", "work-opened"]] as const) {
      const other = empty();
      other[part] = { [name]: core[part][name] };
      expect([part, against(core, other)]).toEqual([part, [`${part}.${name}: fixture ${SAME}`]]);
    }
  });

  test("so are a setting and an exchange, by name", () => {
    const setting = { topic: "your-business", act: "place.define", view: "work" };
    const core = Object.assign(fixture(), { settings: { "opening-hours": setting } });
    const other = Object.assign(empty(), { settings: { "opening-hours": setting } });
    expect(against(core, other, tableFor(other)).filter((p) => p.includes(SAME))).toEqual([`settings.opening-hours: fixture ${SAME}`]);
    const traded = Object.assign(fixture(), { kind: "cartridge", exchanges: ["icalendar-due-dates"] });
    const again = Object.assign(empty(), { kind: "cartridge", exchanges: ["icalendar-due-dates"] });
    expect(against(traded, again).filter((p) => p.includes(SAME))).toEqual([`exchanges.icalendar-due-dates: fixture ${SAME}`]);
  });

  test("★ a word another manifest in force wrote is refused: a page shows one sentence for a key, the frame's Stop's among them", () => {
    const core = fixture();
    expect(against(core, empty(), { "act.stop": { en: "Carry on", ur: "Carry on (ur)", "ur-Latn": "Carry on (ur-Latn)" } })).toEqual(['words: "act.stop" is written by another manifest in force: a word is one manifest\'s, so a page shows one sentence for it']);
  });
});
