/**
 * offers.test.ts — OS-11 (2/2)f F7: `heldOffer` closes the offer to what the manifest declares.
 */
import { describe, expect, test } from "bun:test";
import { heldOffer, type Manifest, NONE_IN_FORCE, type Offer, type OfferPlace } from "../src/index.ts";

function manifestFixture(): Manifest {
  return {
    format: "module-manifest/2",
    id: "offer-fixture",
    version: 1,
    kind: "module",
    publisher: "fixture-publisher",
    requires: [],
    objects: {
      place: { about: "place", id: "place", fields: { name: { type: "label" }, rule: { type: "rule" } }, states: ["defined"], moves: ["-> defined"], term: "kept", subject: "name" },
      work: { about: "work", id: "work", fields: { title: { type: "label" }, place: { type: "ref", kind: "place" } }, states: ["open", "stopped"], moves: ["-> open", "open -> stopped"], term: "kept", subject: "title" },
    },
    acts: {
      "work.note": {
        version: 1,
        on: "work",
        inputs: {
          work: { type: "ref", kind: "work" },
          place: { type: "ref", kind: "place", choose: { view: "places" } },
          placeName: { type: "label", fills: { from: "choice", input: "place", field: "name" } },
          note: { type: "text" },
        },
        effect: "open -> open",
        consequence: "routine",
        boundary: "inside",
        who: ["lead"],
        helper: "no",
        signs: ["actor"],
        rule: "procedure",
        ruleFrom: "place",
        entry: "ledger-entry/2",
      },
      "work.plain": {
        version: 1,
        on: "work",
        inputs: {
          work: { type: "ref", kind: "work" },
          title: { type: "label" },
        },
        effect: "open -> open",
        consequence: "routine",
        boundary: "inside",
        who: ["lead"],
        helper: "no",
        signs: ["actor"],
        rule: null,
        entry: "ledger-entry/2",
      },
    },
    roles: { lead: { acts: ["work.note", "work.plain"] } },
    views: {},
    totals: {},
    words: { en: "0".repeat(64), ur: "1".repeat(64), "ur-Latn": "2".repeat(64) },
  };
}

describe("F7: heldOffer strips hostile fromChoice and unchecked host fields", () => {
  const m = manifestFixture();
  const place: OfferPlace = {
    object: "work",
    row: { id: "work_000000000000000000000001", state: "open", fields: { title: "Task A" }, acts: ["work.plain", "work.note"] },
    parent: null,
  };

  test("refuses hostile fromChoice over fixed or non-choice inputs and strips unknown/undeclared host keys", () => {
    const hostile = {
      act: "work.plain",
      version: 1,
      class: "routine",
      confirm: false,
      frame: false,
      mandate: true,
      rule: null,
      ruleFrom: "work",
      exactlyOne: ["work", "title"],
      joint: { ask: [], sends: ["work"], gives: "title" },
      fixed: {},
      make: [],
      ask: [{ input: "title", type: "label", optional: false, nullable: false }],
      samePerson: false,
      fromChoice: [
        { input: "work", of: "bogus" },
        { input: "title", of: "bogus" },
      ],
      extraHostField: "injected",
    } as unknown as Offer;

    const held = heldOffer(hostile, place, [m], NONE_IN_FORCE);
    expect(held).not.toBeNull();
    expect(held!.fixed).toEqual({ work: "work_000000000000000000000001" });
    expect(held!.fromChoice).toBeUndefined();
    expect(held!.ruleFrom).toBeUndefined();
    expect(held!.exactlyOne).toBeUndefined();
    expect(held!.joint).toBeUndefined();
    expect("extraHostField" in (held as unknown as Record<string, unknown>)).toBe(false);
  });

  test("keeps declared fromChoice and declared ruleFrom when valid", () => {
    const honest: Offer = {
      act: "work.note",
      version: 1,
      class: "routine",
      confirm: false,
      frame: false,
      mandate: true,
      rule: null,
      ruleFrom: "place",
      fixed: { work: "work_000000000000000000000001" },
      make: [],
      ask: [
        { input: "place", type: "ref", kind: "place", optional: false, nullable: false, choices: "places" },
        { input: "note", type: "text", optional: false, nullable: false },
      ],
      samePerson: false,
      fromChoice: [{ input: "placeName", of: "place" }],
    };
    const held = heldOffer(honest, place, [m], NONE_IN_FORCE);
    expect(held).not.toBeNull();
    expect(held!.ruleFrom).toBe("place");
    expect(held!.fromChoice).toEqual([{ input: "placeName", of: "place" }]);
  });
});
