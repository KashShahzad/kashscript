/** The classes' floor (OS-11; R3): read from what an act does, so no manifest can lower it. */
import { describe, expect, test } from "bun:test";

import { type ActDecl, classFloor, classFloorOn, CLASS_RANK, confirmOf, frameRequired } from "../src/index.ts";

const act = (over: Partial<ActDecl>): ActDecl =>
  ({ version: 1, on: "thing", inputs: {}, effect: "-> made", consequence: "routine", boundary: "inside", who: ["lead"], helper: "no", signs: ["actor"], rule: null, entry: "ledger-entry/2", ...over }) as ActDecl;
const aboutOf = (kind: string) => ({ seat: "seat", thing: "thing", rule: "organisation", model: "organisation", helper: "organisation" })[kind];

describe("classFloor — by what an act does, never its name", () => {
  test("a mandate, a passkey, a helper's key or an engine's shape in the inputs: binds", () => {
    for (const type of ["mandate", "mandate-citation", "passkey", "basis", "engine", "helper-key", "allowance"]) {
      expect(classFloor(act({ inputs: { x: { type: type as never } } }))).toBe("binds");
    }
  });
  test("a class in the inputs, or a reference to a deviation or an exception: about a person", () => {
    expect(classFloor(act({ inputs: { x: { type: "class" } } }))).toBe("about-a-person");
    expect(classFloor(act({ inputs: { x: { type: "ref", kind: "deviation" } } }))).toBe("about-a-person");
    expect(classFloor(act({ inputs: { x: { type: "ref", kinds: ["deviation", "exception"] } } }))).toBe("about-a-person");
  });
  test("a boundary that is a receipt: reaches out at least", () => {
    expect(classFloor(act({ boundary: { receipt: "job.done/1", side: "issuer" } }))).toBe("reaches-out");
  });
  test("acting on rules, models, helpers, or anything about a seat: binds", () => {
    for (const on of ["rule", "model", "helper"]) expect(classFloor(act({ on }))).toBe("binds");
    expect(classFloorOn(act({ on: "seat" }), aboutOf)).toBe("binds");
  });
  test("an invitation alone is preparing, not binding (inviting leaves nothing; taking the seat binds)", () => {
    expect(classFloor(act({ inputs: { x: { type: "invitation" } } }))).toBe("read");
  });
  test("the ranks hold about-a-person above binds", () => {
    expect(CLASS_RANK["about-a-person"]).toBeGreaterThan(CLASS_RANK.binds);
    expect(CLASS_RANK.binds).toBeGreaterThan(CLASS_RANK["reaches-out"]);
  });
});

describe("confirmOf — the exact words, signed knowingly (R8)", () => {
  const lookup = { aboutOf, madeByOf: (kind: string, state: string) => (kind === "thing" && state === "taken" ? ["give", "take"] : undefined) };
  test("whatever reaches out, binds or is about a person is confirmed", () => {
    expect(confirmOf(act({ consequence: "binds" }), lookup)).toBe(true);
    expect(confirmOf(act({ consequence: "about-a-person" }), lookup)).toBe(true);
    expect(confirmOf(act({ inputs: { x: { type: "mandate" } } }), lookup)).toBe(true);
  });
  test("two signatures, or the second signature of a two-party state, is confirmed", () => {
    expect(confirmOf(act({ signs: ["giver", "receiver"] }), lookup)).toBe(true);
    expect(confirmOf(act({ effect: "given -> taken" }), lookup)).toBe(true);
  });
  test("the Stop never confirms, by shape: anyone's, routine, one signature, completing nothing", () => {
    expect(confirmOf(act({ who: "anyone", effect: "open -> stopped" }), lookup)).toBe(false);
  });
});

describe("frameRequired — granting, ending and opening authority stay the frame's (R5)", () => {
  test("seats, helpers, models and invitations", () => {
    expect(frameRequired(act({ on: "seat" }), aboutOf)).toBe(true);
    expect(frameRequired(act({ on: "helper" }), aboutOf)).toBe(true);
    expect(frameRequired(act({ on: "model" }), aboutOf)).toBe(true);
    expect(frameRequired(act({ inputs: { x: { type: "invitation" } } }), aboutOf)).toBe(true);
    expect(frameRequired(act({ inputs: { x: { type: "mandate" } } }), aboutOf)).toBe(true);
  });
  test("publishing a rule binds, and stays the catalogue's, not the frame's", () => {
    expect(frameRequired(act({ on: "rule" }), aboutOf)).toBe(false);
    expect(classFloor(act({ on: "rule" }))).toBe("binds");
  });
});
