// ============================================================================
// The classes' floor (OS-11 (1/2); the workspace plan's R3). A manifest is
// the publisher's word; the consequence class must not be. What an act DOES —
// the input shapes it carries, the boundary it crosses, the kind of object it
// changes — gives it a floor no declaration can lower, so a validly signed
// manifest that calls publishing a rule "routine" is refused, and a renderer
// holding this floor never drops a confirm on a stranger's say-so.
//
// The floor is read from types and shapes, never from an act's name: a
// hostile manifest chooses its names.
// ============================================================================

import { rethrowIfOutOfRoom } from "@kashscript/attest/errors";

import { type ActDecl, type Consequence, type Manifest, whoIsRoles } from "./format.ts";

/** The order the floor is measured in. `about-a-person` is above `binds`: it is the most guarded (d84 P3). */
export const CLASS_RANK: Readonly<Record<Consequence, number>> = { read: 0, prepare: 1, routine: 2, "reaches-out": 3, binds: 4, "about-a-person": 5 };

/** Input types whose presence means the act grants, ends or opens authority: their acts bind, whatever is declared. */
const BINDING_INPUTS = new Set(["passkey", "mandate", "mandate-citation", "basis", "engine", "helper-key", "allowance"]);
/** Object kinds whose acts bind: the rules in force, the models that prepare work, the helpers that act (core kinds, which every cartridge stands on). */
const BINDING_KINDS = new Set(["rule", "model", "helper"]);
/** Referring to one of these is handling a judgement about a person's conduct (d43). */
const CONDUCT_KINDS = new Set(["deviation", "exception"]);

/** The states an effect reads and writes, as `from -> to` (`-> to` when it makes the object). */
export function statesOfEffect(effect: string): { readonly from: string | null; readonly to: string } | null {
  const e = /^(?:([a-z][a-z-]*)\s+)?->\s+([a-z][a-z-]*)$/.exec(effect.trim());
  return e === null ? null : { from: e[1] ?? null, to: e[2]! };
}

/**
 * The lowest class an act may declare, from what it does. A declaration above the floor stands (closing a project
 * binds because the publisher says so); one below it is refused by lint, and the renderer refuses it again with its
 * own pinned copy.
 */
export function classFloor(act: ActDecl): Consequence {
  let floor: Consequence = "read";
  const raise = (c: Consequence): void => {
    if (CLASS_RANK[c] > CLASS_RANK[floor]) floor = c;
  };
  for (const input of Object.values(act.inputs)) {
    if (BINDING_INPUTS.has(input.type)) raise("binds");
    if (input.type === "class") raise("about-a-person");
    if (input.type === "ref") {
      for (const k of input.kinds ?? (input.kind !== undefined ? [input.kind] : [])) if (CONDUCT_KINDS.has(k)) raise("about-a-person");
    }
  }
  if (act.boundary !== "inside") raise("reaches-out");
  if (BINDING_KINDS.has(act.on)) raise("binds");
  return floor;
}

/** The same, read with the object: an act on anything kept about a seat binds. */
export function classFloorOn(act: ActDecl, aboutOf: (kind: string) => string | undefined): Consequence {
  const floor = classFloor(act);
  if (aboutOf(act.on) === "seat" && CLASS_RANK[floor] < CLASS_RANK.binds) return "binds";
  return floor;
}

/** The class an act carries once the floor is applied: the higher of the declared and the floor. */
export function effectiveClass(act: ActDecl, aboutOf: (kind: string) => string | undefined): Consequence {
  const floor = classFloorOn(act, aboutOf);
  return CLASS_RANK[act.consequence] >= CLASS_RANK[floor] ? act.consequence : floor;
}

/**
 * Whether an act is confirmed — the exact words shown, signed knowingly, and never started in a composed screen (R8):
 * its effective class reaches out, binds or is about a person; it needs two signatures; or its signatures complete a
 * state that two or more acts make (the second signature of a hand-off). The Stop never confirms: it is `anyone`'s,
 * routine, one signature, completing nothing — d43 holds by shape, not by name.
 */
export function confirmOf(act: ActDecl, lookup: { readonly aboutOf: (kind: string) => string | undefined; readonly madeByOf: (kind: string, state: string) => readonly string[] | undefined }): boolean {
  if (CLASS_RANK[effectiveClass(act, lookup.aboutOf)] >= CLASS_RANK["reaches-out"]) return true;
  if (act.signs.length >= 2) return true;
  const e = statesOfEffect(act.effect);
  if (e !== null) {
    const madeBy = lookup.madeByOf(act.on, e.to);
    if (madeBy !== undefined && madeBy.length >= 2) return true;
  }
  return false;
}

/** The object kinds whose views and acts are the frame's own (R5), beside whatever is about a seat. Rules stay the catalogue's. */
const FRAME_KINDS = new Set(["helper", "model"]);

/** The acts the renderer's frame alone may draw (R5): granting and ending authority, and whatever is kept about seats, helpers and models. */
export function frameRequired(act: ActDecl, aboutOf: (kind: string) => string | undefined): boolean {
  if (aboutOf(act.on) === "seat" || FRAME_KINDS.has(act.on) || act.on === "invitation") return true;
  for (const input of Object.values(act.inputs)) if (BINDING_INPUTS.has(input.type) || input.type === "invitation") return true;
  return false;
}

/** The views the renderer's frame alone draws (R5). */
export function frameViewRequired(object: string, aboutOf: (kind: string) => string | undefined): boolean {
  return aboutOf(object) === "seat" || FRAME_KINDS.has(object);
}

/** True when a mandate may name the act (its who is roles) — unchanged from OS-4, re-exported beside the floor. */
export const isRoleWho = whoIsRoles;

/**
 * The acts in force, as whoever checks holds them (R3, R8; ADR-0041): the class each act in force is pinned at, and the
 * acts confirmed today. A host's renderer keeps its own copy of the manifests in force for it, as a literal, so that no
 * later manifest, however validly signed, can lower an act's class or drop its confirm. The table is that host's data: it
 * is never read from a manifest under check and never shipped in this package. Every check that reads it takes it as an
 * input, with no default, and a reader with no acts in force passes `NONE_IN_FORCE`. The Stop is never confirmed (d43).
 */
export interface InForce {
  /** The class each act in force is pinned at, by the act's name. */
  readonly classes: Readonly<Record<string, Consequence>>;
  /** The acts in force that are confirmed today, by name. */
  readonly confirmed: readonly string[];
}

/** No acts in force: the floor of what an act does, and its manifest's word, are all that hold it. */
export const NONE_IN_FORCE: InForce = Object.freeze({ classes: Object.freeze({}), confirmed: Object.freeze([]) as readonly string[] });

/**
 * An acts-in-force table read from JSON, strictly: exactly `classes` and `confirmed`; each class one of the six; each
 * confirmed act named once. Anything else throws, so a malformed table never quietly holds nothing. The table and its
 * `classes` are plain objects (OS-11t): a `Map` handed over in code is refused, never read as empty.
 */
export function readInForce(value: unknown): InForce {
  const isObject = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v) && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
  if (!isObject(value)) throw new Error("acts in force: not an object");
  const keys = Object.keys(value);
  if (keys.length !== 2 || !keys.includes("classes") || !keys.includes("confirmed")) throw new Error("acts in force: exactly { classes, confirmed }");
  const { classes, confirmed } = value;
  if (!isObject(classes)) throw new Error("acts in force: classes is not an object");
  const pinned: Record<string, Consequence> = Object.create(null) as Record<string, Consequence>;
  for (const [name, c] of Object.entries(classes)) {
    if (name.length === 0 || typeof c !== "string" || !Object.prototype.hasOwnProperty.call(CLASS_RANK, c)) throw new Error(`acts in force: ${JSON.stringify(name)} is pinned at no class`);
    pinned[name] = c as Consequence;
  }
  if (!Array.isArray(confirmed) || !confirmed.every((n): n is string => typeof n === "string" && n.length > 0) || new Set(confirmed).size !== confirmed.length) {
    throw new Error("acts in force: confirmed is not a list of names, each once");
  }
  return Object.freeze({ classes: Object.freeze(pinned), confirmed: Object.freeze([...confirmed]) as readonly string[] });
}

/**
 * The acts in force as every check that takes them holds them (OS-11t; specs/module-manifest.md §7.3): read as
 * `readInForce` reads them. A missing table, and any table `readInForce` refuses (a `Map` or a `Set`, a class outside the
 * six, an act that is not a string), throws the one TypeError before anything is read, so a table of the wrong shape is
 * never quietly read as nothing in force.
 */
export function heldInForce(value: unknown): InForce {
  try {
    return readInForce(value);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    throw new TypeError("The acts in force are the checker's own input: pass NONE_IN_FORCE when there are none.");
  }
}

/**
 * The class an act is offered at, as the renderer holds it (R3; OS-11r): the highest of what its manifest declares, the
 * floor of what it does, and the class pinned for an act in force. A manifest that reshapes an act in force (a rule's
 * publishing made to act on a procedure) leaves its shape no floor, and its pinned class still holds.
 */
export function heldClass(name: string, act: ActDecl, aboutOf: (kind: string) => string | undefined, inForce: InForce): Consequence {
  const held = heldInForce(inForce);
  const shaped = effectiveClass(act, aboutOf);
  const pinned = Object.prototype.hasOwnProperty.call(held.classes, name) ? held.classes[name]! : null;
  return pinned !== null && CLASS_RANK[pinned] > CLASS_RANK[shaped] ? pinned : shaped;
}

/** Whether an act is confirmed, as the renderer holds it (R8; OS-11r): by its shape, by its held class, or because it is confirmed in force. */
export function heldConfirm(name: string, act: ActDecl, lookup: { readonly aboutOf: (kind: string) => string | undefined; readonly madeByOf: (kind: string, state: string) => readonly string[] | undefined }, inForce: InForce): boolean {
  const held = heldInForce(inForce);
  return held.confirmed.includes(name) || CLASS_RANK[heldClass(name, act, lookup.aboutOf, held)] >= CLASS_RANK["reaches-out"] || confirmOf(act, lookup);
}
