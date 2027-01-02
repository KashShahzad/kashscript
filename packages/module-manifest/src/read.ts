// ============================================================================
// Reading a manifest strictly (OS-4, widened at OS-11). Every level is closed:
// a key the format does not name is refused, as `indorania-capability-
// manifest/1` refused what it did not name. This checks the SHAPE; `lints.ts`
// checks the floor.
// ============================================================================

import {
  ABOUT,
  type ActDecl,
  CONSEQUENCES,
  EXPORT_FORMATS,
  FIELD_TYPES,
  FIELD_TYPES_3,
  GROUPINGS,
  HELPER_MODES,
  INPUT_TYPES,
  INPUT_TYPES_3,
  LANGUAGES,
  ACT_WORDS,
  MANIFEST_FORMAT_3,
  MANIFEST_FORMATS,
  type Manifest,
  MANIFEST_FORMAT,
  type ManifestFormat,
  SETTING_TOPICS,
  SHAPES,
  SHAPES_3,
  SIGNERS,
  VIEW_KINDS,
  WHO_WORDS,
} from "./format.ts";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isStrList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr);
const oneOf = (list: readonly string[], v: unknown): boolean => typeof v === "string" && list.includes(v);
const HEX64 = /^[0-9a-f]{64}$/;

/** A name in a manifest: lower-case words joined by dots or hyphens (`step.do`, `at-risk`, `work-opened`). */
export const NAME = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
/** A field's or an input's name: one word. */
const WORD = /^[a-z][a-zA-Z]*$/;
/** A joint's name: the engine tool it asks (OS-5's shape). */
const JOINT = /^[a-z][a-z0-9_]*$/;
/** A condition: one FEEL expression, bounded (the parser holds 2 KiB too). */
const CONDITION_MAX = 2048;

/**
 * BUD-1's D (WS-12): a reader's problem keeps its path as the code, and the sentence after
 * it is for people reading tests and logs. A release build defines KASH_DIAG to false and every
 * sentence folds away at its own site; unbundled, the sentences ride whole.
 */
declare const KASH_DIAG: boolean | undefined;

/** Said of the one type the second format adds, where a document is not in it. */
const NEXT_ALONE = (typeof KASH_DIAG === "undefined") || KASH_DIAG ? `a measure is in ${MANIFEST_FORMAT_3} alone, and this document says it is ${MANIFEST_FORMAT}` : "";

class Problems {
  readonly list: string[] = [];
  /** Whether the document says it is in the second format: each part of it is read there, and is not in the first. */
  readonly next: boolean;
  constructor(next: boolean) {
    this.next = next;
  }
  add(path: string, problem: string): void {
    this.list.push(`${path}: ${problem}`);
  }
  closed(path: string, o: Obj, required: readonly string[], optional: readonly string[] = []): void {
    for (const k of required) if (!(k in o)) this.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`"${k}" is required`) : "");
    for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) this.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`"${k}" is not in the format`) : "");
  }
  flag(path: string, o: Obj, keys: readonly string[]): void {
    for (const k of keys) if (o[k] !== undefined && o[k] !== true) this.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${k} is true or absent`) : "");
  }
  condition(path: string, v: unknown): void {
    if (typeof v !== "string" || v.trim().length === 0 || v.length > CONDITION_MAX) this.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a condition is one FEEL expression, at most 2 KiB") : "");
  }
}

function readReaders(p: Problems, path: string, v: unknown): void {
  if (v === "every-seat") return;
  if (isObj(v) && Object.keys(v).join() === "holding" && isStr(v.holding)) return;
  p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('readers is "every-seat" or { holding: <act> }') : "");
}

function readStateRules(p: Problems, path: string, v: unknown): void {
  if (!Array.isArray(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("state is a list of { is, when }, first match wins") : "");
  for (const [i, r] of v.entries()) {
    if (!isObj(r)) {
      p.add(`${path}[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a state rule is an object") : "");
      continue;
    }
    p.closed(`${path}[${i}]`, r, ["is", "when"]);
    if (!isStr(r.is)) p.add(`${path}[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("is names a state") : "");
    p.condition(`${path}[${i}].when`, r.when);
  }
}

function readCompute(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("compute is an object of values by field") : "");
  for (const [f, src] of Object.entries(v)) {
    if (!WORD.test(f)) p.add(`${path}.${f}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a computed field's name is a word") : "");
    if (!Array.isArray(src)) {
      p.condition(`${path}.${f}`, src);
      continue;
    }
    // OS-13: a value by cases, the first whose condition holds; when none holds, null. FEEL has no `if`, and none is added.
    if (src.length === 0) p.add(`${path}.${f}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a value by cases names one case or more") : "");
    for (const [i, c] of src.entries()) {
      if (!isObj(c)) {
        p.add(`${path}.${f}[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a case is { when, value }") : "");
        continue;
      }
      p.closed(`${path}.${f}[${i}]`, c, ["when", "value"]);
      p.condition(`${path}.${f}[${i}].when`, c.when);
      p.condition(`${path}.${f}[${i}].value`, c.value);
    }
  }
}

/** A path read through a row (OS-13): a field, or a ref's field, two hops at most (`rule.exceptionsTo`). */
const PATH = /^[a-z][a-zA-Z]*(?:\.[a-z][a-zA-Z]*){0,2}$/;
const OFFER_ROWS = ["own-seat", "other-seat"] as const;
const OFFER_VIEWERS = ["owner", "not-owner"] as const;
const OFFER_BY = /^(?:mandate|owner|role:[a-z][a-z0-9-]*)$/;

function readOffers(p: Problems, path: string, v: unknown): void {
  if (!Array.isArray(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("offers is a list of { act, … }, in the order they are made") : "");
  for (const [i, o] of v.entries()) {
    const at = `${path}[${i}]`;
    if (!isObj(o)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an offer is an object") : "");
      continue;
    }
    p.closed(at, o, ["act"], ["when", "to", "role", "row", "viewer", "by"]);
    if (!isStr(o.act) || !NAME.test(o.act)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("act names an act") : "");
    if (o.when !== undefined) p.condition(`${at}.when`, o.when);
    if (o.to !== undefined && !(isStr(o.to) && WORD.test(o.to))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("to names a seat field of the row") : "");
    if (o.role !== undefined && !(isStr(o.role) && PATH.test(o.role))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("role names the field, or a ref's field, that holds a role") : "");
    if (o.row !== undefined && !oneOf(OFFER_ROWS, o.row)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`row is ${OFFER_ROWS.join(" or ")}`) : "");
    if (o.viewer !== undefined && !(Array.isArray(o.viewer) && o.viewer.length > 0 && o.viewer.every((x) => oneOf(OFFER_VIEWERS, x)) && new Set(o.viewer).size === o.viewer.length)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`viewer is a list of ${OFFER_VIEWERS.join(", ")}`) : "");
    if (o.by !== undefined && !(Array.isArray(o.by) && o.by.length > 0 && o.by.every((x) => typeof x === "string" && OFFER_BY.test(x)) && new Set(o.by).size === o.by.length)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('by is a list of "mandate", "owner" or "role:<role>"') : "");
  }
}

function readLooks(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("look is an object of look-ups by name") : "");
  for (const [name, l] of Object.entries(v)) {
    const at = `${path}.${name}`;
    if (!WORD.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a look-up's name is a word") : "");
    if (!isObj(l)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a look-up is { in, by, on, take }") : "");
      continue;
    }
    p.closed(at, l, ["in", "by", "on", "take"], p.next ? ["sum", "also"] : ["sum"]);
    if (!isStrList(l.in) || l.in.length === 0 || !l.in.every((k) => NAME.test(k))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("in names the kinds looked in, in order") : "");
    for (const k of ["by", "on", "take"] as const) if (!(isStr(l[k]) && WORD.test(l[k] as string))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${k} names a field`) : "");
    p.flag(at, l, ["sum"]);
    if (!p.next || l.also === undefined) continue;
    if (!Array.isArray(l.also) || l.also.length === 0) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("also is a list of { by, on }, one or more") : "");
    else for (const [i, x] of l.also.entries()) {
      if (!isObj(x)) {
        p.add(`${at}.also[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a further match is { by, on }") : "");
        continue;
      }
      p.closed(`${at}.also[${i}]`, x, ["by", "on"]);
      for (const k of ["by", "on"] as const) if (!(isStr(x[k]) && WORD.test(x[k] as string))) p.add(`${at}.also[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${k} names a field`) : "");
    }
  }
}

function readDays(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("days is an object of days by name") : "");
  for (const [name, d] of Object.entries(v)) {
    const at = `${path}.${name}`;
    if (!WORD.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a day's name is a word") : "");
    if (!isObj(d)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a day is { of, zone }") : "");
      continue;
    }
    p.closed(at, d, ["of", "zone"]);
    if (!(isStr(d.of) && WORD.test(d.of))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("of names a time field, or asOf") : "");
    if (d.zone !== "at" && d.zone !== "now") p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('zone is "at" (the zone in force at that instant) or "now"') : "");
  }
}

/** The keys of a rows declaration, a nest's (with `kind`), and a union's part (with `from`). */
const ROWS_KEYS = ["from", "of", "self", "id", "look", "days", "when", "order", "state", "compute", "fields", "present", "nest", "offers"] as const;
const PART_KEYS = ["id", "look", "days", "when", "order", "state", "compute", "fields", "present", "nest", "offers"] as const;

function readRowsBody(p: Problems, path: string, v: Obj): void {
  if (v.from !== undefined && !(isStr(v.from) && NAME.test(v.from))) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("from names the kind the rows are drawn from") : "");
  p.flag(path, v, ["self"]);
  if (v.id !== undefined) p.condition(`${path}.id`, v.id);
  if (v.look !== undefined) readLooks(p, `${path}.look`, v.look);
  if (v.days !== undefined) readDays(p, `${path}.days`, v.days);
  if (v.when !== undefined) p.condition(`${path}.when`, v.when);
  if (v.order !== undefined && !isStrList(v.order)) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("order is a list of fields") : "");
  if (v.state !== undefined) readStateRules(p, `${path}.state`, v.state);
  if (v.compute !== undefined) readCompute(p, `${path}.compute`, v.compute);
  if (v.fields !== undefined && !(isStrList(v.fields) && v.fields.every((f) => WORD.test(f)) && new Set(v.fields).size === v.fields.length)) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("fields is a list of fields, each once") : "");
  if (v.present !== undefined) {
    if (!isObj(v.present)) p.add(`${path}.present`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("present is an object of conditions by field") : "");
    else for (const [f, src] of Object.entries(v.present)) {
      if (!WORD.test(f)) p.add(`${path}.present.${f}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a field's name is a word") : "");
      p.condition(`${path}.present.${f}`, src);
    }
  }
  if (v.nest !== undefined) {
    if (!isObj(v.nest)) p.add(`${path}.nest`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("nest is an object by field") : "");
    else for (const [f, n] of Object.entries(v.nest)) readNest(p, `${path}.nest.${f}`, n);
  }
  if (v.offers !== undefined) readOffers(p, `${path}.offers`, v.offers);
  if (v.of !== undefined) {
    // A union (OS-13): its parts, each from its own kind, ordered together by `order` alone; nothing else at its level.
    for (const k of ROWS_KEYS) if (k !== "of" && k !== "order" && v[k] !== undefined) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a union is its parts and their order: "${k}" belongs to a part`) : "");
    if (!Array.isArray(v.of) || v.of.length < 2) p.add(`${path}.of`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a union is a list of two parts or more") : "");
    else for (const [i, part] of v.of.entries()) {
      const at = `${path}.of[${i}]`;
      if (!isObj(part)) {
        p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a part is an object") : "");
        continue;
      }
      p.closed(at, part, ["from"], PART_KEYS);
      readRowsBody(p, at, part);
    }
  }
}

function readNest(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a nest is an object") : "");
  p.closed(path, v, ["kind"], ROWS_KEYS.filter((k) => k !== "self"));
  if (!isStr(v.kind)) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a nest names the kind it draws from") : "");
  readRowsBody(p, path, v);
}

function readRows(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("rows is an object") : "");
  p.closed(path, v, [], ROWS_KEYS);
  readRowsBody(p, path, v);
}

function readActs(p: Problems, acts: unknown): void {
  if (!isObj(acts)) return p.add("acts", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of acts by name") : "");
  for (const [name, a] of Object.entries(acts)) {
    const at = `acts.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act's name is lower-case words joined by dots") : "");
    if (!isObj(a)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act is an object") : "");
      continue;
    }
    p.closed(at, a, ["version", "on", "inputs", "effect", "consequence", "boundary", "who", "helper", "signs", "rule", "entry"], ["bodyText", "ruleFrom", "exactlyOne", "samePerson", "joint", "counter", "frame", "does"]);
    if (a.does !== undefined) readDoes(p, `${at}.does`, a.does);
    if (!Number.isInteger(a.version) || (a.version as number) < 1) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a version is a whole number from 1") : "");
    if (!isStr(a.on)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act names the object it changes") : "");
    if (!isStr(a.effect)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act names its effect") : "");
    if (!oneOf(CONSEQUENCES, a.consequence)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a consequence is one of ${CONSEQUENCES.join(", ")}`) : "");
    if (!oneOf(HELPER_MODES, a.helper)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a helper is one of ${HELPER_MODES.join(", ")}`) : "");
    if (a.boundary !== "inside") {
      if (!isObj(a.boundary)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('a boundary is "inside" or a receipt') : "");
      else {
        p.closed(`${at}.boundary`, a.boundary, ["receipt", "side"]);
        if (!isStr(a.boundary.receipt) || !oneOf(["issuer", "counterparty"], a.boundary.side)) p.add(`${at}.boundary`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a receipt names its profile and the organisation's side") : "");
      }
    }
    if (!(oneOf(WHO_WORDS, a.who) || (isStrList(a.who) && a.who.length > 0))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`who is a list of roles, or one of ${WHO_WORDS.join(", ")}`) : "");
    if (!isStrList(a.signs) || a.signs.length === 0 || !a.signs.every((s) => oneOf(SIGNERS, s)) || new Set(a.signs).size !== a.signs.length) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`signs is a non-empty list of unique signers (${SIGNERS.join(", ")})`) : "");
    }
    if (a.rule !== null && a.rule !== "procedure") p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('a rule is "procedure" or null') : "");
    if (!isStr(a.entry)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act names the entry it writes") : "");
    p.flag(at, a, ["bodyText", "samePerson", "counter", "frame"]);
    if (a.ruleFrom !== undefined && !isStr(a.ruleFrom)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("ruleFrom names an input") : "");
    if (a.exactlyOne !== undefined && !(isStrList(a.exactlyOne) && a.exactlyOne.length === 2 && a.exactlyOne[0] !== a.exactlyOne[1])) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("exactlyOne names two different inputs") : "");
    if (a.joint !== undefined && !(isStr(a.joint) && JOINT.test(a.joint))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a joint names the engine tool it asks") : "");
    if (!isObj(a.inputs)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("inputs is an object") : "");
    else {
      for (const [iname, i] of Object.entries(a.inputs)) {
        const ip = `${at}.inputs.${iname}`;
        if (!WORD.test(iname)) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an input's name is a word") : "");
        if (!isObj(i)) {
          p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an input is an object") : "");
          continue;
        }
        p.closed(ip, i, ["type"], ["kind", "kinds", "optional", "nullable", "choose", "oneOf", "starts", "fills"]);
        const types = p.next ? INPUT_TYPES_3 : INPUT_TYPES;
        if (!oneOf(types, i.type)) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (oneOf(INPUT_TYPES_3, i.type) ? NEXT_ALONE : `an input's type is one of ${types.join(", ")}`) : "");
        if (i.kind !== undefined && !isStr(i.kind)) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a kind is an object's name") : "");
        if (i.kinds !== undefined && (!isStrList(i.kinds) || i.kinds.length < 2)) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("kinds lists two or more objects") : "");
        if ((i.type === "new-id" || i.type === "id") && !isStr(i.kind)) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an id names its kind") : "");
        if (i.type === "ref" && !isStr(i.kind) && i.kinds === undefined) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a ref names its kind or kinds") : "");
        p.flag(ip, i, ["optional", "nullable"]);
        if (i.choose !== undefined) {
          if (!isObj(i.choose)) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("choose is an object") : "");
          else {
            p.closed(`${ip}.choose`, i.choose, [], p.next ? ["view", "at", "when", "exchange", "list"] : ["view", "at", "when"]);
            if (i.choose.view !== undefined && !isStr(i.choose.view)) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("view names a view") : "");
            if (i.choose.at !== undefined && !isStr(i.choose.at)) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("at names a rows field") : "");
            const c = i.choose;
            if (p.next && (c.exchange !== undefined || c.list !== undefined)) {
              if (c.exchange !== undefined && !(isStr(c.exchange) && NAME.test(c.exchange))) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("exchange names one of the exchanges declared") : "");
              if (c.list !== undefined && !(isStr(c.list) && WORD.test(c.list))) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("list is a word: the name of a list the exchange brings in") : "");
              if ([c.exchange, c.list].includes(undefined) || [c.view, c.at, c.when].some((x) => x !== undefined)) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a choice is from a view's rows, or from an exchange and its list: both of those two, and nothing beside them") : "");
            } else if (c.view === undefined && c.at === undefined) p.add(`${ip}.choose`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("choose names a view, or a rows field of the offered row") : "");
            if (i.choose.when !== undefined) p.condition(`${ip}.choose.when`, i.choose.when);
          }
        }
        if (i.oneOf !== undefined) {
          if (!isStrList(i.oneOf) || i.oneOf.length < 2) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("oneOf is a closed choice of two or more") : "");
          else if (i.type !== "label" && i.type !== "role") p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("oneOf is for a label or a role") : "");
        }
        if (i.starts !== undefined) {
          if (!Number.isInteger(i.starts) || (i.starts as number) < 0 || (i.starts as number) > 3660) p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("starts is so many days from today, 0 to 3660") : "");
          else if (i.type !== "time" && i.type !== "day") p.add(ip, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("starts is for a time or a day") : "");
        }
        if (i.fills !== undefined) {
          if (!isObj(i.fills)) p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("fills is an object") : "");
          else {
            p.closed(`${ip}.fills`, i.fills, ["from"], ["field", "next", "input"]);
            if (i.fills.from !== "row" && i.fills.from !== "parent" && i.fills.from !== "choice") p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('from is "row", "parent" or "choice"') : "");
            if ((i.fills.from === "choice") !== (i.fills.input !== undefined)) p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('input names the chosen input, with from "choice" alone') : "");
            if (i.fills.input !== undefined && !WORD.test(String(i.fills.input))) p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an input's name is a word") : "");
            if (i.fills.field !== undefined && !WORD.test(String(i.fills.field))) p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a field's name is a word") : "");
            if (i.fills.next !== undefined && (i.fills.next !== true || i.type !== "version")) p.add(`${ip}.fills`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("next is true, on a version alone") : "");
          }
        }
      }
    }
  }
}

/** A path through an act's inputs and the refs they name: words joined by dots. */
const ACT_PATH = /^[a-z][a-zA-Z]*(?:\.[a-z][a-zA-Z]*)*$/;
/** A refusal's code: upper-case words joined by underscores. */
const CODE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
/** A developer's sentence: one line of plain words, never empty. */
const SAYS_MAX = 240;
const says = (v: unknown): boolean => typeof v === "string" && v.trim() === v && v.length > 0 && v.length <= SAYS_MAX && !/[\u0000-\u001f\u007f]/.test(v);

/** Where a written value comes from (OS-13, 3 of 4): null, an input, a path, or one of the act's words. */
function readSets(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("sets is an object of fields") : "");
  for (const [f, src] of Object.entries(v)) {
    const at = `${path}.${f}`;
    if (!WORD.test(f)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a field's name is a word") : "");
    if (src === null) continue;
    if (!isObj(src)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a value is null, an input, a path or one of the act's words") : "");
      continue;
    }
    if ("input" in src) {
      p.closed(at, src, ["input"], ["keep", "else"]);
      if (!isStr(src.input) || !WORD.test(src.input)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an input's name is a word") : "");
      p.flag(at, src, ["keep"]);
      if (src.else !== undefined && !(isStr(src.else) && ACT_PATH.test(src.else))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("else is a path") : "");
      if (src.keep !== undefined && src.else !== undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("keep or else, never both") : "");
    } else if ("path" in src) {
      p.closed(at, src, ["path"]);
      if (!(isStr(src.path) && ACT_PATH.test(src.path))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a path is words joined by dots") : "");
    } else if ("act" in src) {
      p.closed(at, src, ["act"]);
      if (!oneOf(ACT_WORDS, src.act)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the act's words are ${ACT_WORDS.join(", ")}`) : "");
    } else p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a value is null, an input, a path or one of the act's words") : "");
  }
}

function readStatesIn(p: Problems, path: string, v: unknown): void {
  if (!isStrList(v) || v.length === 0) p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("in is a list of states") : "");
}

/** What an act does, declared (OS-13, 3 of 4): closed at every level. */
function readDoes(p: Problems, path: string, d: unknown): void {
  if (!isObj(d)) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("does is an object") : "");
  p.closed(path, d, [], ["work", "checks", "sets", "also", "alone"]);
  if (d.work !== undefined) {
    const w = d.work;
    if (!isObj(w)) p.add(`${path}.work`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("work opens, or names the work it acts on") : "");
    else if ("opens" in w) {
      p.closed(`${path}.work`, w, ["opens"]);
      if (!isObj(w.opens)) p.add(`${path}.work.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("opens is an object") : "");
      else {
        p.closed(`${path}.work.opens`, w.opens, ["id", "procedure", "title"], ["thing"]);
        for (const k of ["id", "procedure", "title"]) if (!(isStr(w.opens[k]) && WORD.test(w.opens[k] as string))) p.add(`${path}.work.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${k} names an input`) : "");
        if (w.opens.thing !== undefined && !(isStr(w.opens.thing) && ACT_PATH.test(w.opens.thing))) p.add(`${path}.work.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("thing is a path") : "");
      }
    } else {
      p.closed(`${path}.work`, w, ["on"], ["closes"]);
      if (!(isStr(w.on) && ACT_PATH.test(w.on))) p.add(`${path}.work`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("on is a path to the work") : "");
      p.flag(`${path}.work`, w, ["closes"]);
    }
  }
  if (d.checks !== undefined) {
    if (!Array.isArray(d.checks) || d.checks.length === 0) p.add(`${path}.checks`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("checks is a list") : "");
    else
      for (const [i, c] of d.checks.entries()) {
        const at = `${path}.checks[${i}]`;
        if (!isObj(c)) {
          p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a check is an object") : "");
          continue;
        }
        const refuses = (): void => {
          if (!(isStr(c.refuse) && CODE.test(c.refuse))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("refuse is a refusal's code") : "");
          if (!says(c.says)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`says is one line of words, 1 to ${SAYS_MAX} characters`) : "");
        };
        if ("state" in c) {
          p.closed(at, c, ["state", "in", "refuse", "says"]);
          if (!(isStr(c.state) && ACT_PATH.test(c.state))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("state is a path") : "");
          readStatesIn(p, at, c.in);
          refuses();
        } else if ("same" in c) {
          p.closed(at, c, ["same", "as", "refuse", "says"]);
          if (!(isStr(c.same) && ACT_PATH.test(c.same)) || !(isStr(c.as) && ACT_PATH.test(c.as))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("same and as are paths") : "");
          refuses();
        } else if ("named" in c) {
          p.closed(at, c, ["named", "refuse", "says"]);
          if (!(isStr(c.named) && WORD.test(c.named))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("named is a field") : "");
          refuses();
        } else if ("shape" in c) {
          p.closed(at, c, ["input", "shape", "refuse", "says"], ["prefix"]);
          if (!(isStr(c.input) && WORD.test(c.input))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("input names an input") : "");
          const shapes = p.next ? SHAPES_3 : SHAPES;
          if (!oneOf(shapes, c.shape)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a shape is one of ${shapes.join(", ")}`) : "");
          if ((c.shape === "foreign-id") !== (c.prefix !== undefined)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a prefix comes with a foreign id, and only with one (never with a foreign ULID)") : "");
          if (c.prefix !== undefined && !(isStr(c.prefix) && /^[a-z]{2,8}$/.test(c.prefix))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a prefix is 2 to 8 lower-case letters") : "");
          refuses();
        } else if ("unique" in c) {
          p.closed(at, c, ["unique", "refuse", "says"]);
          if (!(isStr(c.unique) && WORD.test(c.unique))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("unique names a field") : "");
          refuses();
        } else if ("work" in c) {
          p.closed(at, c, ["work"]);
          if (c.work !== "moving" && c.work !== "unstopped") p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('work is "moving" or "unstopped"') : "");
        } else if ("samePerson" in c) {
          p.closed(at, c, ["samePerson", "says"]);
          if (!(isStr(c.samePerson) && WORD.test(c.samePerson))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("samePerson names a seat input") : "");
          if (!isObj(c.says)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("says is a sentence for each of HANDOFF_TO_SELF, CHECK_SAME_PERSON and ENTRY_SHAPE") : "");
          else {
            p.closed(`${at}.says`, c.says, ["HANDOFF_TO_SELF", "CHECK_SAME_PERSON", "ENTRY_SHAPE"]);
            for (const v of Object.values(c.says)) if (!says(v)) p.add(`${at}.says`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`each is one line of words, 1 to ${SAYS_MAX} characters`) : "");
          }
        } else if ("accepted" in c) {
          p.closed(at, c, ["accepted", "of", "refuse", "says"]);
          if (!(isStr(c.accepted) && WORD.test(c.accepted))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("accepted names an input") : "");
          if (!(isStr(c.of) && WORD.test(c.of))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("of names a ref input") : "");
          refuses();
        } else p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a check is one of state, same, named, a shape, unique, work, samePerson or accepted") : "");
      }
  }
  if (d.sets !== undefined) readSets(p, `${path}.sets`, d.sets);
  if (d.also !== undefined) {
    if (!Array.isArray(d.also) || d.also.length === 0) p.add(`${path}.also`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("also is a list") : "");
    else
      for (const [i, x] of d.also.entries()) {
        const at = `${path}.also[${i}]`;
        if (!isObj(x)) {
          p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an also is an object") : "");
          continue;
        }
        if ("makes" in x) {
          p.closed(at, x, ["makes", "id", "sets"]);
          if (x.makes !== "thing") p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ('makes is "thing": the one object of the core another manifest makes') : "");
          if (!(isStr(x.id) && WORD.test(x.id))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("id names an input") : "");
          readSets(p, `${at}.sets`, x.sets);
        } else {
          p.closed(at, x, ["at"], ["in", "state", "sets"]);
          if (!(isStr(x.at) && ACT_PATH.test(x.at))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("at is a path") : "");
          if (x.in !== undefined) readStatesIn(p, at, x.in);
          if (x.state !== undefined && !isStr(x.state)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("state names a state") : "");
          if (x.sets !== undefined) readSets(p, `${at}.sets`, x.sets);
          if (x.state === undefined && x.sets === undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an also moves its object, or writes to it") : "");
        }
      }
  }
  if (d.alone !== undefined && !(isStr(d.alone) && NAME.test(d.alone))) p.add(`${path}.alone`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("alone names an act") : "");
}

function readFollows(p: Problems, path: string, v: unknown): void {
  if (!Array.isArray(v) || v.length === 0) return p.add(path, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("follows is a list") : "");
  for (const [i, f] of v.entries()) {
    const at = `${path}[${i}]`;
    if (!isObj(f)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a follow is an object") : "");
      continue;
    }
    p.closed(at, f, ["act", "at", "sets"], ["in"]);
    if (!(isStr(f.act) && NAME.test(f.act))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("act names an act") : "");
    if (!(isStr(f.at) && WORD.test(f.at))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("at names a ref field") : "");
    if (f.in !== undefined) readStatesIn(p, at, f.in);
    readSets(p, `${at}.sets`, f.sets);
  }
}

function readObjects(p: Problems, objects: unknown): void {
  if (!isObj(objects)) return p.add("objects", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of objects by name") : "");
  for (const [name, o] of Object.entries(objects)) {
    const at = `objects.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object's name is lower-case words") : "");
    if (!isObj(o)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object is an object") : "");
      continue;
    }
    p.closed(at, o, ["about", "fields", "states", "moves", "term"], ["id", "subject", "over", "madeBy", "madeAt", "readers", "follows", "engine"]);
    if (o.follows !== undefined) readFollows(p, `${at}.follows`, o.follows);
    if (o.engine !== undefined) {
      // What it stands for at the engine (OS-13, 4 of 4): one of two closed forms, each naming its fields.
      if (!isObj(o.engine)) p.add(`${at}.engine`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("engine is an object") : "");
      else if ("engagement" in o.engine) {
        p.closed(`${at}.engine`, o.engine, ["engagement"]);
        if (!(isStr(o.engine.engagement) && WORD.test(o.engine.engagement))) p.add(`${at}.engine`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("engagement names the field holding the engagement's id") : "");
      } else {
        p.closed(`${at}.engine`, o.engine, ["milestones", "of"]);
        if (!(isStr(o.engine.milestones) && WORD.test(o.engine.milestones))) p.add(`${at}.engine`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("milestones names the field holding a milestone's id") : "");
        if (!(isStr(o.engine.of) && WORD.test(o.engine.of))) p.add(`${at}.engine`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("of names the ref field naming the engagement") : "");
      }
    }
    if (!oneOf(ABOUT, o.about)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`about is one of ${ABOUT.join(", ")} — never a person`) : "");
    if (o.id !== undefined && (!isStr(o.id) || !/^[a-z]{2,8}$/.test(o.id))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an id prefix is 2 to 8 lower-case letters") : "");
    if (!isStrList(o.states)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("states is a list of names") : "");
    if (!isStrList(o.moves)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("moves is a list of `from -> to`") : "");
    if (!isStr(o.term)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object says how long it is kept") : "");
    if (o.subject !== undefined && !isStr(o.subject)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("subject names a field") : "");
    if (o.over !== undefined && !isStrList(o.over)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("over is a list of states") : "");
    if (o.madeBy !== undefined) {
      if (!isObj(o.madeBy)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("madeBy is an object of acts by state") : "");
      else for (const [s, acts] of Object.entries(o.madeBy)) if (!isStrList(acts) || acts.length === 0) p.add(`${at}.madeBy.${s}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a state's makers are a list of acts") : "");
    }
    if (o.madeAt !== undefined) {
      if (!isObj(o.madeAt)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("madeAt is an object of time fields by act") : "");
      else for (const [a, f] of Object.entries(o.madeAt)) if (!isStr(f)) p.add(`${at}.madeAt.${a}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an act's moment is one of the object's time fields") : "");
    }
    if (o.readers !== undefined) readReaders(p, `${at}.readers`, o.readers);
    if (!isObj(o.fields)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("fields is an object") : "");
    else {
      for (const [fname, f] of Object.entries(o.fields)) {
        const fp = `${at}.fields.${fname}`;
        if (!WORD.test(fname)) p.add(fp, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a field's name is a word") : "");
        if (!isObj(f)) {
          p.add(fp, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a field is an object") : "");
          continue;
        }
        p.closed(fp, f, ["type"], ["kind", "kinds", "readers"]);
        const types = p.next ? FIELD_TYPES_3 : FIELD_TYPES;
        if (!oneOf(types, f.type)) p.add(fp, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (oneOf(FIELD_TYPES_3, f.type) ? NEXT_ALONE : `a field's type is one of ${types.join(", ")}`) : "");
        if ((f.type === "ref" || f.type === "rows") && !isStr(f.kind) && f.kinds === undefined) p.add(fp, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a ref or rows names its kind") : "");
        if (f.readers !== undefined) readReaders(p, `${fp}.readers`, f.readers);
      }
    }
  }
}

function readViews(p: Problems, views: unknown): void {
  if (!isObj(views)) return p.add("views", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of views by name") : "");
  for (const [name, v] of Object.entries(views)) {
    const at = `views.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a view's name is lower-case words") : "");
    if (!isObj(v)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a view is an object") : "");
      continue;
    }
    p.closed(at, v, ["kind", "object", "fields", "groupBy", "acts", "params", "readers"], ["frame", "opens", "whenEmpty", "exchanges", "slots", "rows", "offer", "live"]);
    if (!oneOf(VIEW_KINDS, v.kind)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a view's kind is one of ${VIEW_KINDS.join(", ")}`) : "");
    if (!isStr(v.object)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a view names its object") : "");
    if (!isStrList(v.fields)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("fields is a list of the object's fields") : "");
    if (typeof v.groupBy !== "string") p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a view says what it groups by") : "");
    if (!isStrList(v.acts) && !(Array.isArray(v.acts) && v.acts.length === 0)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("acts is a list") : "");
    if (!isStrList(v.params) && !(Array.isArray(v.params) && v.params.length === 0)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("params is a list") : "");
    readReaders(p, `${at}.readers`, v.readers);
    p.flag(at, v, ["frame", "live"]);
    if (v.opens !== undefined) {
      if (!isObj(v.opens)) p.add(`${at}.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("opens is an object") : "");
      else {
        p.closed(`${at}.opens`, v.opens, ["view", "with"], ["from"]);
        if (!isStr(v.opens.view) || !isStr(v.opens.with)) p.add(`${at}.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("opens names a view and the param it takes") : "");
        if (v.opens.from !== undefined && !isStr(v.opens.from)) p.add(`${at}.opens`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("from names a field") : "");
      }
    }
    if (v.whenEmpty !== undefined && !isStrList(v.whenEmpty)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("whenEmpty is a list of acts") : "");
    if (v.exchanges !== undefined && !isStrList(v.exchanges)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("exchanges is a list") : "");
    if (v.offer !== undefined && !isStrList(v.offer)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("offer is a list of acts (OS-13)") : "");
    if (v.slots !== undefined) {
      if (!isObj(v.slots)) p.add(`${at}.slots`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("slots is an object") : "");
      else {
        p.closed(`${at}.slots`, v.slots, ["what"], ["who", "since", "by", "waitsOn"]);
        for (const [s, f] of Object.entries(v.slots)) if (!isStr(f)) p.add(`${at}.slots.${s}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a slot names a field") : "");
      }
    }
    if (v.kind === "queue" && v.slots === undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a queue view declares its slots (§7.4)") : "");
    if (v.rows !== undefined) readRows(p, `${at}.rows`, v.rows);
  }
}

function readTotals(p: Problems, totals: unknown): void {
  if (!isObj(totals)) return p.add("totals", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of totals by name") : "");
  for (const [name, t] of Object.entries(totals)) {
    const at = `totals.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a total's name is lower-case words") : "");
    if (!isObj(t)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a total is an object") : "");
      continue;
    }
    p.closed(at, t, ["counts", "at", "time", "by"], p.next ? ["when", "keys", "sum", "together"] : ["when", "keys"]);
    if (!isStr(t.counts) || !isStr(t.at)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a total names what it counts and when") : "");
    // OS-13, 2 of 4: the time field that says when, an optional condition, and the path each grouping counts by.
    if (!isStr(t.time)) p.add(`${at}.time`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a total names the time field that says when each row was counted") : "");
    if (t.when !== undefined && !isStr(t.when)) p.add(`${at}.when`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a condition is FEEL, as words") : "");
    if (t.keys !== undefined) {
      if (!isObj(t.keys)) p.add(`${at}.keys`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("keys are an object: for a grouping, the path through refs it counts by") : "");
      else for (const [g, path] of Object.entries(t.keys)) if (!isStr(path)) p.add(`${at}.keys.${g}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a key is a path through refs, as words") : "");
    }
    if (!isStrList(t.by) || t.by.length === 0) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a total names what it may group by") : "");
    else for (const g of t.by) if (!(p.next ? NAME : WORD).test(g)) p.add(`${at}.by`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`"${g}" is a grouping's name, as words`) : "");
    if (!p.next) continue;
    if (t.sum !== undefined) {
      if (!isObj(t.sum)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("sum is { of }, or { of, in } for an amount and its currency") : "");
      else {
        p.closed(`${at}.sum`, t.sum, ["of"], ["in"]);
        for (const k of ["of", "in"] as const) if (t.sum[k] !== undefined && !(isStr(t.sum[k]) && WORD.test(t.sum[k] as string))) p.add(`${at}.sum`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`${k} names a field`) : "");
      }
    }
    if (t.together !== undefined && !(Array.isArray(t.together) && t.together.length > 0 && t.together.every((x) => isStrList(x) && x.length === 2 && x[0] !== x[1]))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("together is a list of pairs of groupings, one or more, two different ones in each") : "");
  }
}

function readRoles(p: Problems, roles: unknown): void {
  if (!isObj(roles)) return p.add("roles", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of roles by name") : "");
  for (const [name, r] of Object.entries(roles)) {
    const at = `roles.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a role's name is lower-case words") : "");
    if (!isObj(r)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a role is an object") : "");
      continue;
    }
    p.closed(at, r, ["acts"], p.next ? ["usually"] : []);
    if (!isStrList(r.acts) || r.acts.length === 0) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a role is a bundle of acts") : "");
    if (p.next && r.usually !== undefined && !(isStrList(r.usually) && r.usually.length > 0 && new Set(r.usually).size === r.usually.length)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("usually is a list of roles, each once") : "");
  }
}

function readSettings(p: Problems, settings: unknown): void {
  if (!isObj(settings)) return p.add("settings", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of settings by name") : "");
  for (const [name, s] of Object.entries(settings)) {
    const at = `settings.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a setting's name is lower-case words") : "");
    if (!isObj(s)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a setting is an object") : "");
      continue;
    }
    p.closed(at, s, ["topic", "act", "view"]);
    if (!oneOf(SETTING_TOPICS, s.topic)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`a topic is one of ${SETTING_TOPICS.join(", ")} — in the business's words, never by part`) : "");
    if (!isStr(s.act)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a setting names the act that changes it") : "");
    if (!isStr(s.view)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a setting names the view that shows it") : "");
  }
}

function readSetup(p: Problems, setup: unknown): void {
  if (!isObj(setup)) return p.add("setup", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of steps by name") : "");
  for (const [name, s] of Object.entries(setup)) {
    const at = `setup.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a step's name is lower-case words") : "");
    if (!isObj(s)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a step is an object") : "");
      continue;
    }
    p.closed(at, s, ["done"], ["act", "view", "after"]);
    if (s.act === undefined && s.view === undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a step names the act or the view that finishes it") : "");
    if (s.act !== undefined && !isStr(s.act)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("act names an act") : "");
    if (s.view !== undefined && !isStr(s.view)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("view names a view") : "");
    if (s.after !== undefined && !isStr(s.after)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("after names a step") : "");
    if (!isObj(s.done)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("done is { view, when }") : "");
    else {
      p.closed(`${at}.done`, s.done, ["view", "when"]);
      if (!isStr(s.done.view)) p.add(`${at}.done`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("done names the view it reads") : "");
      p.condition(`${at}.done.when`, s.done.when);
    }
  }
}

function readWordHashes(p: Problems, words: unknown): void {
  if (!isObj(words)) return p.add("words", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object: each language's words document, by its hash") : "");
  p.closed("words", words, LANGUAGES);
  for (const l of LANGUAGES) if (typeof words[l] !== "string" || !HEX64.test(words[l] as string)) p.add(`words.${l}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a words document's SHA-256, in lower-case hex") : "");
}

export type ReadResult = { readonly ok: true; readonly manifest: Manifest } | { readonly ok: false; readonly problems: readonly string[] };

/** A refusal's code, as a part raises it; and the key of its words, which several codes may share. */
const REFUSAL_CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
const REFUSAL_KEY = /^refusal\.[a-z0-9]+(-[a-z0-9]+)*$/;

function readRefusals(p: Problems, refusals: unknown): void {
  if (!isObj(refusals)) return p.add("refusals", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of words keys by code") : "");
  for (const [code, key] of Object.entries(refusals)) {
    if (!REFUSAL_CODE.test(code)) p.add(`refusals.${code}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a code is capitals, digits and underscores, as a part raises it") : "");
    if (typeof key !== "string" || !REFUSAL_KEY.test(key)) p.add(`refusals.${code}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a refusal's words are keyed refusal.<words>") : "");
  }
}

/** An exchange's file name: lower-case words, ending in its format's extension. */
const FILE = /^[a-z0-9]+(?:-[a-z0-9]+)*\.(csv|ics)$/;

/** The files exchanges write (OS-13, 4 of 4): rows as a view's, and how the frame writes them. */
function readExports(p: Problems, v: unknown): void {
  if (!isObj(v)) return p.add("exports", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an object of exchanges' files by the exchange's name") : "");
  for (const [name, x] of Object.entries(v)) {
    const at = `exports.${name}`;
    if (!NAME.test(name)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an exchange's name is lower-case words") : "");
    if (!isObj(x)) {
      p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an exchange's file is an object") : "");
      continue;
    }
    p.closed(at, x, ["as", "file", "object", "fields", "rows"], ["columns", "calendar", "live"]);
    if (!oneOf(EXPORT_FORMATS, x.as)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`as is one of ${EXPORT_FORMATS.join(", ")}`) : "");
    const file = isStr(x.file) ? FILE.exec(x.file) : null;
    if (file === null || file[1] !== x.as) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("file is lower-case words, ending in its format's extension") : "");
    if (!(isStr(x.object) && NAME.test(x.object))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an exchange's file names its object") : "");
    if (!isStrList(x.fields)) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("fields is a list of the object's fields") : "");
    readRows(p, `${at}.rows`, x.rows);
    p.flag(at, x, ["live"]);
    if (x.as === "csv") {
      if (x.calendar !== undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a calendar names an iCalendar feed, never a CSV file") : "");
      if (!Array.isArray(x.columns) || x.columns.length === 0) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a CSV file's columns are a list") : "");
      else
        for (const [i, c] of x.columns.entries()) {
          if (!isObj(c)) {
            p.add(`${at}.columns[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a column is an object") : "");
            continue;
          }
          p.closed(`${at}.columns[${i}]`, c, ["column", "is"]);
          if (!(isStr(c.column) && WORD.test(c.column))) p.add(`${at}.columns[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a column's header is a word") : "");
          if (!(isStr(c.is) && /^[a-z][a-zA-Z]*(\.(id|title))?$/.test(c.is))) p.add(`${at}.columns[${i}]`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("is names id, state, a field, or a ref's id or title") : "");
        }
    } else if (x.as === "ics") {
      if (x.columns !== undefined) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("columns are a CSV file's, never an iCalendar feed's") : "");
      if (!(isStr(x.calendar) && /^[\x20-\x7e]{1,120}$/.test(x.calendar))) p.add(at, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("calendar is the feed's PRODID: printable ASCII, 1 to 120 characters") : "");
    }
  }
}

/**
 * Read a manifest strictly: its shape, closed at every level. The floor's lints are `lintManifest`'s.
 *
 * `formats` is what the caller takes, and the first format alone where it does not say (OS-M1): a host works out what a
 * manifest declares by code of its own, so one that does not know the second format's parts would pass over them in
 * silence. It names both, `MANIFEST_FORMATS`, once it can.
 */
export function readManifest(value: unknown, formats: readonly ManifestFormat[] = [MANIFEST_FORMAT]): ReadResult {
  const taken = MANIFEST_FORMATS.filter((f) => formats.includes(f));
  const p = new Problems(isObj(value) && value.format === MANIFEST_FORMAT_3);
  if (!isObj(value)) return { ok: false, problems: ["a manifest is an object"] };
  p.closed("manifest", value, ["format", "id", "version", "kind", "publisher", "requires", "objects", "acts", "roles", "views", "totals", "words"], ["settings", "setup", "devices", "exchanges", "exports", "refusals"]);
  if (!oneOf(taken, value.format)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`the format is ${taken.join(" or ")}`) : "");
  if (!isStr(value.id) || !NAME.test(value.id)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("an id is lower-case words") : "");
  if (!Number.isInteger(value.version) || (value.version as number) < 1) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a version is a whole number from 1") : "");
  if (value.kind !== "module" && value.kind !== "cartridge") p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a manifest is a module or a cartridge") : "");
  if (!isStr(value.publisher)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("a manifest names its publisher") : "");
  if (!isStrList(value.requires) && !(Array.isArray(value.requires) && value.requires.length === 0)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("requires is a list of id@version") : "");
  if (value.devices !== undefined && !isStrList(value.devices) && !(Array.isArray(value.devices) && value.devices.length === 0)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("devices is a list") : "");
  if (value.exchanges !== undefined && !isStrList(value.exchanges)) p.add("manifest", (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("exchanges is a list") : "");
  readObjects(p, value.objects);
  readActs(p, value.acts);
  readRoles(p, value.roles);
  readViews(p, value.views);
  readTotals(p, value.totals);
  if (value.settings !== undefined) readSettings(p, value.settings);
  if (value.setup !== undefined) readSetup(p, value.setup);
  if (value.refusals !== undefined) readRefusals(p, value.refusals);
  if (value.exports !== undefined) readExports(p, value.exports);
  readWordHashes(p, value.words);
  if (isObj(value.views)) for (const [name, v] of Object.entries(value.views)) if (isObj(v) && typeof v.groupBy === "string" && !oneOf(GROUPINGS, v.groupBy) && !WORD.test(v.groupBy)) p.add(`views.${name}`, (typeof KASH_DIAG === "undefined") || KASH_DIAG ? (`groupBy is one of ${GROUPINGS.join(", ")}, or an object's kind`) : "");
  return p.list.length > 0 ? { ok: false, problems: p.list } : { ok: true, manifest: value as unknown as Manifest };
}

/** The act a manifest declares under a name, or null. */
export function actOf(m: Manifest, name: string): ActDecl | null {
  return Object.prototype.hasOwnProperty.call(m.acts, name) ? m.acts[name]! : null;
}
