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
  FIELD_TYPES,
  GROUPINGS,
  HELPER_MODES,
  INPUT_TYPES,
  LANGUAGES,
  MANIFEST_FORMAT,
  type Manifest,
  SETTING_TOPICS,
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

class Problems {
  readonly list: string[] = [];
  add(path: string, problem: string): void {
    this.list.push(`${path}: ${problem}`);
  }
  closed(path: string, o: Obj, required: readonly string[], optional: readonly string[] = []): void {
    for (const k of required) if (!(k in o)) this.add(path, `"${k}" is required`);
    for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) this.add(path, `"${k}" is not in the format`);
  }
  flag(path: string, o: Obj, keys: readonly string[]): void {
    for (const k of keys) if (o[k] !== undefined && o[k] !== true) this.add(path, `${k} is true or absent`);
  }
  condition(path: string, v: unknown): void {
    if (typeof v !== "string" || v.trim().length === 0 || v.length > CONDITION_MAX) this.add(path, "a condition is one FEEL expression, at most 2 KiB");
  }
}

function readReaders(p: Problems, path: string, v: unknown): void {
  if (v === "every-seat") return;
  if (isObj(v) && Object.keys(v).join() === "holding" && isStr(v.holding)) return;
  p.add(path, 'readers is "every-seat" or { holding: <act> }');
}

function readStateRules(p: Problems, path: string, v: unknown): void {
  if (!Array.isArray(v)) return p.add(path, "state is a list of { is, when }, first match wins");
  for (const [i, r] of v.entries()) {
    if (!isObj(r)) {
      p.add(`${path}[${i}]`, "a state rule is an object");
      continue;
    }
    p.closed(`${path}[${i}]`, r, ["is", "when"]);
    if (!isStr(r.is)) p.add(`${path}[${i}]`, "is names a state");
    p.condition(`${path}[${i}].when`, r.when);
  }
}

function readCompute(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, "compute is an object of conditions by field");
  for (const [f, src] of Object.entries(v)) {
    if (!WORD.test(f)) p.add(`${path}.${f}`, "a computed field's name is a word");
    p.condition(`${path}.${f}`, src);
  }
}

function readNest(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, "a nest is an object");
  p.closed(path, v, ["kind"], ["when", "order", "state", "compute"]);
  if (!isStr(v.kind)) p.add(path, "a nest names the kind it draws from");
  if (v.when !== undefined) p.condition(`${path}.when`, v.when);
  if (v.order !== undefined && !isStrList(v.order)) p.add(path, "order is a list of fields");
  if (v.state !== undefined) readStateRules(p, `${path}.state`, v.state);
  if (v.compute !== undefined) readCompute(p, `${path}.compute`, v.compute);
}

function readRows(p: Problems, path: string, v: unknown): void {
  if (!isObj(v)) return p.add(path, "rows is an object");
  p.closed(path, v, [], ["when", "order", "state", "compute", "nest"]);
  if (v.when !== undefined) p.condition(`${path}.when`, v.when);
  if (v.order !== undefined && !isStrList(v.order)) p.add(path, "order is a list of fields");
  if (v.state !== undefined) readStateRules(p, `${path}.state`, v.state);
  if (v.compute !== undefined) readCompute(p, `${path}.compute`, v.compute);
  if (v.nest !== undefined) {
    if (!isObj(v.nest)) p.add(`${path}.nest`, "nest is an object by field");
    else for (const [f, n] of Object.entries(v.nest)) readNest(p, `${path}.nest.${f}`, n);
  }
}

function readActs(p: Problems, acts: unknown): void {
  if (!isObj(acts)) return p.add("acts", "an object of acts by name");
  for (const [name, a] of Object.entries(acts)) {
    const at = `acts.${name}`;
    if (!NAME.test(name)) p.add(at, "an act's name is lower-case words joined by dots");
    if (!isObj(a)) {
      p.add(at, "an act is an object");
      continue;
    }
    p.closed(at, a, ["version", "on", "inputs", "effect", "consequence", "boundary", "who", "helper", "signs", "rule", "entry"], ["bodyText", "ruleFrom", "exactlyOne", "samePerson", "joint", "counter", "frame"]);
    if (!Number.isInteger(a.version) || (a.version as number) < 1) p.add(at, "a version is a whole number from 1");
    if (!isStr(a.on)) p.add(at, "an act names the object it changes");
    if (!isStr(a.effect)) p.add(at, "an act names its effect");
    if (!oneOf(CONSEQUENCES, a.consequence)) p.add(at, `a consequence is one of ${CONSEQUENCES.join(", ")}`);
    if (!oneOf(HELPER_MODES, a.helper)) p.add(at, `a helper is one of ${HELPER_MODES.join(", ")}`);
    if (a.boundary !== "inside") {
      if (!isObj(a.boundary)) p.add(at, 'a boundary is "inside" or a receipt');
      else {
        p.closed(`${at}.boundary`, a.boundary, ["receipt", "side"]);
        if (!isStr(a.boundary.receipt) || !oneOf(["issuer", "counterparty"], a.boundary.side)) p.add(`${at}.boundary`, "a receipt names its profile and the organisation's side");
      }
    }
    if (!(oneOf(WHO_WORDS, a.who) || (isStrList(a.who) && a.who.length > 0))) p.add(at, `who is a list of roles, or one of ${WHO_WORDS.join(", ")}`);
    if (!isStrList(a.signs) || a.signs.length === 0) p.add(at, "an act names who signs");
    if (a.rule !== null && a.rule !== "procedure") p.add(at, 'a rule is "procedure" or null');
    if (!isStr(a.entry)) p.add(at, "an act names the entry it writes");
    p.flag(at, a, ["bodyText", "samePerson", "counter", "frame"]);
    if (a.ruleFrom !== undefined && !isStr(a.ruleFrom)) p.add(at, "ruleFrom names an input");
    if (a.exactlyOne !== undefined && !(isStrList(a.exactlyOne) && a.exactlyOne.length === 2 && a.exactlyOne[0] !== a.exactlyOne[1])) p.add(at, "exactlyOne names two different inputs");
    if (a.joint !== undefined && !(isStr(a.joint) && JOINT.test(a.joint))) p.add(at, "a joint names the engine tool it asks");
    if (!isObj(a.inputs)) p.add(at, "inputs is an object");
    else {
      for (const [iname, i] of Object.entries(a.inputs)) {
        const ip = `${at}.inputs.${iname}`;
        if (!WORD.test(iname)) p.add(ip, "an input's name is a word");
        if (!isObj(i)) {
          p.add(ip, "an input is an object");
          continue;
        }
        p.closed(ip, i, ["type"], ["kind", "kinds", "optional", "nullable", "choose", "oneOf", "starts", "fills"]);
        if (!oneOf(INPUT_TYPES, i.type)) p.add(ip, `an input's type is one of ${INPUT_TYPES.join(", ")}`);
        if (i.kind !== undefined && !isStr(i.kind)) p.add(ip, "a kind is an object's name");
        if (i.kinds !== undefined && (!isStrList(i.kinds) || i.kinds.length < 2)) p.add(ip, "kinds lists two or more objects");
        if ((i.type === "new-id" || i.type === "id") && !isStr(i.kind)) p.add(ip, "an id names its kind");
        if (i.type === "ref" && !isStr(i.kind) && i.kinds === undefined) p.add(ip, "a ref names its kind or kinds");
        p.flag(ip, i, ["optional", "nullable"]);
        if (i.choose !== undefined) {
          if (!isObj(i.choose)) p.add(`${ip}.choose`, "choose is an object");
          else {
            p.closed(`${ip}.choose`, i.choose, [], ["view", "at", "when"]);
            if (i.choose.view !== undefined && !isStr(i.choose.view)) p.add(`${ip}.choose`, "view names a view");
            if (i.choose.at !== undefined && !isStr(i.choose.at)) p.add(`${ip}.choose`, "at names a rows field");
            if (i.choose.view === undefined && i.choose.at === undefined) p.add(`${ip}.choose`, "choose names a view, or a rows field of the offered row");
            if (i.choose.when !== undefined) p.condition(`${ip}.choose.when`, i.choose.when);
          }
        }
        if (i.oneOf !== undefined) {
          if (!isStrList(i.oneOf) || i.oneOf.length < 2) p.add(ip, "oneOf is a closed choice of two or more");
          else if (i.type !== "label" && i.type !== "role") p.add(ip, "oneOf is for a label or a role");
        }
        if (i.starts !== undefined) {
          if (!Number.isInteger(i.starts) || (i.starts as number) < 0 || (i.starts as number) > 3660) p.add(ip, "starts is so many days from today, 0 to 3660");
          else if (i.type !== "time" && i.type !== "day") p.add(ip, "starts is for a time or a day");
        }
        if (i.fills !== undefined) {
          if (!isObj(i.fills)) p.add(`${ip}.fills`, "fills is an object");
          else {
            p.closed(`${ip}.fills`, i.fills, ["from"], ["field", "next", "input"]);
            if (i.fills.from !== "row" && i.fills.from !== "parent" && i.fills.from !== "choice") p.add(`${ip}.fills`, 'from is "row", "parent" or "choice"');
            if ((i.fills.from === "choice") !== (i.fills.input !== undefined)) p.add(`${ip}.fills`, 'input names the chosen input, with from "choice" alone');
            if (i.fills.input !== undefined && !WORD.test(String(i.fills.input))) p.add(`${ip}.fills`, "an input's name is a word");
            if (i.fills.field !== undefined && !WORD.test(String(i.fills.field))) p.add(`${ip}.fills`, "a field's name is a word");
            if (i.fills.next !== undefined && (i.fills.next !== true || i.type !== "version")) p.add(`${ip}.fills`, "next is true, on a version alone");
          }
        }
      }
    }
  }
}

function readObjects(p: Problems, objects: unknown): void {
  if (!isObj(objects)) return p.add("objects", "an object of objects by name");
  for (const [name, o] of Object.entries(objects)) {
    const at = `objects.${name}`;
    if (!NAME.test(name)) p.add(at, "an object's name is lower-case words");
    if (!isObj(o)) {
      p.add(at, "an object is an object");
      continue;
    }
    p.closed(at, o, ["about", "fields", "states", "moves", "term"], ["id", "subject", "over", "madeBy", "madeAt", "readers"]);
    if (!oneOf(ABOUT, o.about)) p.add(at, `about is one of ${ABOUT.join(", ")} — never a person`);
    if (o.id !== undefined && (!isStr(o.id) || !/^[a-z]{2,8}$/.test(o.id))) p.add(at, "an id prefix is 2 to 8 lower-case letters");
    if (!isStrList(o.states)) p.add(at, "states is a list of names");
    if (!isStrList(o.moves)) p.add(at, "moves is a list of `from -> to`");
    if (!isStr(o.term)) p.add(at, "an object says how long it is kept");
    if (o.subject !== undefined && !isStr(o.subject)) p.add(at, "subject names a field");
    if (o.over !== undefined && !isStrList(o.over)) p.add(at, "over is a list of states");
    if (o.madeBy !== undefined) {
      if (!isObj(o.madeBy)) p.add(at, "madeBy is an object of acts by state");
      else for (const [s, acts] of Object.entries(o.madeBy)) if (!isStrList(acts) || acts.length === 0) p.add(`${at}.madeBy.${s}`, "a state's makers are a list of acts");
    }
    if (o.madeAt !== undefined) {
      if (!isObj(o.madeAt)) p.add(at, "madeAt is an object of time fields by act");
      else for (const [a, f] of Object.entries(o.madeAt)) if (!isStr(f)) p.add(`${at}.madeAt.${a}`, "an act's moment is one of the object's time fields");
    }
    if (o.readers !== undefined) readReaders(p, `${at}.readers`, o.readers);
    if (!isObj(o.fields)) p.add(at, "fields is an object");
    else {
      for (const [fname, f] of Object.entries(o.fields)) {
        const fp = `${at}.fields.${fname}`;
        if (!WORD.test(fname)) p.add(fp, "a field's name is a word");
        if (!isObj(f)) {
          p.add(fp, "a field is an object");
          continue;
        }
        p.closed(fp, f, ["type"], ["kind", "kinds", "readers"]);
        if (!oneOf(FIELD_TYPES, f.type)) p.add(fp, `a field's type is one of ${FIELD_TYPES.join(", ")}`);
        if ((f.type === "ref" || f.type === "rows") && !isStr(f.kind) && f.kinds === undefined) p.add(fp, "a ref or rows names its kind");
        if (f.readers !== undefined) readReaders(p, `${fp}.readers`, f.readers);
      }
    }
  }
}

function readViews(p: Problems, views: unknown): void {
  if (!isObj(views)) return p.add("views", "an object of views by name");
  for (const [name, v] of Object.entries(views)) {
    const at = `views.${name}`;
    if (!NAME.test(name)) p.add(at, "a view's name is lower-case words");
    if (!isObj(v)) {
      p.add(at, "a view is an object");
      continue;
    }
    p.closed(at, v, ["kind", "object", "fields", "groupBy", "acts", "params", "readers"], ["frame", "opens", "whenEmpty", "exchanges", "slots", "rows"]);
    if (!oneOf(VIEW_KINDS, v.kind)) p.add(at, `a view's kind is one of ${VIEW_KINDS.join(", ")}`);
    if (!isStr(v.object)) p.add(at, "a view names its object");
    if (!isStrList(v.fields)) p.add(at, "fields is a list of the object's fields");
    if (typeof v.groupBy !== "string") p.add(at, "a view says what it groups by");
    if (!isStrList(v.acts) && !(Array.isArray(v.acts) && v.acts.length === 0)) p.add(at, "acts is a list");
    if (!isStrList(v.params) && !(Array.isArray(v.params) && v.params.length === 0)) p.add(at, "params is a list");
    readReaders(p, `${at}.readers`, v.readers);
    p.flag(at, v, ["frame"]);
    if (v.opens !== undefined) {
      if (!isObj(v.opens)) p.add(`${at}.opens`, "opens is an object");
      else {
        p.closed(`${at}.opens`, v.opens, ["view", "with"], ["from"]);
        if (!isStr(v.opens.view) || !isStr(v.opens.with)) p.add(`${at}.opens`, "opens names a view and the param it takes");
        if (v.opens.from !== undefined && !isStr(v.opens.from)) p.add(`${at}.opens`, "from names a field");
      }
    }
    if (v.whenEmpty !== undefined && !isStrList(v.whenEmpty)) p.add(at, "whenEmpty is a list of acts");
    if (v.exchanges !== undefined && !isStrList(v.exchanges)) p.add(at, "exchanges is a list");
    if (v.slots !== undefined) {
      if (!isObj(v.slots)) p.add(`${at}.slots`, "slots is an object");
      else {
        p.closed(`${at}.slots`, v.slots, ["what"], ["who", "since", "by", "waitsOn"]);
        for (const [s, f] of Object.entries(v.slots)) if (!isStr(f)) p.add(`${at}.slots.${s}`, "a slot names a field");
      }
    }
    if (v.kind === "queue" && v.slots === undefined) p.add(at, "a queue view declares its slots (§7.4)");
    if (v.rows !== undefined) readRows(p, `${at}.rows`, v.rows);
  }
}

function readTotals(p: Problems, totals: unknown): void {
  if (!isObj(totals)) return p.add("totals", "an object of totals by name");
  for (const [name, t] of Object.entries(totals)) {
    const at = `totals.${name}`;
    if (!NAME.test(name)) p.add(at, "a total's name is lower-case words");
    if (!isObj(t)) {
      p.add(at, "a total is an object");
      continue;
    }
    p.closed(at, t, ["counts", "at", "by"]);
    if (!isStr(t.counts) || !isStr(t.at)) p.add(at, "a total names what it counts and when");
    if (!isStrList(t.by) || t.by.length === 0) p.add(at, "a total names what it may group by");
  }
}

function readRoles(p: Problems, roles: unknown): void {
  if (!isObj(roles)) return p.add("roles", "an object of roles by name");
  for (const [name, r] of Object.entries(roles)) {
    const at = `roles.${name}`;
    if (!NAME.test(name)) p.add(at, "a role's name is lower-case words");
    if (!isObj(r)) {
      p.add(at, "a role is an object");
      continue;
    }
    p.closed(at, r, ["acts"]);
    if (!isStrList(r.acts) || r.acts.length === 0) p.add(at, "a role is a bundle of acts");
  }
}

function readSettings(p: Problems, settings: unknown): void {
  if (!isObj(settings)) return p.add("settings", "an object of settings by name");
  for (const [name, s] of Object.entries(settings)) {
    const at = `settings.${name}`;
    if (!NAME.test(name)) p.add(at, "a setting's name is lower-case words");
    if (!isObj(s)) {
      p.add(at, "a setting is an object");
      continue;
    }
    p.closed(at, s, ["topic", "act", "view"]);
    if (!oneOf(SETTING_TOPICS, s.topic)) p.add(at, `a topic is one of ${SETTING_TOPICS.join(", ")} — in the business's words, never by part`);
    if (!isStr(s.act)) p.add(at, "a setting names the act that changes it");
    if (!isStr(s.view)) p.add(at, "a setting names the view that shows it");
  }
}

function readSetup(p: Problems, setup: unknown): void {
  if (!isObj(setup)) return p.add("setup", "an object of steps by name");
  for (const [name, s] of Object.entries(setup)) {
    const at = `setup.${name}`;
    if (!NAME.test(name)) p.add(at, "a step's name is lower-case words");
    if (!isObj(s)) {
      p.add(at, "a step is an object");
      continue;
    }
    p.closed(at, s, ["done"], ["act", "view", "after"]);
    if (s.act === undefined && s.view === undefined) p.add(at, "a step names the act or the view that finishes it");
    if (s.act !== undefined && !isStr(s.act)) p.add(at, "act names an act");
    if (s.view !== undefined && !isStr(s.view)) p.add(at, "view names a view");
    if (s.after !== undefined && !isStr(s.after)) p.add(at, "after names a step");
    if (!isObj(s.done)) p.add(at, "done is { view, when }");
    else {
      p.closed(`${at}.done`, s.done, ["view", "when"]);
      if (!isStr(s.done.view)) p.add(`${at}.done`, "done names the view it reads");
      p.condition(`${at}.done.when`, s.done.when);
    }
  }
}

function readWordHashes(p: Problems, words: unknown): void {
  if (!isObj(words)) return p.add("words", "an object: each language's words document, by its hash");
  p.closed("words", words, LANGUAGES);
  for (const l of LANGUAGES) if (typeof words[l] !== "string" || !HEX64.test(words[l] as string)) p.add(`words.${l}`, "a words document's SHA-256, in lower-case hex");
}

export type ReadResult = { readonly ok: true; readonly manifest: Manifest } | { readonly ok: false; readonly problems: readonly string[] };

/** A refusal's code, as a part raises it; and the key of its words, which several codes may share. */
const REFUSAL_CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
const REFUSAL_KEY = /^refusal\.[a-z0-9]+(-[a-z0-9]+)*$/;

function readRefusals(p: Problems, refusals: unknown): void {
  if (!isObj(refusals)) return p.add("refusals", "an object of words keys by code");
  for (const [code, key] of Object.entries(refusals)) {
    if (!REFUSAL_CODE.test(code)) p.add(`refusals.${code}`, "a code is capitals, digits and underscores, as a part raises it");
    if (typeof key !== "string" || !REFUSAL_KEY.test(key)) p.add(`refusals.${code}`, "a refusal's words are keyed refusal.<words>");
  }
}

/** Read a manifest strictly: its shape, closed at every level. The floor's lints are `lintManifest`'s. */
export function readManifest(value: unknown): ReadResult {
  const p = new Problems();
  if (!isObj(value)) return { ok: false, problems: ["a manifest is an object"] };
  p.closed("manifest", value, ["format", "id", "version", "kind", "publisher", "requires", "objects", "acts", "roles", "views", "totals", "words"], ["settings", "setup", "devices", "exchanges", "refusals"]);
  if (value.format !== MANIFEST_FORMAT) p.add("manifest", `the format is ${MANIFEST_FORMAT}`);
  if (!isStr(value.id) || !NAME.test(value.id)) p.add("manifest", "an id is lower-case words");
  if (!Number.isInteger(value.version) || (value.version as number) < 1) p.add("manifest", "a version is a whole number from 1");
  if (value.kind !== "module" && value.kind !== "cartridge") p.add("manifest", "a manifest is a module or a cartridge");
  if (!isStr(value.publisher)) p.add("manifest", "a manifest names its publisher");
  if (!isStrList(value.requires) && !(Array.isArray(value.requires) && value.requires.length === 0)) p.add("manifest", "requires is a list of id@version");
  if (value.devices !== undefined && !isStrList(value.devices) && !(Array.isArray(value.devices) && value.devices.length === 0)) p.add("manifest", "devices is a list");
  if (value.exchanges !== undefined && !isStrList(value.exchanges)) p.add("manifest", "exchanges is a list");
  readObjects(p, value.objects);
  readActs(p, value.acts);
  readRoles(p, value.roles);
  readViews(p, value.views);
  readTotals(p, value.totals);
  if (value.settings !== undefined) readSettings(p, value.settings);
  if (value.setup !== undefined) readSetup(p, value.setup);
  if (value.refusals !== undefined) readRefusals(p, value.refusals);
  readWordHashes(p, value.words);
  if (isObj(value.views)) for (const [name, v] of Object.entries(value.views)) if (isObj(v) && typeof v.groupBy === "string" && !oneOf(GROUPINGS, v.groupBy)) p.add(`views.${name}`, `groupBy is one of ${GROUPINGS.join(", ")}`);
  return p.list.length > 0 ? { ok: false, problems: p.list } : { ok: true, manifest: value as unknown as Manifest };
}

/** The act a manifest declares under a name, or null. */
export function actOf(m: Manifest, name: string): ActDecl | null {
  return Object.prototype.hasOwnProperty.call(m.acts, name) ? m.acts[name]! : null;
}
