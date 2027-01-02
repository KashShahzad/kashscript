// ============================================================================
// Conditions (OS-11 (1/2); the workspace plan's §7.1). A manifest's conditions
// — a view's `when`, a derived state, a computed field, a choice's narrowing,
// a set-up step's `done` — are written in the FEEL subset `kash.rule` already
// uses, checked by `@kashscript/predicate`, and no second language exists.
// Deterministic, total, no side effect: a stranger's manifest always finishes,
// with an answer or with null, and null is never met.
// ============================================================================

import { rethrowIfOutOfRoom } from "@kashscript/attest/errors";
import { checkFeel, Decimal, evaluateFeel, FeelContext, type FeelValue, formatTemporal, fromJson, type Node, type StaticType, T } from "@kashscript/predicate/feel";

import type { FieldDecl, FieldType, ObjectDecl } from "./format.ts";

export type { FeelValue, StaticType };
export { T };
export { FeelContext, fromJson };

/**
 * A seat inside a condition (OS-11r): a value that may be said to be there or not (`= null`), and nothing read through it,
 * and never compared with another seat (the founder, 2026-12-04; `seatUses` below).
 * Before, a seat's name and `you` were readable wherever a seat was not a top-level name: through a nest's `parent`, or
 * a set-up step's `rows`. A condition never narrows by who somebody is (d41, d43).
 */
const SEAT_IN_A_CONDITION: StaticType = T.context({});

/** Nested rows when their kind is not known: their id and state, and nothing read through them (OS-11r; before, anything). */
const ROWS_UNKNOWN: StaticType = T.list(T.context({ id: T.string, state: T.string }));

/** The static type a declared field has inside a condition. `rowsOf` types a rows field by the kind it nests. */
export function staticTypeOf(type: FieldType, rowsOf?: () => StaticType): StaticType {
  switch (type) {
    case "time":
    case "day":
      return T.dateTime;
    case "version":
      return T.number;
    case "bool":
      return T.boolean;
    case "ref":
      return T.context({ id: T.string, title: T.any });
    case "seat":
      return SEAT_IN_A_CONDITION;
    case "rule":
      return T.context({ id: T.string, hash: T.string });
    case "mandate":
      return T.context({ id: T.string, hash: T.string, acts: T.list(T.string), until: T.string });
    case "quantity":
    case "measure":
      return T.context({ value: T.number, unit: T.string });
    case "acts":
      return T.list(T.string);
    case "standards":
      return T.list(T.context({ title: T.string, sha256: T.string }));
    case "rows":
      return rowsOf?.() ?? ROWS_UNKNOWN;
    default:
      return T.string;
  }
}

/** Fields on `objects.seat` that identify a person: hidden from conditions and runtime evaluation (OS-11 (2/2)f: F6). */
const SEAT_HIDDEN_IN_CONDITION = new Set(["name", "key"]);

/** The fields of one object as a condition reads them: seats opaque, nested rows typed by their kind, two levels down. On `about: "seat"`, `id`, `name` and `key` are omitted so no condition filters by a person. */
export function fieldTypesOf(obj: ObjectDecl, objectOf?: (kind: string) => ObjectDecl | undefined, depth = 2): Record<string, StaticType> {
  const aboutSeat = obj.about === "seat";
  const names: Record<string, StaticType> = aboutSeat ? { state: T.string } : { id: T.string, state: T.string };
  for (const [f, d] of Object.entries(obj.fields)) {
    if (aboutSeat && SEAT_HIDDEN_IN_CONDITION.has(f)) continue;
    const child = d.type === "rows" && d.kind !== undefined && depth > 0 ? objectOf?.(d.kind) : undefined;
    names[f] = staticTypeOf(d.type, child === undefined ? undefined : () => T.list(T.context(fieldTypesOf(child, objectOf, depth - 1))));
  }
  return names;
}

/** How deep a declared view's rows read through refs (OS-13): a ref's row, and a ref of that row's. */
export const REF_HOPS = 2;

/**
 * The fields of one object as a declared view's rows read them (OS-13; the recorded gap "refs followed"): each `ref` of one
 * kind read through to the row it names — its id, its state and its fields, `hops` deep — and each `rule` likewise, with its
 * hash beside. A ref to one of several kinds is its id and state alone; past the last hop, its id alone (a rule's, its id
 * and hash). Seats stay opaque at every hop. Nested rows are not read: what is nested is declared, and drawn by the engine.
 */
export function followedTypesOf(obj: ObjectDecl, objectOf: (kind: string) => ObjectDecl | undefined, hops: number = REF_HOPS): Record<string, StaticType> {
  const aboutSeat = obj.about === "seat";
  const names: Record<string, StaticType> = aboutSeat ? { state: T.string } : { id: T.string, state: T.string };
  for (const [f, d] of Object.entries(obj.fields)) {
    if (d.type === "rows") continue;
    if (aboutSeat && SEAT_HIDDEN_IN_CONDITION.has(f)) continue;
    if (d.type === "ref") {
      const target = hops > 0 && d.kind !== undefined ? objectOf(d.kind) : undefined;
      names[f] =
        target !== undefined
          ? target.about === "seat"
            ? SEAT_IN_A_CONDITION
            : T.context({ ...followedTypesOf(target, objectOf, hops - 1), id: T.string })
          : hops > 0
            ? T.context({ id: T.string, state: T.string })
            : T.context({ id: T.string });
      continue;
    }
    if (d.type === "rule") {
      const target = hops > 0 ? objectOf("rule") : undefined;
      names[f] = T.context({ ...(target === undefined ? {} : followedTypesOf(target, objectOf, hops - 1)), id: T.string, hash: T.string });
      continue;
    }
    names[f] = staticTypeOf(d.type);
  }
  return names;
}

/** The names in scope for a condition over one object's rows: its fields, `id`, `state`, `asOf` and `origin`. */
export function scopeOf(obj: ObjectDecl, extra: Readonly<Record<string, StaticType>> = {}, objectOf?: (kind: string) => ObjectDecl | undefined): Record<string, StaticType> {
  return { asOf: T.dateTime, origin: T.string, ...extra, ...fieldTypesOf(obj, objectOf) };
}

export interface ConditionCheck {
  readonly ok: boolean;
  readonly problems: readonly string[];
  /** The names the condition reads. */
  readonly reads: readonly string[];
}

/**
 * Check one condition: it parses inside the FEEL subset, every name it reads is bound, its answer is a yes or a no
 * (`yesNo: false` for a computed value), and it reads no seat-typed field — a condition on who somebody is would be a
 * filter by a person (d41, d43). `allowYou` admits `you` alone, for narrowing a choice among seats. Wherever a seat is
 * reached, through a nest's `parent`, a row's nested rows or a set-up step's `rows`, it is compared with null alone
 * (`seatUses`). The runtime's own out-of-memory error comes through as itself: it is no problem of the condition's
 * (KS-B3).
 */
export function checkCondition(src: string, names: Readonly<Record<string, StaticType>>, opts: { readonly yesNo: boolean; readonly seatFields?: readonly string[]; readonly allowYou?: boolean } = { yesNo: true }): ConditionCheck {
  let r;
  try {
    r = checkFeel(src, names, { yesNo: opts.yesNo });
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return { ok: false, problems: [e instanceof Error ? e.message : String(e)], reads: [] };
  }
  const problems = r.problems.map((p) => p.message);
  for (const f of opts.seatFields ?? []) {
    if (r.names.includes(f) && !(opts.allowYou === true && f === "you")) problems.push(`a condition never reads "${f}": nothing here is narrowed by who somebody is`);
  }
  if (r.ast !== null) problems.push(...seatUses(r.ast, names));
  return { ok: problems.length === 0, problems, reads: r.names };
}

const SEAT_USED = "a seat in a condition is said to be there or not (= null, != null), and nothing else: never compared with another seat, gathered, counted or listed (the founder, 2026-12-04; d41, d43)";

interface Env {
  readonly vars: ReadonlyMap<string, StaticType>;
  readonly item: StaticType | null;
  readonly parent: Env | null;
}

/**
 * Where a condition uses a seat for anything but its being there (OS-11r; the founder's ruling of 2026-12-04). Two seats
 * compared (`h.from = h.to`) read no name, but they select rows by a relation between people; seats gathered into a list
 * (`distinct values(rows.openedBy)`) count people. Each is refused. The types follow `@kashscript/predicate`'s own checker,
 * name for name, so what it binds is what is read here; a seat is known by being the one static type a seat field has.
 */
function seatUses(ast: Node, names: Readonly<Record<string, StaticType>>): string[] {
  const found = new Set<string>();
  const isSeat = (t: StaticType): boolean => t === SEAT_IN_A_CONDITION;
  // A seat, or seats taken out of rows (`rows.openedBy`).
  const bare = (t: StaticType): boolean => isSeat(t) || (t.t === "list" && bare(t.of));
  // A value with a seat anywhere inside it: compared whole, its seats are compared too.
  const carries = (t: StaticType): boolean => isSeat(t) || (t.t === "list" && carries(t.of)) || (t.t === "context" && Object.values(t.fields).some(carries));
  const lookup = (env: Env | null, name: string): StaticType => {
    for (let e = env; e !== null; e = e.parent) {
      if (e.item !== null) {
        if (e.item.t === "context" && Object.prototype.hasOwnProperty.call(e.item.fields, name)) return e.item.fields[name]!;
        if (name === "item") return e.item;
      }
      const v = e.vars.get(name);
      if (v !== undefined) return v;
    }
    return T.any;
  };
  const pathOf = (t: StaticType, name: string): StaticType => {
    if (t.t === "list") return T.list(pathOf(t.of, name));
    if (t.t === "context") return Object.prototype.hasOwnProperty.call(t.fields, name) ? t.fields[name]! : T.any;
    return T.any;
  };
  const typeOf = (n: Node, env: Env): StaticType => {
    switch (n.k) {
      case "name":
        return lookup(env, n.name);
      case "path":
        return pathOf(typeOf(n.target, env), n.name);
      case "filter": {
        const t = typeOf(n.target, env);
        return T.list(t.t === "list" ? t.of : t);
      }
      case "index": {
        const t = typeOf(n.target, env);
        return t.t === "list" ? t.of : t;
      }
      case "list":
        return T.list(n.items.length > 0 ? typeOf(n.items[0]!, env) : T.any);
      case "call": {
        const first = n.args[0] ?? Object.values(n.named ?? {})[0];
        const t = first === undefined ? T.any : typeOf(first, env);
        if (n.fn === "distinct values") return t;
        if (n.fn === "min" || n.fn === "max") return n.args.length === 1 && t.t === "list" ? t.of : t;
        return T.any;
      }
      default:
        return T.any;
    }
  };
  const used = (n: Node, env: Env): void => {
    if (carries(typeOf(n, env))) found.add(SEAT_USED);
    visit(n, env);
  };
  // `way`: the node is only a way in (a path's, a filter's or an index's target, a list a quantifier walks, or the side
  // of `= null`): a seat there is not yet used. Anywhere else, a seat or seats taken out of rows are.
  const visit = (n: Node, env: Env, way = false): void => {
    if (!way && bare(typeOf(n, env))) found.add(SEAT_USED);
    switch (n.k) {
      case "path":
      case "index":
        visit(n.target, env, true);
        return;
      case "filter": {
        visit(n.target, env, true);
        const t = typeOf(n.target, env);
        visit(n.test, { vars: new Map(), item: t.t === "list" ? t.of : t, parent: env });
        return;
      }
      case "cmp": {
        // Against null, a side is only said to be there or not: a seat, or a ref's row with a seat inside it (OS-13), alike.
        const againstNull = (n.op === "=" || n.op === "!=") && (n.l.k === "null" || n.r.k === "null");
        for (const side of [n.l, n.r]) {
          if (againstNull) visit(side, env, true);
          else used(side, env);
        }
        return;
      }
      case "between":
        for (const x of [n.e, n.lo, n.hi]) used(x, env);
        return;
      case "in":
        used(n.e, env);
        for (const test of n.tests) for (const x of test.k === "interval" ? [test.lo, test.hi] : [test.e]) used(x, env);
        return;
      case "call":
        // Counting rows reads no seat in them; anything else that takes a value with a seat inside compares or gathers it.
        for (const a of [...n.args, ...Object.values(n.named ?? {})]) {
          if (n.fn === "count") visit(a, env);
          else used(a, env);
        }
        return;
      case "list":
        for (const x of n.items) used(x, env);
        return;
      case "arith":
        used(n.l, env);
        used(n.r, env);
        return;
      case "neg":
        used(n.e, env);
        return;
      case "and":
      case "or":
        visit(n.l, env);
        visit(n.r, env);
        return;
      case "quant": {
        let inner = env;
        for (const it of n.iters) {
          visit(it.list, inner, true);
          const t = typeOf(it.list, inner);
          inner = { vars: new Map([[it.name, t.t === "list" ? t.of : t]]), item: null, parent: inner };
        }
        visit(n.satisfies, inner);
        return;
      }
      default:
        return;
    }
  };
  visit(ast, { vars: new Map(Object.entries(names)), item: null, parent: null });
  return [...found];
}

/** A declared field's value as a FEEL value, by its type. Unknown shapes are null, and null is never met. */
export function toFeel(decl: FieldDecl | { readonly type: FieldType }, value: unknown): FeelValue {
  if (value === null || value === undefined) return null;
  try {
    switch (decl.type) {
      case "time":
      case "day":
        return typeof value === "string" ? fromJson(value, "date and time") : null;
      case "version":
        return typeof value === "number" ? fromJson(value, "number") : null;
      case "bool":
        return typeof value === "boolean" ? value : null;
      case "ref": {
        const v = value as { id?: unknown; title?: unknown };
        return typeof v === "object" ? FeelContext.from({ id: typeof v.id === "string" ? v.id : null, title: typeof v.title === "string" ? v.title : null }) : null;
      }
      case "seat":
        // Opaque where it runs, as where it is checked (the founder, 2026-12-04): there or not, with no id, name or `you` to
        // read, and any two seats alike, so a condition that slipped past the lint still reads no person and no relation.
        return typeof value === "object" ? FeelContext.from({}) : null;
      case "rule": {
        const v = value as { id?: unknown; hash?: unknown };
        return typeof v === "object" ? FeelContext.from({ id: typeof v.id === "string" ? v.id : null, hash: typeof v.hash === "string" ? v.hash : null }) : null;
      }
      case "mandate": {
        const v = value as { id?: unknown; hash?: unknown; acts?: unknown; until?: unknown };
        return typeof v === "object" ? FeelContext.from({ id: typeof v.id === "string" ? v.id : null, hash: typeof v.hash === "string" ? v.hash : null, acts: Array.isArray(v.acts) ? v.acts.filter((a): a is string => typeof a === "string") : null, until: typeof v.until === "string" ? v.until : null }) : null;
      }
      case "quantity":
      case "measure": {
        const v = value as { value?: unknown; unit?: unknown };
        return typeof v === "object" ? FeelContext.from({ value: typeof v.value === "number" ? fromJson(v.value, "number") : null, unit: typeof v.unit === "string" ? v.unit : null }) : null;
      }
      case "acts":
        return Array.isArray(value) ? value.filter((a): a is string => typeof a === "string") : null;
      case "standards":
        return Array.isArray(value) ? value.map((s) => FeelContext.from({ title: typeof (s as { title?: unknown }).title === "string" ? ((s as { title: string }).title as string) : null, sha256: typeof (s as { sha256?: unknown }).sha256 === "string" ? ((s as { sha256: string }).sha256 as string) : null })) : null;
      case "rows":
        return null;
      default:
        return typeof value === "string" ? value : null;
    }
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * A view's rows as a page was sent them, as FEEL, each field read by its declared type (OS-11r, the founder's ruling of
 * 2026-12-04): a seat is opaque here as everywhere a condition runs. A field the object does not declare is not read; with
 * no object, a row is its id and state alone, as the lint types it.
 */
export function rowsAsFeel(rows: readonly { readonly id: string; readonly state: string; readonly fields: Readonly<Record<string, unknown>> }[], obj: ObjectDecl | undefined): FeelValue {
  const aboutSeat = obj?.about === "seat";
  return rows.map((r) => {
    const entries = new Map<string, FeelValue>(aboutSeat ? [["state", r.state]] : [["id", r.id], ["state", r.state]]);
    if (!aboutSeat) for (const [f, d] of Object.entries(obj?.fields ?? {})) entries.set(f, toFeel(d, r.fields[f]));
    return new FeelContext(entries);
  });
}

/** A computed FEEL value back as a field's plain value: words, a yes or no, a number, a time. Anything else is null. */
export function fromFeel(value: FeelValue): unknown {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (value instanceof Decimal) return Number(value.toString());
  try {
    return formatTemporal(value as never);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * Evaluate one condition. Never throws for a value of the wrong type; a budgeted stop is null, and null is never met.
 * The runtime's own out-of-memory error comes through as itself: a condition it had no room to answer is not one that
 * is not met (KS-B3).
 */
export function evaluateCondition(src: string, vars: Readonly<Record<string, FeelValue>>): FeelValue {
  try {
    return evaluateFeel(src, vars).value;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * Plain JSON as FEEL (OS-11, 2 of 4): a string, a boolean, a number, a list, or a context of these. What a set-up step's
 * condition reads over a view's rows as a page was sent them; an instant stays a string, compared as one.
 */
export function feelOfJson(json: unknown): FeelValue {
  if (json === null || json === undefined) return null;
  if (typeof json === "string" || typeof json === "boolean") return json;
  if (typeof json === "number") return fromJson(json, "number");
  if (Array.isArray(json)) return json.map((x) => feelOfJson(x));
  if (typeof json === "object") return FeelContext.from(Object.fromEntries(Object.entries(json as Record<string, unknown>).map(([k, v]) => [k, feelOfJson(v)])));
  return null;
}
