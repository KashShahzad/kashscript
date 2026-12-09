// ============================================================================
// Offers, as a page holds them (OS-11 (1/2), 2 of 4; the workspace plan's
// §7.3, R8). Beside the manifest since WS-11, 0 of 5, so that a page may
// hold every offer against the manifests it checked itself, with no host
// code (F13). The host keeps its own half: computing offers from its
// ledger's state.
//
// An offer replaces the bare name of an act on a row: what is fixed, what is
// made, what the person fills and from where, the class it is done at,
// whether it is confirmed, and the rule it is done under. The host computes
// it from the manifests' declarations, and checks it against them before it
// leaves, as it checks every answer. It is `prepared/1`'s idea used
// everywhere: what is fixed, what the person fills. So a page that draws
// offers holds no act's name (F13), and a cartridge needs no code.
//
// Its class is the highest of the act's declared class, the floor of what the
// act does (R3), and, for an act on a step, the step's own class: so a page
// confirms exactly what binds, is about a person or reaches out (F6), and a
// composed screen can refuse to start any of it (F20).
//
// Nothing here writes, and nothing names a person: a choice of seat is the
// seats' own view, drawn only to choose whom to hand to.
// ============================================================================

import { COMPILER } from "./compiler.ts";
import { CLASS_RANK, heldClass, heldConfirm, frameRequired, type InForce } from "./floor.ts";
import type { ActDecl, Consequence, InputDecl, Manifest, ObjectDecl } from "./format.ts";
import type { Row, RuleCitation } from "./rows.ts";

/** What the person is asked for one input. */
export interface OfferAsk {
  readonly input: string;
  readonly type: string;
  readonly kind?: string;
  readonly optional: boolean;
  readonly nullable: boolean;
  readonly oneOf?: readonly string[];
  /** A starting value for a time or a day: so many days from the host's now, as an instant. */
  readonly starts?: string;
  /** Where its choices are, in the answer's `choices`: shared by every row that offers it. */
  readonly choices?: string;
}

/** A fresh id the device makes for one input, with its kind's prefix. */
export interface OfferMake {
  readonly input: string;
  readonly prefix: string;
}

/** An act asked of another part first (a joint): what it asks, what it sends from the act, and which input its answer fills. */
export interface OfferJoint {
  readonly ask: readonly OfferAsk[];
  readonly sends: readonly string[];
  readonly gives: string;
}

export interface Offer {
  readonly act: string;
  readonly version: number;
  /** The highest of what the act declares, what it does, and the step's own (R3, F6). */
  readonly class: Consequence;
  /** Confirmed, with its sentence (R8): it binds, reaches out or is about a person, or it is one signature of two. */
  readonly confirm: boolean;
  /** The frame's own (R5): drawn by the frame alone, never in a composed screen. */
  readonly frame: boolean;
  /** Done under a work mandate (the act names roles), or by anyone it names. */
  readonly mandate: boolean;
  /** The rule version it is done under, when the row says; else the chosen input's (`ruleFrom`). */
  readonly rule: RuleCitation | null;
  readonly ruleFrom?: string;
  /** Inputs read from where it is offered. */
  readonly fixed: Readonly<Record<string, unknown>>;
  readonly make: readonly OfferMake[];
  readonly ask: readonly OfferAsk[];
  /** The giver and the receiver may be one seat: recorded as done and checked by the same person (§12). */
  readonly samePerson: boolean;
  readonly exactlyOne?: readonly string[];
  readonly joint?: OfferJoint;
  /** Inputs read from another input's chosen row: the page takes each from that choice's `also`. */
  readonly fromChoice?: readonly { readonly input: string; readonly of: string }[];
}

/** One choice for an input: the value signed, the words shown, and, for a rule's source, the rule version it carries. */
export interface Choice {
  readonly value: string;
  readonly title: string;
  readonly rule?: RuleCitation | null;
  /** The values other inputs read from this choice (`fills: { from: "choice" }`), by input. */
  readonly also?: Readonly<Record<string, string>>;
}

/** Where an offer is made: the row and the object it is a row of, and the row it is nested in. */
export interface OfferPlace {
  readonly object: string | null;
  readonly row: Row | null;
  readonly parent: { readonly object: string; readonly row: Row } | null;
}

const has = <T>(o: Readonly<Record<string, T>>, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

function objectIn(manifests: readonly Manifest[], kind: string): ObjectDecl | undefined {
  for (const m of manifests) if (has(m.objects, kind)) return m.objects[kind];
  return undefined;
}

/** The act a manifest declares under this name, or undefined. */
export function actDeclIn(manifests: readonly Manifest[], name: string): ActDecl | undefined {
  for (const m of manifests) if (has(m.acts, name)) return m.acts[name];
  return undefined;
}

/** What the floor's checks read of the manifests: an object's `about`, and what makes a state. */
export const lookupOf = (manifests: readonly Manifest[]) => ({
  aboutOf: (kind: string) => objectIn(manifests, kind)?.about,
  madeByOf: (kind: string, state: string) => objectIn(manifests, kind)?.madeBy?.[state],
});

/** The id a field's value names: a ref's or a seat's, or the value itself when it is a string. */
export function idOf(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    if (typeof o.id === "string") return o.id;
    if (typeof o.seat === "string") return o.seat;
  }
  return undefined;
}

/** The rule version a row (or the row it is nested in) carries, from a field of type `rule`. */
export function ruleOfPlace(manifests: readonly Manifest[], place: OfferPlace): RuleCitation | null {
  for (const [kind, row] of [[place.object, place.row], [place.parent?.object ?? null, place.parent?.row ?? null]] as const) {
    if (kind === null || row === null) continue;
    const obj = objectIn(manifests, kind);
    for (const [f, d] of Object.entries(obj?.fields ?? {})) {
      const v = row.fields[f] as { id?: unknown; hash?: unknown } | null | undefined;
      if (d.type === "rule" && v !== null && v !== undefined && typeof v.id === "string" && typeof v.hash === "string") return { id: v.id, hash: v.hash };
    }
  }
  return null;
}

/** The class a row's own step carries, when the row is a step or an item of one: an act on it is done at least at that class. */
export function stepClassOf(manifests: readonly Manifest[], place: OfferPlace): Consequence | null {
  if (place.object === null || place.row === null) return null;
  const obj = objectIn(manifests, place.object);
  for (const [f, d] of Object.entries(obj?.fields ?? {})) {
    const v = place.row.fields[f];
    if (d.type === "consequence" && typeof v === "string" && v in CLASS_RANK) return v as Consequence;
  }
  return null;
}

/** A value an input reads from where it is offered, if it reads one: declared (`fills`), or the row's own object or its parent. */
export function filled(name: string, d: InputDecl, manifests: readonly Manifest[], place: OfferPlace): unknown {
  const row = place.row;
  if (d.fills !== undefined) {
    if (d.fills.from === "choice") return undefined;
    const from = d.fills.from === "parent" ? place.parent?.row ?? null : row;
    if (from === null) return undefined;
    if (d.fills.field === undefined) {
      // The row's own object: its id when it is a row of that kind; on a row of another kind, the field of it that names one.
      const fromKind = d.fills.from === "parent" ? place.parent?.object ?? null : place.object;
      if (d.kind === undefined || fromKind === d.kind || d.type !== "ref") return from.id;
      const obj = fromKind !== null ? objectIn(manifests, fromKind) : undefined;
      for (const [f, fd] of Object.entries(obj?.fields ?? {})) {
        if (fd.type === "ref" && fd.kind === d.kind && (f === name || f === d.kind)) {
          const id = idOf(from.fields[f]);
          if (id !== undefined) return id;
        }
      }
      return undefined;
    }
    const v = from.fields[d.fills.field];
    if (d.fills.next === true) return typeof v === "number" ? v + 1 : 1;
    return idOf(v);
  }
  if (d.type === "compiler") return COMPILER;
  if (d.type === "id" && d.kind !== undefined && place.object === d.kind && row !== null) return row.id;
  if (d.type === "ref" || d.type === "step") {
    const kinds = d.type === "step" ? ["step"] : d.kinds ?? (d.kind !== undefined ? [d.kind] : []);
    if (place.object !== null && row !== null && kinds.includes(place.object)) return row.id;
    if (d.type === "ref" && d.kinds !== undefined) return undefined;
    if (place.parent !== null && kinds.includes(place.parent.object)) return place.parent.row.id;
    // A field of the row that names an object of this kind (an item's work, a row's step).
    const obj = place.object !== null ? objectIn(manifests, place.object) : undefined;
    for (const [f, fd] of Object.entries(obj?.fields ?? {})) {
      if (row === null) break;
      const matches = d.type === "step" ? fd.type === "step" : fd.type === "ref" && fd.kind !== undefined && kinds.includes(fd.kind);
      if (matches && (f === name || f === d.kind || d.type === "step")) {
        const id = idOf(row.fields[f]);
        if (id !== undefined) return id;
      }
    }
  }
  return undefined;
}

/**
 * What an act's declaration and the place it is offered on fix, the ids it makes, and the rule it is done under: what a
 * one-tap act signs. Computed from the declarations and the row alone, so the host's offer and the device's own reading
 * of the same row cannot differ (OS-11r).
 */
export function placedOf(d: ActDecl, place: OfferPlace, manifests: readonly Manifest[]): { readonly fixed: Record<string, unknown>; readonly make: OfferMake[]; readonly rule: RuleCitation | null } {
  const fixed: Record<string, unknown> = {};
  const make: OfferMake[] = [];
  for (const [name, input] of Object.entries(d.inputs)) {
    if (input.type === "standards" || input.fills?.from === "choice") continue;
    const value = filled(name, input, manifests, place);
    if (value !== undefined) {
      fixed[name] = value;
      continue;
    }
    if (input.type === "new-id" || input.type === "id") make.push({ input: name, prefix: input.kind !== undefined ? objectIn(manifests, input.kind)?.id ?? input.kind : "obj" });
  }
  // One of two, never both: the first the place fixes is kept, and the other is not fixed.
  const kept = d.exactlyOne?.find((i) => i in fixed);
  if (kept !== undefined) for (const i of d.exactlyOne!) if (i !== kept) delete fixed[i];
  return { fixed, make, rule: d.rule === null ? null : ruleOfPlace(manifests, place) };
}

/**
 * An offer as the device holds it, before it draws it (R3, R8; OS-11r). What a host sends is its account of what may be
 * done here; what is signed is the device's own:
 *   · the act declared, at its version, in the manifests this device checked; otherwise nothing is drawn;
 *   · what is fixed, made and the rule, read again from the row this device shows and those manifests, so a host cannot
 *     make a tap on one row sign about another (a Stop on this work stopping that one);
 *   · the class never below the act's held class or its step's, and confirmed whenever the act is held confirmed;
 *   · nothing asked that is fixed or made here, or that the act does not declare.
 * The Stop is never dropped for a host's bad offer: it is redrawn from the row (d43).
 */
export function heldOffer(o: Offer, place: OfferPlace, manifests: readonly Manifest[], inForce: InForce): Offer | null {
  const d = actDeclIn(manifests, o.act);
  if (d === undefined || o.version !== d.version) return null;
  const lookup = lookupOf(manifests);
  const { fixed, make, rule } = placedOf(d, place, manifests);
  let cls = heldClass(o.act, d, lookup.aboutOf, inForce);
  const step = stepClassOf(manifests, place);
  if (step !== null && CLASS_RANK[step] > CLASS_RANK[cls]) cls = step;
  if (CLASS_RANK[o.class] > CLASS_RANK[cls]) cls = o.class;
  const ownInput = (n: string) => has(d.inputs, n) && !(n in fixed) && !make.some((m) => m.input === n);
  const ask = Array.isArray(o.ask) ? o.ask.filter((a) => ownInput(a.input)) : [];
  const joint = d.joint !== undefined && o.joint !== undefined && has(d.inputs, o.joint.gives) ? o.joint : undefined;
  const keptAsk = joint !== undefined ? ask.filter((a) => a.input !== joint.gives) : ask;
  const fromChoice = Array.isArray(o.fromChoice)
    ? o.fromChoice.filter((x) => {
        if (!ownInput(x.input)) return false;
        const inp = d.inputs[x.input];
        return inp?.fills?.from === "choice" && inp.fills.input === x.of && keptAsk.some((a) => a.input === x.of);
      })
    : undefined;
  return {
    act: o.act,
    version: d.version,
    class: cls,
    confirm: o.confirm === true || CLASS_RANK[cls] >= CLASS_RANK["reaches-out"] || heldConfirm(o.act, d, lookup, inForce),
    frame: o.frame === true || d.frame === true || frameRequired(d, lookup.aboutOf),
    mandate: Array.isArray(d.who),
    rule,
    ...(d.rule !== null && d.ruleFrom !== undefined ? { ruleFrom: d.ruleFrom } : {}),
    fixed,
    make,
    ask: keptAsk,
    samePerson: o.samePerson === true || d.samePerson === true,
    ...(d.exactlyOne !== undefined ? { exactlyOne: d.exactlyOne } : {}),
    ...(joint !== undefined ? { joint } : {}),
    ...(fromChoice !== undefined && fromChoice.length > 0 ? { fromChoice } : {}),
  };
}

/**
 * What an offer may carry, checked against the manifests before it leaves (as `answerProblems` checks a view's rows): the
 * act declared at its version, every fixed, made and asked input one the act declares, each once, and a class never
 * below what the act does.
 */
export function offerProblems(o: Offer, manifests: readonly Manifest[], inForce: InForce): string[] {
  const d = actDeclIn(manifests, o.act);
  if (d === undefined) return [`${o.act}: no manifest declares it`];
  const problems: string[] = [];
  if (o.version !== d.version) problems.push(`${o.act}: version ${o.version} is not the declared ${d.version}`);
  const named = [...Object.keys(o.fixed), ...o.make.map((m) => m.input), ...o.ask.map((a) => a.input), ...(o.joint !== undefined ? [o.joint.gives] : []), ...(o.fromChoice ?? []).map((x) => x.input)];
  if (new Set(named).size !== named.length) problems.push(`${o.act}: an input is offered twice`);
  for (const n of named) if (!has(d.inputs, n)) problems.push(`${o.act}: "${n}" is not an input it declares`);
  for (const [n, input] of Object.entries(d.inputs)) if (input.type !== "standards" && input.optional !== true && input.choose?.view !== undefined && !named.includes(n)) problems.push(`${o.act}: "${n}" is neither fixed, made nor asked`);
  const lookup = lookupOf(manifests);
  if (CLASS_RANK[o.class] < CLASS_RANK[heldClass(o.act, d, lookup.aboutOf, inForce)]) problems.push(`${o.act}: offered below what it does`);
  if (o.confirm !== true && (CLASS_RANK[o.class] >= CLASS_RANK["reaches-out"] || heldConfirm(o.act, d, lookup, inForce))) problems.push(`${o.act}: offered unconfirmed, and it is confirmed`);
  return problems;
}

/** Types a person can give by typing: everything else is fixed by the place, made, or chosen from declared rows. */
const TYPED = new Set(["label", "role", "text", "source", "time", "day", "date", "class", "quantity", "bool", "version"]);

/**
 * Whether a page can complete an offer from the offer alone: every input it needs is fixed, made, chosen from declared
 * choices, or typed. One that asks for an object no declaration says where to choose from is not offered there (a finding
 * about the manifest, for OS-13): it is offered where its place fixes that object.
 */
export function drawable(o: Offer): boolean {
  // The frame's own acts (R5) are drawn by the frame's own forms, which make what they sign (a mandate, an invitation).
  if (o.frame) return true;
  return o.ask.every((a) => a.optional || a.choices !== undefined || a.oneOf !== undefined || TYPED.has(a.type));
}

/** A row as it leaves the host: its fields, and its offers in place of its acts' names. */
export interface OfferedRow {
  readonly id: string;
  readonly state: string;
  readonly fields: Readonly<Record<string, unknown>>;
  readonly offers: readonly Offer[];
}

/** A view as it leaves the host (`contract/0.14`): its rows with their offers, its own offers, and the choices they share. */
export interface OfferedView {
  readonly view: string;
  readonly rows: readonly OfferedRow[];
  readonly offers: readonly Offer[];
  readonly choices: Readonly<Record<string, readonly Choice[]>>;
}

/** Whether a field's value is a list of offered rows (a nest as it leaves the host). */
export const isOfferedRows = (v: unknown): v is OfferedRow[] => Array.isArray(v) && v.every((x) => x !== null && typeof x === "object" && "offers" in (x as object) && "state" in (x as object));

/** One row of the one queue (§7.4): the view and object it is a row of, the row with its offers, and the declared slots. */
export interface FeedItem {
  readonly view: string;
  readonly object: string;
  readonly row: OfferedRow;
  readonly slots: { readonly what: unknown; readonly who: unknown; readonly since: unknown; readonly by: unknown; readonly waitsOn: unknown };
}

/** The feed: one list, each object once, and the choices its offers share. */
export interface FeedAnswer {
  readonly items: readonly FeedItem[];
  readonly choices: Readonly<Record<string, readonly Choice[]>>;
}

/** A row of a computed view by its id, at the top or nested in a field of rows, with the object it is a row of. */
export function rowIn(rows: readonly Row[], object: string, id: string, manifests: readonly Manifest[]): { readonly row: Row; readonly object: string } | null {
  for (const r of rows) {
    if (r.id === id) return { row: r, object };
    const obj = objectIn(manifests, object);
    for (const [f, fd] of Object.entries(obj?.fields ?? {})) {
      if (fd.type !== "rows" || fd.kind === undefined || !Array.isArray(r.fields[f])) continue;
      const inner = rowIn(r.fields[f] as Row[], fd.kind, id, manifests);
      if (inner !== null) return inner;
    }
  }
  return null;
}

/** The object a manifest in force declares under this kind. */
export function objectDeclIn(manifests: readonly Manifest[], kind: string): ObjectDecl | undefined {
  return objectIn(manifests, kind);
}

/** The keys an offer may carry, and no other: what `offeredAnswerProblems` holds every answer to. */
export const OFFER_KEYS: ReadonlySet<string> = new Set(["act", "version", "class", "confirm", "frame", "mandate", "rule", "ruleFrom", "fixed", "make", "ask", "samePerson", "exactlyOne", "joint", "fromChoice"]);
