// ============================================================================
// The manifest's lints (OS-4, widened at OS-11 (1/2)). A manifest that breaks
// one is refused. They are part of the format: the floor, in the shape of the
// document the workspace draws from.
//
//   1. No object is about a person, and a seat's fields are a closed list.
//   2. No field is a score, a rank, a rating, a percentage of conformance, a
//      speed, or a count of errors.
//   3. No field is a position of a seat, and no view or total groups by a
//      seat.
//   4. No act that binds says a helper does it: a helper may lay out its
//      exact bytes, which a person signs (§4.1, §4.5; read so at OS-6). No act
//      about a person says a helper does or prepares it (d84 P3, d88(d)).
//   5. No field is a balance, a payout, a split or a fee.
//   6. Every act under a rule names its rule.
//   7. A stop is offered wherever work is.
//   8. Every name says what a thing does, never who powers it.
//
// And, since OS-11 (the workspace plan's §7.1, R3, R5 to R9, R13):
//
//   9. No act declares a consequence below its floor (floor.ts): what an act
//      does gives it a class no publisher's word can lower.
//  10. The frame's own stay the frame's: views over seats, helpers and
//      models, and the acts that grant, end or open authority, are declared
//      `frame`, and a frame act is offered on frame views alone.
//  11. A seat is shown only beside its row's subject, is never a heading and
//      never orders rows.
//  12. No heading's word is a state's word, in any language: a heading that
//      says "Signed by both" over rows nobody signed would be a false tick.
//  13. Every confirmed act says its sentence, whose slots cover every input
//      a person's tap would record.
//  14. Conditions are in the FEEL subset the rules already use, read no
//      seat, and always answer.
//  15. Settings file under the closed topics and are changed by declared
//      acts; set-up steps are a list of what is left, never a measure.
//
// And the format's own: every reference resolves, every word is written in
// all three languages, totals are counts and never count a stop, a
// deviation, an issue's class or an account.
// ============================================================================

import { checkCondition, fieldTypesOf, followedTypesOf, REF_HOPS, scopeOf, type StaticType, staticTypeOf, T } from "./conditions.ts";
import { classFloorOn, CLASS_RANK, frameRequired, heldClass, heldConfirm, heldInForce, type InForce, statesOfEffect } from "./floor.ts";
import { type ActDecl, CONSEQUENCES, DEVIATION_CLASSES, ENGINE_JOINTS, type FieldDecl, GROUPINGS, HELPER_MODES, ICS_FIELDS, ID_SHAPES, viewOfExport, KEPT_INPUT_TYPES, LANGUAGES, type Manifest, MANIFEST_FORMAT_3, MONTH, type ObjectDecl, type Readers, type RowsDecl, type SetDecl, type TotalDecl, type ViewDecl, whoIsRoles, type Words } from "./format.ts";

type ActDeclInputs = ActDecl["inputs"];

/**
 * The seat's fields: a role, the name the person chose, its passkey's public key (what a mandate names), and its live
 * mandate (what it may do, and until when). Nothing else.
 */
export const SEAT_FIELDS: readonly string[] = ["role", "name", "key", "mandate"];

/** Words no name may carry (lint 2), whatever it is about. */
const SCORE_WORDS = new Set([
  "score",
  "scores",
  "scoring",
  "rank",
  "ranks",
  "ranking",
  "rankings",
  "rating",
  "ratings",
  "stars",
  "percentile",
  "percentiles",
  "percent",
  "percentage",
  "ratio",
  "rate",
  "conformance",
  "compliance",
  "productivity",
  "speed",
  "velocity",
  "utilisation",
  "utilization",
  "point",
  "points",
  "leaderboard",
  "streak",
  "streaks",
  "karma",
  "performance",
  "accuracy",
  "efficiency",
  "grade",
  "grades",
  "duration",
  "elapsed",
  "throughput",
  "kpi",
  "kpis",
  "metric",
  "metrics",
]);
/** Long forbidden words, caught even when a name runs them together or splits them (`completionRate`, `deviationcount`). */
const SCORE_JOINED = ["conformance", "productivity", "leaderboard", "percentage", "percentile", "utilisation", "utilization", "deviationcount", "errorcount", "mistakecount", "stopcount", "errorrate", "completionrate", "stepsperhour", "minutestaken", "secondstaken", "timetaken", "tardiness", "lateness"];
/** Words that count, before or after the thing counted (`deviationCount`, `totalDeviations`, `numErrors`). */
const COUNT_WORDS = ["count", "counts", "total", "totals", "tally", "number", "num"];
/** Words that make a count about mistakes when a count follows them (lint 2). */
const COUNTED = new Set(["error", "errors", "deviation", "deviations", "mistake", "mistakes", "miss", "misses", "late", "lateness", "stop", "stops", "exception", "exceptions"]);
/** Words that name a position (lint 3). */
const POSITION_WORDS = new Set(["position", "positions", "location", "locations", "latitude", "longitude", "lat", "lng", "lon", "coord", "coords", "coordinate", "coordinates", "geo", "geolocation", "gps", "altitude", "heading", "whereabouts", "geohash", "latlng", "latlon", "lnglat"]);
const POSITION_JOINED = ["latitude", "longitude", "geohash", "coordinate", "geolocation", "latlng", "latlon", "lnglat", "pluscode", "what3words"];
/** Words that name money held, routed, cut, costed, priced, valued, or booked (lint 5; §9.2 test 12; GOING-FORWARD §10). */
const MONEY_WORDS = new Set([
  "balance",
  "balances",
  "payout",
  "payouts",
  "split",
  "splits",
  "fee",
  "fees",
  "escrow",
  "escrowed",
  "commission",
  "commissions",
  "wallet",
  "custody",
  "cost",
  "costs",
  "costing",
  "price",
  "prices",
  "pricing",
  "valuation",
  "valuations",
  "till",
  "tills",
  "tax",
  "taxes",
  "taxation",
  "deduction",
  "deductions",
  "salary",
  "salaries",
  "payroll",
  "wage",
  "wages",
]);
const MONEY_JOINED = [
  "payout",
  "escrow",
  "balance",
  "commission",
  "heldamount",
  "platformcut",
  "servicecharge",
  "takerate",
  "unitcost",
  "costprice",
  "totalcost",
  "unitprice",
  "saleprice",
  "valuation",
  "stockvalue",
  "cashdrawer",
  "generalledger",
  "taxfiling",
  "deduction",
  "salary",
  "payroll",
];
/** Words that make a field about a person rather than a thing, a place or work (lint 1). */
const PERSONAL_WORDS = new Set(["phone", "telephone", "mobile", "email", "whatsapp", "cnic", "passport", "birthday", "birth", "dob", "gender", "religion", "sect", "caste", "tribe", "ethnicity", "nationality", "health", "diagnosis", "salary", "residence", "home", "father", "mother", "husband", "wife", "spouse", "parent", "family"]);
/**
 * Names that say who powers a thing, never what it does (lint 8): the ecosystem's parts and products, and the
 * providers of models. Matched anywhere in a name or a word, in any case.
 */
export const POWERED_BY: readonly string[] = ["oreoasis", "duedale", "kashscript", "indusland", "indorania", "chakor", "hudhud", "neuron", "claude", "anthropic", "openai", "chatgpt", "gpt-", "gemini", "mistral", "llama", "deepseek", "qwen", "kimi", "ہدہد"];
/** The words a person's seat may never be grouped or filtered by (lint 3; §9.2 test 2). */
export const PERSON_WORDS: readonly string[] = ["seat", "actor", "person", "by", "people", "user", "member", "doer", "worker"];
/* The floor under a total of the second format (OS-M1; §13.3): whole words of a name, in English, as every list here is. */
/** A kind whose rows are people on the other side, or what one seat is given. `client` is one: a client may be one person, and no manifest says it is not. */
const OTHER_PERSON = new Set("guest customer client patient tenant visitor resident passenger traveller traveler student pupil patron buyer payer contact employee staff individual man woman child parent lodger attendee mandate invitation passkey".split(" "));
/** What another service names that stands for somebody's visit. */
const SOMEBODYS_STAY = new Set("booking reservation arrival departure appointment".split(" "));
/** A kind whose rows are somebody's own time. */
const PEOPLES_TIME = new Set("shift swap hours overtime availability leave absence attendance roster rota timesheet holiday sickness holder worked".split(" "));
/** A yes or no that says whose a row is, or whether somebody signed. Words that hold somebody's name are PERSON_WORDS' own. */
const WHOSE = new Set("you your yours own self holder signed agreed accepted confirmed acknowledged".split(" "));
/** Whether a whole word of a name is in a list, or is one of its words with an s. */
const names = (name: string, ...lists: readonly { has(w: string): boolean }[]): boolean => wordsOf(name).some((w) => lists.some((l) => l.has(w) || (w.endsWith("s") && l.has(w.slice(0, -1)))));
const PERSONS = new Set(PERSON_WORDS);
/** The types of field that say whose a row is, or hold rows that do. */
const WHOSE_TYPES = new Set(["seat", "role", "mandate", "rows"]);

/** An identifier's words: `deviationCount` → deviation, count; `work-opened` → work, opened. */
export function wordsOf(identifier: string): string[] {
  return identifier
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_.\-/]+/)
    .map((x) => x.toLowerCase())
    .filter(Boolean);
}

const joined = (identifier: string): string => identifier.toLowerCase().replace(/[^a-z]/g, "");

/**
 * A word as a person reads it, for lint 12 (OS-11r): compatibility forms folded, case folded, and every mark, space and
 * stop between the letters taken away. Before, only the ends were trimmed and the case lowered, so "Done." or "Done ✓"
 * passed beside a state's "Done".
 */
const asRead = (word: string): string => word.normalize("NFKC").toLocaleLowerCase().replace(/[^\p{L}\p{N}\p{M}]/gu, "");

/** The forbidden word a name carries — a score, a rank, a rate, a count of mistakes — or null (lint 2). */
export function scoreWordIn(identifier: string): string | null {
  const ws = wordsOf(identifier);
  const hit = ws.find((x) => SCORE_WORDS.has(x));
  if (hit !== undefined) return hit;
  for (let i = 0; i < ws.length - 1; i++) {
    if (COUNTED.has(ws[i]!) && COUNT_WORDS.includes(ws[i + 1]!)) return `${ws[i]} ${ws[i + 1]}`;
    if (COUNT_WORDS.includes(ws[i]!) && COUNTED.has(ws[i + 1]!)) return `${ws[i]} ${ws[i + 1]}`;
  }
  return SCORE_JOINED.find((w) => joined(identifier).includes(w)) ?? null;
}

export const positionWordIn = (identifier: string): string | null => wordsOf(identifier).find((x) => POSITION_WORDS.has(x)) ?? POSITION_JOINED.find((w) => joined(identifier).includes(w)) ?? null;
export const moneyWordIn = (identifier: string): string | null => wordsOf(identifier).find((x) => MONEY_WORDS.has(x)) ?? MONEY_JOINED.find((w) => joined(identifier).includes(w)) ?? null;
export const personalWordIn = (identifier: string): string | null => wordsOf(identifier).find((x) => PERSONAL_WORDS.has(x)) ?? null;
export const poweredByIn = (text: string): string | null => POWERED_BY.find((p) => text.toLowerCase().includes(p)) ?? (/\bgpt\b/i.test(text) ? "gpt" : null);

/** Every name a manifest gives: objects, fields, states, acts, inputs, roles, views, totals, settings, set-up steps. With where it is. */
export function namesOf(m: Manifest): Array<{ readonly at: string; readonly name: string }> {
  const out: Array<{ at: string; name: string }> = [];
  for (const [o, d] of Object.entries(m.objects)) {
    out.push({ at: `objects.${o}`, name: o });
    for (const f of Object.keys(d.fields)) out.push({ at: `objects.${o}.fields.${f}`, name: f });
    for (const s of d.states) out.push({ at: `objects.${o}.states`, name: s });
  }
  for (const [a, d] of Object.entries(m.acts)) {
    out.push({ at: `acts.${a}`, name: a });
    for (const [i, id] of Object.entries(d.inputs)) {
      out.push({ at: `acts.${a}.inputs.${i}`, name: i });
      for (const v of id.oneOf ?? []) out.push({ at: `acts.${a}.inputs.${i}.oneOf`, name: v });
    }
  }
  for (const r of Object.keys(m.roles)) out.push({ at: `roles.${r}`, name: r });
  for (const v of Object.keys(m.views)) out.push({ at: `views.${v}`, name: v });
  for (const t of Object.keys(m.totals)) out.push({ at: `totals.${t}`, name: t });
  for (const s of Object.keys(m.settings ?? {})) out.push({ at: `settings.${s}`, name: s });
  for (const s of Object.keys(m.setup ?? {})) out.push({ at: `setup.${s}`, name: s });
  for (const dev of m.devices ?? []) out.push({ at: "devices", name: dev });
  for (const ex of m.exchanges ?? []) out.push({ at: "exchanges", name: ex });
  return out;
}

export { statesOfEffect };

/** The lookups a lint makes across a manifest and the ones it requires. */
function lookups(m: Manifest, others: readonly Manifest[]) {
  const all = [m, ...others];
  return {
    all,
    objectOf: (kind: string): ObjectDecl | undefined => all.map((x) => (Object.prototype.hasOwnProperty.call(x.objects, kind) ? x.objects[kind] : undefined)).find((x) => x !== undefined),
    actOf: (name: string) => all.map((x) => (Object.prototype.hasOwnProperty.call(x.acts, name) ? x.acts[name] : undefined)).find((x) => x !== undefined),
    roleOf: (name: string) => all.map((x) => (Object.prototype.hasOwnProperty.call(x.roles, name) ? x.roles[name] : undefined)).find((x) => x !== undefined),
    viewOf: (name: string): ViewDecl | undefined => all.map((x) => (Object.prototype.hasOwnProperty.call(x.views, name) ? x.views[name] : undefined)).find((x) => x !== undefined),
    aboutOf: (kind: string): string | undefined => all.map((x) => (Object.prototype.hasOwnProperty.call(x.objects, kind) ? x.objects[kind]!.about : undefined)).find((x) => x !== undefined),
    madeByOf: (kind: string, state: string): readonly string[] | undefined => {
      for (const x of all) {
        const o = Object.prototype.hasOwnProperty.call(x.objects, kind) ? x.objects[kind] : undefined;
        if (o?.madeBy !== undefined && Object.prototype.hasOwnProperty.call(o.madeBy, state)) return o.madeBy[state];
      }
      return undefined;
    },
  };
}

/**
 * The words a manifest must write, by convention (format.ts's header): every key a page will
 * look up — the confirmed acts' sentences among them.
 */
/** The objects of a manifest only its exchanges' files write: no view, act, total or other object names them. */
export function writtenOnly(m: Manifest): Set<string> {
  const named = new Set<string>();
  for (const v of Object.values(m.views)) {
    named.add(v.object);
    const walk = (r: RowsDecl | undefined): void => {
      if (r === undefined) return;
      if (r.from !== undefined) named.add(r.from);
      for (const x of r.of ?? []) walk(x);
      for (const n of Object.values(r.nest ?? {})) {
        named.add(n.kind);
        walk(n);
      }
    };
    walk(v.rows);
  }
  for (const a of Object.values(m.acts)) {
    named.add(a.on);
    for (const i of Object.values(a.inputs)) if (i.kind !== undefined) named.add(i.kind);
  }
  for (const t of Object.values(m.totals)) named.add(t.counts);
  for (const o of Object.values(m.objects)) for (const f of Object.values(o.fields)) for (const k of [f.kind, ...(f.kinds ?? [])]) if (k !== undefined) named.add(k);
  return new Set(Object.values(m.exports ?? {}).map((x) => x.object).filter((o) => !named.has(o)));
}

export function wordKeysOf(m: Manifest, others: readonly Manifest[], inForce: InForce): string[] {
  heldInForce(inForce);
  const look = lookups(m, others);
  const keys = new Set<string>();
  const written = writtenOnly(m);
  for (const [o, d] of Object.entries(m.objects)) {
    // An object only an exchange's file writes is never drawn, so it carries no words (OS-13, 4 of 4).
    if (written.has(o)) continue;
    keys.add(`object.${o}`);
    for (const f of Object.keys(d.fields)) keys.add(`field.${f}`);
    for (const s of d.states) keys.add(`state.${o}.${s}`);
  }
  for (const [a, d] of Object.entries(m.acts)) {
    keys.add(`act.${a}`);
    for (const i of Object.keys(d.inputs)) keys.add(`field.${i}`);
    if (heldConfirm(a, d, look, inForce)) keys.add(`act.${a}.confirm`);
  }
  for (const r of Object.keys(m.roles)) keys.add(`role.${r}`);
  for (const v of Object.keys(m.views)) {
    keys.add(`view.${v}`);
    keys.add(`view.${v}.empty`);
  }
  for (const t of Object.keys(m.totals)) keys.add(`total.${t}`);
  for (const s of Object.keys(m.settings ?? {})) keys.add(`setting.${s}`);
  for (const s of Object.keys(m.setup ?? {})) keys.add(`setup.${s}`);
  for (const x of m.exchanges ?? []) keys.add(`exchange.${x}`);
  for (const k of Object.values(m.refusals ?? {})) keys.add(k);
  for (const c of DEVIATION_CLASSES) keys.add(`class.${c}`);
  for (const c of CONSEQUENCES) keys.add(`consequence.${c}`);
  for (const h of HELPER_MODES) keys.add(`helper.${h}`);
  // The frame's groupings, and each a view or a total of this manifest groups by (OS-13, 4 of 4).
  for (const g of new Set<string>([...GROUPINGS, ...Object.values(m.views).map((v) => v.groupBy), ...Object.values(m.totals).flatMap((t) => t.by)])) keys.add(`grouping.${g}`);
  return [...keys].sort();
}

/** The inputs a confirmed act's sentence must cover: everything a tap records but the generated id and the ledger's own shapes. */
export function confirmSlotsOf(m: Manifest, act: string): string[] {
  const d = m.acts[act];
  if (d === undefined) return [];
  return Object.entries(d.inputs)
    .filter(([, i]) => !KEPT_INPUT_TYPES.includes(i.type) && i.type !== "new-id" && i.type !== "compiler")
    .map(([name]) => name);
}

/** What goes with a manifest into the lints: the ones it requires, its words, and theirs. */
export interface LintInput {
  readonly others?: readonly Manifest[];
  /** The manifest's own merged words (wordsTableOf). */
  readonly words: Words;
  /** The required manifests' words, for keys they already wrote. */
  readonly othersWords?: Words;
  /** The acts in force for whoever checks (R3, R8): their pinned classes and confirms, `NONE_IN_FORCE` when none. */
  readonly inForce: InForce;
}

/**
 * Lint a manifest that has read (`readManifest`). Returns every breach, in words; empty when it holds.
 */
/**
 * BUD-1's D (WS-12): a lint's path is its code, and the sentence after it is for people
 * reading tests and logs. A release build defines KASH_DIAG to false, and every sentence literal
 * folds away with it — the lint still refuses, saying the path alone. Unbundled (every test, the host),
 * the sentences ride whole. The check is written at each site because the bundler folds the define
 * locally but does not carry a module const into a function this long.
 */
declare const KASH_DIAG: boolean | undefined;

export function lintManifest(m: Manifest, input: LintInput): string[] {
  if (typeof input?.words !== "object" || input.words === null) {
    throw new TypeError((typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("lintManifest reads the manifest's own words: pass { words: wordsTableOf(docs).words, inForce }.") : "");
  }
  // The acts in force held to their shape before anything is read (OS-11t; §7.3): one TypeError for a missing table or a malformed one.
  heldInForce(input.inForce);
  const p: string[] = [];
  const add = (at: string, problem: string): void => void p.push(`${at}: ${problem}`);
  const others = input.others ?? [];
  const look = lookups(m, others);
  const { objectOf, actOf, roleOf, viewOf, aboutOf } = look;
  const combined: Words = { ...(input.othersWords ?? {}), ...input.words };
  /** Whether this manifest is in the second format (OS-M1): its own rules ask it, so a `/2` manifest's verdict never moves. */
  const next = m.format === MANIFEST_FORMAT_3;
  const wordOf = (key: string) => (Object.prototype.hasOwnProperty.call(combined, key) ? combined[key] : undefined);
  const seatFieldsOf = (o: ObjectDecl): string[] => Object.entries(o.fields).filter(([, f]) => f.type === "seat").map(([f]) => f);
  /** The types that may order rows, be computed, or fill a slot as plain words. */
  const PLAIN_ORDER = new Set(["label", "text", "role", "time", "day", "version", "state", "entry", "step", "sticker", "link", "class", "consequence", "helper", "bool"]);

  /* ── 1. no object is about a person; the seat's fields are closed ─── */
  for (const [o, d] of Object.entries(m.objects)) {
    if ((d.about as string) === "person" || (d.about as string) === "people") add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an object is about a thing, a place, work, the organisation or a seat — never a person") : "");
    if (d.about === "seat" && o !== "seat") add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("only the seat itself is about a seat: nothing else is kept on one (§9.2 test 9)") : "");
    if (o === "seat") for (const f of Object.keys(d.fields)) if (!SEAT_FIELDS.includes(f)) add(`objects.seat.fields.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a seat holds ${SEAT_FIELDS.join(", ")}, and nothing else about a person`) : "");
    for (const f of Object.keys(d.fields)) {
      const personal = personalWordIn(f);
      if (personal !== null) add(`objects.${o}.fields.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a field about a person ("${personal}"), whatever its object says it is about`) : "");
    }
  }
  for (const [a, d] of Object.entries(m.acts)) {
    for (const [i, id] of Object.entries(d.inputs)) {
      const personal = personalWordIn(i);
      if (personal !== null) add(`acts.${a}.inputs.${i}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an input about a person ("${personal}")`) : "");
      for (const v of id.oneOf ?? []) {
        const vp = personalWordIn(v);
        if (vp !== null) add(`acts.${a}.inputs.${i}.oneOf`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a choice about a person ("${vp}")`) : "");
      }
    }
  }
  for (const dev of m.devices ?? []) {
    const personal = personalWordIn(dev);
    if (personal !== null) add("devices", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a device about a person ("${personal}")`) : "");
  }
  for (const ex of m.exchanges ?? []) {
    const personal = personalWordIn(ex);
    if (personal !== null) add("exchanges", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an exchange about a person ("${personal}")`) : "");
  }

  /* ── 2, 3, 5: no score, no position, no money, in any name ──────────── */
  for (const { at, name } of namesOf(m)) {
    const score = scoreWordIn(name);
    if (score !== null) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" is a score, a rank, a rate or a count of mistakes ("${score}")`) : "");
    const pos = positionWordIn(name);
    if (pos !== null) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" names a position ("${pos}")`) : "");
    const money = moneyWordIn(name);
    if (money !== null) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" names money held, routed or cut ("${money}")`) : "");
  }

  /* ── 3. nothing groups or filters by a seat ─────────────────────────── */
  // The frame's groupings, or the kind of an object in force that is not about a seat (OS-13, 4 of 4).
  const groupable = (g: string): boolean => (GROUPINGS as readonly string[]).includes(g) || (!PERSON_WORDS.includes(g.toLowerCase()) && objectOf(g) !== undefined && objectOf(g)!.about !== "seat");
  for (const [v, d] of Object.entries(m.views)) {
    if (!groupable(d.groupBy)) add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a view groups by ${GROUPINGS.join(", ")} or an object's kind — never a seat`) : "");
    // A param names an object by its kind, so its value is that object's id; never a seat's, under any name.
    for (const param of d.params) {
      const obj = objectOf(param);
      if (PERSON_WORDS.includes(param.toLowerCase()) || obj === undefined || obj.about === "seat") add(`views.${v}.params`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${param}": a view is asked for by an object's id, never by a seat, an actor or a person`) : "");
    }
  }
  for (const [t, d] of Object.entries(m.totals)) {
    for (const g of d.by) if (!(next && g === MONTH) && (!groupable(g) || g === "nothing")) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a total groups by procedure, place, thing, period or an object's kind — never "${g}"`) : "");
  }

  /* ── 4. no helper does an act that binds; none touches one about a person ── */
  // Read with the plan's §4.1 and §4.5 (OS-6): an act that binds is never a helper's to do, but a helper may
  // lay out its exact bytes for a person to sign — "prepares". A judgement about a person is never even drafted.
  for (const [a, d] of Object.entries(m.acts)) {
    if (d.consequence === "binds" && d.helper === "does") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("no helper does an act that binds: it may lay out the exact bytes, and a person signs them") : "");
    if (d.consequence === "about-a-person" && d.helper !== "no") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("no helper does or prepares an act about a person") : "");
    if (d.consequence === "reaches-out" && d.helper !== "no") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("no helper does or prepares an act that reaches outside until the standing rules are built") : "");
    // OS-13f F8: no helper does a frame act, prepares a binding authority frame act, or touches a host/person/named act.
    const isFrame = d.frame === true || frameRequired(d, aboutOf);
    if (isFrame && d.helper === "does") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("no helper does a frame act") : "");
    if (isFrame && (d.consequence === "binds" || CLASS_RANK[classFloorOn(d, aboutOf)] >= CLASS_RANK.binds) && d.helper !== "no") {
      add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("no helper does or prepares a binding frame act that grants, ends or opens authority") : "");
    }
    if (!whoIsRoles(d.who) && d.who !== "anyone" && d.helper !== "no") {
      add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no helper does or prepares an act whose who is "${d.who}"`) : "");
    }
    // An act that asks for a receipt crosses the boundary: it binds, or reaches out under a rule — never routine.
    if (d.boundary !== "inside" && d.consequence !== "binds" && d.consequence !== "reaches-out") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act that crosses the boundary binds, or reaches out under a rule") : "");
  }

  /* ── 6. every act under a rule names its rule ──────────────────────── */
  for (const [a, d] of Object.entries(m.acts)) {
    const on = objectOf(d.on);
    // Under a procedure: an act on work, or one that names work or a step in its inputs, wherever its object is.
    const touchesWork = Object.values(d.inputs).some((i) => i.type === "step" || (i.kinds ?? (i.kind !== undefined ? [i.kind] : [])).some((k) => objectOf(k)?.about === "work"));
    if ((on?.about === "work" || touchesWork) && d.rule === null) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act on work is done under a procedure's rule, and names it") : "");
  }

  /* ── 7. a stop is offered wherever work is ─────────────────────────── */
  // Wherever work is: a view of work, or a view that nests rows of work that can be stopped.
  const showsWork = (object: string): boolean => {
    const obj = objectOf(object);
    if (obj === undefined) return false;
    if (obj.about === "work") return true;
    return Object.values(obj.fields).some((f) => f.type === "rows" && f.kind !== undefined && objectOf(f.kind)?.about === "work" && (objectOf(f.kind)?.states.includes("stopped") ?? false));
  };
  for (const [v, d] of Object.entries(m.views)) {
    if (showsWork(d.object) && !d.acts.includes("stop")) add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a stop is offered wherever work is") : "");
    // Work a person lists or queues can be stopped: its object has a "stopped" state for the Stop to move it to.
    if ((d.kind === "list" || d.kind === "queue") && objectOf(d.object)?.about === "work" && !(objectOf(d.object)?.states.includes("stopped") ?? false)) add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`work listed here (${d.object}) has no "stopped" state for the Stop`) : "");
  }
  if (Object.values(m.views).some((d) => objectOf(d.object)?.about === "work") && actOf("stop") === undefined) add("acts", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("work is shown, so the stop is declared") : "");

  /* ── 8. names say what a thing does, never who powers it ───────────── */
  if (poweredByIn(m.id) !== null) add("manifest.id", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${m.id}" says who powers it`) : "");
  for (const { at, name } of namesOf(m)) {
    const who = poweredByIn(name);
    if (who !== null) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" says who powers it ("${who}")`) : "");
  }
  for (const [k, w] of Object.entries(input.words)) {
    for (const [lang, text] of Object.entries(w)) {
      const who = poweredByIn(text);
      if (who !== null) add(`words.${k}.${lang}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${who}")`) : "");
    }
  }
  for (const [o, d] of Object.entries(m.objects)) {
    const who = poweredByIn(d.term);
    if (who !== null) add(`objects.${o}.term`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${who}")`) : "");
  }
  for (const [a, d] of Object.entries(m.acts)) {
    const entryWho = poweredByIn(d.entry);
    if (entryWho !== null) add(`acts.${a}.entry`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${entryWho}")`) : "");
    if (d.joint !== undefined) {
      const jointWho = poweredByIn(d.joint);
      if (jointWho !== null) add(`acts.${a}.joint`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${jointWho}")`) : "");
    }
    if (d.boundary !== "inside") {
      const recWho = poweredByIn(d.boundary.receipt);
      if (recWho !== null) add(`acts.${a}.boundary.receipt`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${recWho}")`) : "");
    }
  }
  const scanRowsPoweredBy = (at: string, r: RowsDecl | undefined): void => {
    if (r === undefined) return;
    for (const [f, src] of Object.entries(r.compute ?? {})) {
      const exprs = typeof src === "string" ? [src] : src.flatMap((c) => [c.when, c.value]);
      for (const expr of exprs) {
        const who = poweredByIn(expr);
        if (who !== null) add(`${at}.compute.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`says who powers it ("${who}")`) : "");
      }
    }
    for (const [i, part] of (r.of ?? []).entries()) scanRowsPoweredBy(`${at}.of[${i}]`, part);
    for (const [n, nd] of Object.entries(r.nest ?? {})) scanRowsPoweredBy(`${at}.nest.${n}`, nd);
  };
  for (const [v, d] of Object.entries(m.views)) scanRowsPoweredBy(`views.${v}.rows`, d.rows);

  /* ── 9. no act declares a consequence below its floor (R3), nor below an act in force's pinned class (OS-11r) ── */
  for (const [a, d] of Object.entries(m.acts)) {
    const floor = classFloorOn(d, aboutOf);
    if (CLASS_RANK[d.consequence] < CLASS_RANK[floor]) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`what this act does gives it the floor "${floor}": a manifest may not declare it "${d.consequence}"`) : "");
    else if (CLASS_RANK[d.consequence] < CLASS_RANK[heldClass(a, d, aboutOf, input.inForce)]) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an act in force is pinned at "${heldClass(a, d, aboutOf, input.inForce)}": no manifest may declare it "${d.consequence}", whatever shape it gives it`) : "");
    // OS-13f F7: who: "anyone" (no mandate) is never allowed on acts that reach out, bind, or are about a person; signs must match who and boundary.
    if (d.who === "anyone" && CLASS_RANK[heldClass(a, d, aboutOf, input.inForce)] >= CLASS_RANK["reaches-out"]) {
      add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`who: "anyone" is not allowed on an act of class "${heldClass(a, d, aboutOf, input.inForce)}"`) : "");
    }
    if (d.signs.includes("counterparty") && d.boundary === "inside") add(`acts.${a}.signs`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ('"counterparty" signs only an act that crosses the boundary') : "");
    if (d.signs.includes("host") !== (d.who === "host")) add(`acts.${a}.signs`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ('"host" signs if and only if who is "host"') : "");
    if (d.signs.includes("person") !== (d.who === "person")) add(`acts.${a}.signs`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ('"person" signs if and only if who is "person"') : "");
  }

  /* ── 10. the frame's own stay the frame's (R5) ──────────────────────── */
  const rowsKinds = (r: RowsDecl | undefined, into: Set<string>): Set<string> => {
    if (r === undefined) return into;
    if (r.from !== undefined) into.add(r.from);
    for (const l of Object.values(r.look ?? {})) for (const k of l.in) into.add(k);
    for (const part of r.of ?? []) rowsKinds(part, into);
    for (const n of Object.values(r.nest ?? {})) rowsKinds(n, into.add(n.kind));
    return into;
  };
  for (const [v, d] of Object.entries(m.views)) {
    const drawn = rowsKinds(d.rows, new Set([d.object]));
    const required = [...drawn].some((k) => objectOf(k)?.about === "seat" || k === "helper" || k === "model");
    if (required && d.frame !== true) add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a view over seats, helpers or models is the frame's own: declare it frame") : "");
  }
  for (const [a, d] of Object.entries(m.acts)) {
    if (frameRequired(d, aboutOf) && d.frame !== true) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act that grants, ends or opens authority is the frame's own: declare it frame") : "");
  }
  for (const [v, d] of Object.entries(m.views)) {
    if (d.frame === true) continue;
    for (const a of d.acts) {
      const act = actOf(a);
      if (act?.frame === true) add(`views.${v}.acts`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${a}" is the frame's own, and is offered on frame views alone`) : "");
    }
  }

  /* ── 11. a seat is shown only beside its row's subject (R6) ─────────── */
  for (const [o, d] of Object.entries(m.objects)) {
    const seats = seatFieldsOf(d);
    if (seats.length === 0) continue;
    if (d.subject === undefined) add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an object that shows a seat names its subject: the field that says what the row is") : "");
    else {
      const sd = d.fields[d.subject];
      if (sd === undefined) add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its subject "${d.subject}" is not one of its fields`) : "");
      else if (sd.type !== "label" && sd.type !== "text") add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a subject is a label or text") : "");
    }
  }
  for (const [v, d] of Object.entries(m.views)) {
    const obj = objectOf(d.object);
    if (obj === undefined) continue;
    const shownSeats = d.fields.filter((f) => obj.fields[f]?.type === "seat");
    if (shownSeats.length > 0 && obj.subject !== undefined && !d.fields.includes(obj.subject)) {
      add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`it shows ${shownSeats.join(", ")} without the row's subject "${obj.subject}": a seat is never drawn without what the row is`) : "");
    }
  }

  /* ── 12. no heading's word is a state's word, in any language (R7) ──── */
  {
    const stateWords = new Map<string, Set<string>>();
    for (const lang of LANGUAGES) stateWords.set(lang, new Set());
    for (const [k, w] of Object.entries(combined)) {
      if (!k.startsWith("state.")) continue;
      for (const lang of LANGUAGES) if (w[lang] !== undefined) stateWords.get(lang)!.add(asRead(w[lang]));
    }
    for (const [k, w] of Object.entries(input.words)) {
      if (!/^(field|object|view|total|grouping)\./.test(k) || k.endsWith(".empty")) continue;
      for (const lang of LANGUAGES) {
        const text = w[lang] === undefined ? undefined : asRead(w[lang]);
        // A tick or any other mark beside a heading is a false tick by itself (R7; OS-11r).
        if (w[lang] !== undefined && /[\p{So}\p{Sk}]/u.test(w[lang])) add(`words.${k}.${lang}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${w[lang]}" carries a symbol: a heading with a tick or a mark beside it would be a false tick (R7)`) : "");
        if (text !== undefined && stateWords.get(lang)!.has(text)) add(`words.${k}.${lang}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${w[lang]}" is a state's word: a heading that reads as a state would be a false tick (R7)`) : "");
      }
    }
  }

  /* ── 13. every confirmed act says its sentence, covering what it records (R8) ── */
  for (const [a, d] of Object.entries(m.acts)) {
    if (!heldConfirm(a, d, look, input.inForce)) continue;
    const w = wordOf(`act.${a}.confirm`);
    if (w === undefined) {
      add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a confirmed act says its sentence: write act." + a + ".confirm in every language") : "");
      continue;
    }
    for (const slot of confirmSlotsOf(m, a)) {
      for (const lang of LANGUAGES) {
        if (w[lang] !== undefined && !w[lang].includes(`{${slot}}`)) add(`words.act.${a}.confirm.${lang}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the sentence must cover every input a tap records: no {${slot}}`) : "");
      }
    }
  }

  /* ── 14. conditions: FEEL only, never over who somebody is ──────────── */
  // A declared view's rows (OS-11; every view since OS-13): every condition FEEL over the source kind's fields read
  // through refs, a seat said to be there or not and nothing else; every key a row sends declared, and sent from somewhere;
  // every offer one the view declares, its tests on the viewer the engine's closed few.
  type Scope = Record<string, StaticType>;
  type Given = { readonly type: string; readonly kind?: string; readonly kinds?: readonly string[] };
  const own = <V>(o: Readonly<Record<string, V>> | undefined, k: string): V | undefined => (o !== undefined && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
  /** What a path reads through a row, refs followed (`work.rule`, `rule.exceptionsTo`): its type, and the kind an id or a ref names. */
  const pathType = (obj: ObjectDecl, objKind: string, path: string): Given | undefined => {
    let on = obj;
    let onKind = objKind;
    let rule = false;
    const parts = path.split(".");
    for (const [i, seg] of parts.entries()) {
      const last = i === parts.length - 1;
      if (seg === "id") return last ? { type: "id", kind: onKind } : undefined;
      if (seg === "state" || (seg === "hash" && rule)) return last ? { type: "label" } : undefined;
      const fd = own(on.fields, seg);
      if (fd === undefined || fd.type === "rows") return undefined;
      if (last) return { type: fd.type, kind: fd.kind, kinds: fd.kinds };
      const next = fd.type === "ref" ? fd.kind : fd.type === "rule" ? "rule" : undefined;
      const no = next === undefined ? undefined : objectOf(next);
      if (next === undefined || no === undefined) return undefined;
      [on, onKind, rule] = [no, next, fd.type === "rule"];
    }
    return undefined;
  };
  /** The types sent as plain words, a yes or no or a number: computed by FEEL, or read as held. */
  const PLAIN_SENT = new Set(["label", "text", "sticker", "link", "bool", "version", "role", "step", "class", "consequence", "helper", "entry", "source"]);
  /** Whether what is given may be sent as the declared field: a ref names the field's kind; plain is plain; anything else, its own type. */
  const fits = (out: FieldDecl, from: Given): boolean => {
    if (out.type === "ref") {
      const outKinds = out.kinds ?? (out.kind === undefined ? [] : [out.kind]);
      const fromKinds = from.kinds ?? (from.kind === undefined ? [] : [from.kind]);
      return (from.type === "ref" || from.type === "id") && fromKinds.length > 0 && fromKinds.every((k) => outKinds.includes(k));
    }
    if (PLAIN_SENT.has(out.type)) return PLAIN_SENT.has(from.type) || from.type === "id";
    return from.type === out.type;
  };
  const BARE = /^[a-z][a-zA-Z]*(?:\.[a-z][a-zA-Z]*)*$/;
  const isBare = (s: string): boolean => BARE.test(s) && s !== "true" && s !== "false" && s !== "null";
  const checkRowsLevel = (at: string, rows: RowsDecl, outKind: string, view: ViewDecl, params: Scope, parent: Scope | null, top: boolean): void => {
    const outObj = objectOf(outKind);
    if (outObj === undefined) return void add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${outKind}"`) : "");
    if (rows.of === undefined) return void checkRowsPart(at, rows, outKind, outObj, view, params, parent, top, []);
    const givens = rows.of.map((part, i) => checkRowsPart(`${at}.of[${i}]`, part, outKind, outObj, view, params, parent, top, rows.order ?? []));
    // A union is ordered together by what every part gives: each part's computed value, or its source's field.
    for (const k of rows.order ?? []) {
      if (givens.some((g) => !g.has(k))) add(`${at}.order`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${k}" is not given by every part`) : "");
      else
        for (const g of givens) {
          const t = g.get(k)!;
          if ((t.type === "id" && t.kind !== undefined && objectOf(t.kind)?.about === "seat") || (t.type !== "id" && !PLAIN_ORDER.has(t.type))) {
            add(`${at}.order`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`rows are never ordered by a ${t.type === "id" ? "seat" : t.type}`) : "");
            break;
          }
        }
    }
  };
  /** Check one part's rows; answer the names it gives, which a union may order by. */
  const checkRowsPart = (at: string, d: RowsDecl, outKind: string, outObj: ObjectDecl, view: ViewDecl, params: Scope, parent: Scope | null, top: boolean, unionOrder: readonly string[]): Map<string, Given> => {
    const srcKind = d.from ?? outKind;
    const src = objectOf(srcKind);
    const given = new Map<string, Given>();
    if (src === undefined) {
      add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${srcKind}" to draw rows from`) : "");
      return given;
    }
    const fields = followedTypesOf(src, objectOf);
    const names: Scope = { asOf: T.dateTime, origin: T.string, ...params, ...(parent === null ? {} : { parent: T.context(parent) }), ...fields };
    const reserved = new Set(Object.keys(names));
    given.set("id", { type: "id", kind: srcKind });
    for (const [f, fd] of Object.entries(src.fields)) if (fd.type !== "rows") given.set(f, { type: fd.type, kind: fd.kind, kinds: fd.kinds });
    for (const [name, l] of Object.entries(d.look ?? {})) {
      const lat = `${at}.look.${name}`;
      if (reserved.has(name)) add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" is a name the row already has`) : "");
      // `on: "id"`, the row itself (OS-13, for OS-7's stock): the rows whose `by` names this row.
      // The second format may match further references (OS-M1), each held as the first is.
      const matches = [{ by: l.by, on: l.on }, ...(l.also ?? [])].map((x) => ({ ...x, decl: (x.on === "id" ? { type: "ref", kind: srcKind } : own(src.fields, x.on)) as FieldDecl | undefined }));
      for (const x of matches) if (x.decl === undefined || x.decl.type !== "ref") add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`on "${x.on}" is not a ref field of ${srcKind}, nor id`) : "");
      if (new Set(matches.map((x) => x.by)).size !== matches.length) add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a field is matched once") : "");
      let take: FieldDecl | undefined;
      for (const k of l.in) {
        const ko = objectOf(k);
        if (ko === undefined) {
          add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${k}"`) : "");
          continue;
        }
        for (const x of matches) {
          const by = own(ko.fields, x.by);
          if (by === undefined || by.type !== "ref" || (x.decl?.kind !== undefined && by.kind !== x.decl.kind)) add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`by "${x.by}" is not a ref of ${k} to what "${x.on}" names`) : "");
        }
        const t = own(ko.fields, l.take);
        if (t === undefined || t.type === "rows") add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`take "${l.take}" is not a field of ${k}`) : "");
        else if (take === undefined) take = t;
        else if (t.type !== take.type || t.kind !== take.kind) add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`take "${l.take}" is not the same kind of value in every kind looked in`) : "");
      }
      // A quantity summed: whole units of an item, in one unit; never a count of what a person did.
      if (l.sum === true && take !== undefined && take.type !== "quantity") add(lat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("only a quantity is summed: a sum of anything else would be a count") : "");
      if (take === undefined) continue;
      const target = take.type === "ref" && take.kind !== undefined ? objectOf(take.kind) : undefined;
      names[name] = target !== undefined ? T.context({ ...followedTypesOf(target, objectOf, REF_HOPS - 1), id: T.string }) : staticTypeOf(take.type);
      given.set(name, { type: take.type, kind: take.kind });
    }
    for (const [name, day] of Object.entries(d.days ?? {})) {
      const dat = `${at}.days.${name}`;
      if (reserved.has(name) || own(d.look, name) !== undefined) add(dat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${name}" is a name the row already has`) : "");
      const of = own(src.fields, day.of);
      if (day.of !== "asOf" && (of === undefined || (of.type !== "time" && of.type !== "day"))) add(dat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`of "${day.of}" is not a time field of ${srcKind}, nor asOf`) : "");
      names[name] = T.string;
      given.set(name, { type: "label" });
    }
    const seatFields = seatFieldsOf(src);
    const feel = (path: string, s: string, yesNo: boolean, scope: Scope = names): void => {
      for (const problem of checkCondition(s, scope, { yesNo, seatFields }).problems) add(path, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (problem) : "");
    };
    if (d.self === true && src.about !== "seat") add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("self is the viewer's own seat: rows of seats alone") : "");
    if (d.id !== undefined) feel(`${at}.id`, d.id, false);
    if (d.when !== undefined) feel(`${at}.when`, d.when, true);
    for (const [i, s] of (d.state ?? []).entries()) {
      if (!outObj.states.includes(s.is)) add(`${at}.state[${i}]`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s.is}" is not a state of ${outKind}`) : "");
      feel(`${at}.state[${i}].when`, s.when, true);
    }
    // A computed value: a path read as the row holds it, or FEEL giving plain words, a yes or no or a number.
    const computed = new Set(Object.keys(d.compute ?? {}));
    const givenBy = (value: string): Given | undefined => {
      if (own(d.look, value) !== undefined || own(d.days, value) !== undefined) return given.get(value);
      return pathType(src, srcKind, value);
    };
    const isOrderable = (g: Given): boolean => (g.type === "id" ? !(g.kind !== undefined && objectOf(g.kind)?.about === "seat" && view.frame !== true) : PLAIN_ORDER.has(g.type));
    const checkValue = (path: string, value: string, out: FieldDecl | undefined): Given => {
      const from = isBare(value) ? givenBy(value) : undefined;
      if (from === undefined) {
        feel(path, value, false);
        if (out !== undefined && !PLAIN_SENT.has(out.type)) add(path, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a ${out.type} is read as the row holds it: name it by its path`) : "");
        return { type: "label" };
      }
      if (out !== undefined && !fits(out, from)) add(path, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a ${out.type}${out.kind === undefined ? "" : ` of ${out.kind}`} is not given by "${value}" (${from.type}${from.kind === undefined ? "" : ` of ${from.kind}`})`) : "");
      if (out === undefined && !isOrderable(from)) add(path, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`rows are never ordered by a ${from.type === "id" ? "seat" : from.type}`) : "");
      return from;
    };
    const sentDefault = (): readonly string[] => {
      if (top) return view.fields;
      return Object.keys(outObj.fields).filter((f) => (outObj.fields[f]!.type === "rows" ? own(d.nest, f) !== undefined : given.has(f) || computed.has(f)));
    };
    const sent = d.fields ?? sentDefault();
    for (const [f, c] of Object.entries(d.compute ?? {})) {
      const cat = `${at}.compute.${f}`;
      const out = own(outObj.fields, f);
      if (!sent.includes(f) && !(d.order ?? []).includes(f) && !unionOrder.includes(f)) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a value no row sends only orders the rows: order by it, or send it") : "");
      const seen: Given[] = [];
      if (typeof c === "string") seen.push(checkValue(cat, c, sent.includes(f) ? out : undefined));
      else
        for (const [i, k] of c.entries()) {
          feel(`${cat}[${i}].when`, k.when, true);
          seen.push(checkValue(`${cat}[${i}].value`, k.value, sent.includes(f) ? out : undefined));
        }
      const badOrder = seen.find((g) => !isOrderable(g));
      given.set(f, out !== undefined && sent.includes(f) ? { type: out.type, kind: out.kind } : (badOrder ?? { type: "label" }));
    }
    const allowed = top ? view.fields : Object.keys(outObj.fields);
    for (const f of sent) {
      const out = own(outObj.fields, f);
      if (out === undefined || !allowed.includes(f)) {
        add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a field ${top ? "the view declares" : `of ${outKind}`}`) : "");
        continue;
      }
      if (out.type === "rows") {
        if (own(d.nest, f) === undefined) add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" nests rows: declare its nest`) : "");
        continue;
      }
      if (computed.has(f)) continue;
      const from = given.get(f);
      if (from === undefined) add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is sent from nowhere: compute it, look it up, or draw from a kind that holds it`) : "");
      else if (!fits(out, from)) add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is a ${out.type}${out.kind === undefined ? "" : ` of ${out.kind}`}, and ${srcKind} gives a ${from.type}${from.kind === undefined ? "" : ` of ${from.kind}`}`) : "");
    }
    for (const [f, s] of Object.entries(d.present ?? {})) {
      if (!sent.includes(f)) add(`${at}.present.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("only a field the row sends is sent while a condition holds") : "");
      feel(`${at}.present.${f}`, s, true);
    }
    for (const f of d.order ?? []) {
      const g = given.get(f);
      if (g === undefined) add(`${at}.order`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a field of ${srcKind}, nor a value this part gives`) : "");
      else if (g.type !== "id" && !PLAIN_ORDER.has(g.type)) add(`${at}.order`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`rows are never ordered by a ${g.type}`) : "");
    }
    // A nested row's own rows (an earlier gap in the format): drawn with `parent` bound to this row as its source gives it.
    for (const [f, n] of Object.entries(d.nest ?? {})) {
      const nat = `${at}.nest.${f}`;
      const out = own(outObj.fields, f);
      if (out === undefined || out.type !== "rows") {
        add(nat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`not a rows field of ${outKind}`) : "");
        continue;
      }
      if (out.kind !== n.kind) add(nat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`it nests ${out.kind}, not ${n.kind}`) : "");
      if (!sent.includes(f)) add(nat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a nest no row sends") : "");
      checkRowsLevel(nat, n, n.kind, view, params, fields, false);
    }
    // Offers: a list, in order; each act one the view declares; the viewer's tests the engine's closed few.
    const withState: Scope = { ...names, state: T.string };
    for (const [i, o] of (d.offers ?? []).entries()) {
      const oat = `${at}.offers[${i}]`;
      if (!view.acts.includes(o.act)) add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`offers "${o.act}", which the view does not declare`) : "");
      if (o.to !== undefined && own(src.fields, o.to)?.type !== "seat") add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`to "${o.to}" is not a seat field of ${srcKind}`) : "");
      // Whom a row waits on is told to nobody, and a host knows it waits by an act on its own kind (OS-M1): an offer to a seat
      // by an act on another kind would leave that seat's name in every answer. A module's host holds it by code of its own.
      const offered = next && m.kind === "cartridge" && o.to !== undefined ? actOf(o.act) : undefined;
      if (offered !== undefined && offered.on !== srcKind) add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${o.act}" acts on ${offered.on}: an offer to a seat is by an act on the row's own kind, or a page would name who has not signed`) : "");
      // A named act is offered to the seat its row names, or to nobody: no mandate makes one anybody's (d84, P3).
      if (actOf(o.act)?.who === "named" && o.to === undefined) add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${o.act}" is a named act: it is offered to the seat a field names (to)`) : "");
      if (actOf(o.act)?.who === "host") add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${o.act}" is the host's own act, and no row offers it`) : "");
      if (o.role !== undefined && pathType(src, srcKind, o.role)?.type !== "role") add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`role "${o.role}" does not read a role`) : "");
      if (o.row !== undefined && src.about !== "seat") add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("row tests whether a row is the viewer's own seat: rows of seats alone") : "");
      for (const b of o.by ?? []) if (b.startsWith("role:") && roleOf(b.slice(5)) === undefined) add(oat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no role "${b.slice(5)}"`) : "");
      if (o.when !== undefined) feel(`${oat}.when`, o.when, true, withState);
    }
    // The Stop is always in reach (d43; lint 7, row by row): rows of work that can be stopped declare it, as every answer
    // is checked to carry it (`answerProblems`), so a declaration that leaves it out is refused before anything is drawn.
    if (outObj.about === "work" && outObj.states.includes("stopped") && !(d.offers ?? []).some((o) => o.act === "stop")) add(`${at}.offers`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("rows of work that can be stopped offer the stop") : "");
    return given;
  };
  for (const [v, d] of Object.entries(m.views)) {
    if (objectOf(d.object) === undefined) continue;
    // Every view declares its rows (OS-13): no code computes one.
    if (d.rows === undefined) {
      add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a view declares its rows: no code computes one") : "");
      continue;
    }
    const params: Scope = {};
    for (const param of d.params) params[param] = T.string;
    checkRowsLevel(`views.${v}.rows`, d.rows, d.object, d, params, null, true);
    for (const a of d.offer ?? []) if (!d.acts.includes(a)) add(`views.${v}.offer`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`offers "${a}", which the view does not declare`) : "");
    // What a page offers when the view has no rows is offered from the view itself, or the empty page offers nothing.
    for (const a of d.whenEmpty ?? []) if (d.acts.includes(a) && !(d.offer ?? []).includes(a)) add(`views.${v}.whenEmpty`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${a}" is drawn when there are no rows, and the view does not offer it from itself`) : "");
  }
  // An exchange's file (OS-13, 4 of 4): its rows checked as a view's of no act, and what the frame writes of them.
  for (const [x, d] of Object.entries(m.exports ?? {})) {
    const at = `exports.${x}`;
    if (!(m.exchanges ?? []).includes(x)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an exchange's file is written for an exchange the manifest names") : "");
    const obj = objectOf(d.object);
    if (obj === undefined) {
      add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${d.object}"`) : "");
      continue;
    }
    for (const f of d.fields) {
      if (obj.fields[f] === undefined || obj.fields[f]!.type === "rows") add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a field of ${d.object} a row sends`) : "");
      // No file carries a seat (§6.1's line: no seat or person column): what leaves for the firm's own books names nobody.
      else if (obj.fields[f]!.type === "seat") add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is a seat, and no exchange's file carries one`) : "");
    }
    for (const k of rowsKinds(d.rows, new Set([d.object]))) {
      if (objectOf(k)?.about === "seat") add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`draws from "${k}", which is about a seat: no exchange's file carries seats`) : "");
    }
    checkRowsLevel(`${at}.rows`, d.rows, d.object, viewOfExport(d), {}, null, true);
    if (d.as === "csv") {
      const headers = d.columns.map((c) => c.column);
      if (new Set(headers).size !== headers.length) add(`${at}.columns`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a header is written once") : "");
      for (const c of d.columns) {
        const [f, part] = c.is.split(".");
        const sent = c.is === "id" || c.is === "state" ? true : d.fields.includes(f!) && (part === undefined || obj.fields[f!]?.type === "ref");
        if (!sent) add(`${at}.columns`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.is}" is not id, state, a field the rows send, or a sent ref's id or title`) : "");
      }
    } else if (d.fields.join(",") !== ICS_FIELDS.join(",")) add(`${at}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an iCalendar feed's rows send ${ICS_FIELDS.join(", ")}, in that order`) : "");
  }
  // choices: a view's rows, or the offered row's nested rows; narrowed only over what the chosen thing is, never who.
  for (const [a, d] of Object.entries(m.acts)) {
    for (const [i, id] of Object.entries(d.inputs)) {
      const c = id.choose;
      if (c === undefined) continue;
      const at = `acts.${a}.inputs.${i}.choose`;
      // From a list another service brings in (the second format's): an id alone, held to a shape, and never somebody's.
      if (c.exchange !== undefined) {
        const from = look.all.find((x) => (x.exchanges ?? []).includes(c.exchange!));
        if (from === undefined) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no exchange "${c.exchange}"`) : "");
        else if (own(from.exports, c.exchange) !== undefined) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.exchange}" writes a file: it gives out, and brings no list in`) : "");
        if (id.type !== "label") add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("another service's id is a label alone: what this house holds is chosen from a view") : "");
        if (id.oneOf !== undefined) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("it is still typed where no list comes, so it stands beside no closed choice") : "");
        if (!(d.does?.checks ?? []).some((k) => "shape" in k && k.input === i && ID_SHAPES.includes(k.shape))) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`what is signed is held to a shape: this input has no check of one of ${ID_SHAPES.join(", ")}`) : "");
        const sets = [d.does?.sets, ...(d.does?.also ?? []).map((x) => x.sets)].flatMap((s) => Object.entries(s ?? {})).filter(([, v]) => v !== null && "input" in v && v.input === i).map(([f]) => f);
        if (d.consequence === "about-a-person" || objectOf(d.on)?.about === "seat" || [i, c.list ?? "", d.on, ...sets].some((n) => names(n, OTHER_PERSON, PERSONS, SOMEBODYS_STAY))) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("it would choose a person or a counterparty from another service's list: none is chosen so") : "");
        continue;
      }
      let chosenKind: string | undefined;
      if (c.view !== undefined) {
        const view = viewOf(c.view);
        if (view === undefined) {
          add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no view "${c.view}"`) : "");
          continue;
        }
        chosenKind = view.object;
        if (c.at !== undefined) {
          const fd = objectOf(view.object)?.fields[c.at];
          if (fd?.type !== "rows" || fd.kind === undefined) {
            add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.at}" is not a rows field of ${view.object}`) : "");
            continue;
          }
          chosenKind = fd.kind;
        }
      } else if (c.at !== undefined) {
        const kinds = new Set<string>();
        for (const x of look.all) for (const o of Object.values(x.objects)) {
          const fd = o.fields[c.at];
          if (fd?.type === "rows" && fd.kind !== undefined) kinds.add(fd.kind);
        }
        if (kinds.size !== 1) {
          add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.at}" must be a rows field of exactly one kind (found ${kinds.size})`) : "");
          continue;
        }
        chosenKind = [...kinds][0];
      }
      const chosen = chosenKind !== undefined ? objectOf(chosenKind) : undefined;
      if (chosen === undefined) {
        add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("the chosen object cannot be found") : "");
        continue;
      }
      if (c.when !== undefined) {
        const aboutSeat = chosen.about === "seat";
        // `you` is refused since WS-10 (OS-11r): it compared a row's seat with the viewer's, which the founder's ruling of
        // 2026-12-04 refuses, and no evaluator ever bound it. It stays in scope only to be refused by name.
        const r = checkCondition(c.when, scopeOf(chosen, aboutSeat ? { you: T.boolean } : {}, objectOf), { yesNo: true, seatFields: [...seatFieldsOf(chosen), ...(aboutSeat ? ["you"] : [])], allowYou: false });
        for (const problem of r.problems) add(`${at}.when`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (problem) : "");
      }
    }
  }

  /* ── 15. settings and set-up ────────────────────────────────────────── */
  for (const [name, s] of Object.entries(m.settings ?? {})) {
    if (actOf(s.act) === undefined) add(`settings.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${s.act}"`) : "");
    if (viewOf(s.view) === undefined) add(`settings.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no view "${s.view}"`) : "");
  }
  for (const [name, s] of Object.entries(m.setup ?? {})) {
    if (s.act !== undefined && actOf(s.act) === undefined) add(`setup.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${s.act}"`) : "");
    if (s.view !== undefined && viewOf(s.view) === undefined) add(`setup.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no view "${s.view}"`) : "");
    if (viewOf(s.done.view) === undefined) add(`setup.${name}.done`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no view "${s.done.view}"`) : "");
    // The done-view's rows, typed by its object (OS-11r, OS-13f F3): on seats, a set-up step may count rows or check state, never filter by name, id, key, or role.
    const doneObject = viewOf(s.done.view) === undefined ? undefined : objectOf(viewOf(s.done.view)!.object);
    const doneFields = doneObject === undefined ? { id: T.string, state: T.string } : doneObject.about === "seat" ? { state: T.string } : fieldTypesOf(doneObject, objectOf);
    const r = checkCondition(s.done.when, { rows: T.list(T.context(doneFields)), asOf: T.dateTime }, { yesNo: true });
    for (const problem of r.problems) add(`setup.${name}.done.when`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (problem) : "");
    if (s.after !== undefined && (s.after === name || !Object.prototype.hasOwnProperty.call(m.setup ?? {}, s.after))) add(`setup.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`after names another step of this set-up`) : "");
  }

  /* ── the format: references resolve ────────────────────────────────── */
  for (const [o, d] of Object.entries(m.objects)) {
    for (const [f, fd] of Object.entries(d.fields)) for (const k of fd.kinds ?? (fd.kind !== undefined ? [fd.kind] : [])) if (objectOf(k) === undefined) add(`objects.${o}.fields.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${k}"`) : "");
    for (const mv of d.moves) {
      const e = statesOfEffect(mv);
      if (e === null) add(`objects.${o}.moves`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${mv}" is not "from -> to"`) : "");
      else for (const s of [e.from, e.to]) if (s !== null && !d.states.includes(s)) add(`objects.${o}.moves`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of its states`) : "");
    }
    for (const s of d.over ?? []) if (!d.states.includes(s)) add(`objects.${o}.over`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of its states`) : "");
    for (const [s, acts] of Object.entries(d.madeBy ?? {})) {
      if (!d.states.includes(s)) add(`objects.${o}.madeBy`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of its states`) : "");
      for (const a of acts) {
        const act = actOf(a);
        if (act === undefined) add(`objects.${o}.madeBy.${s}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${a}"`) : "");
        else if (act.on !== o) add(`objects.${o}.madeBy.${s}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${a}" acts on ${act.on}, not ${o}`) : "");
      }
    }
    // WS-10: each act's moment is a time field of the object, and the act is one that makes a state of it.
    const makers = new Set(Object.values(d.madeBy ?? {}).flat());
    for (const [a, f] of Object.entries(d.madeAt ?? {})) {
      if (!makers.has(a)) add(`objects.${o}.madeAt.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${a}" makes none of ${o}'s states`) : "");
      const fd = d.fields[f];
      if (fd === undefined || (fd.type !== "time" && fd.type !== "day")) add(`objects.${o}.madeAt.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a time field of ${o}`) : "");
    }
    if (d.readers !== undefined && d.readers !== "every-seat" && actOf(d.readers.holding) === undefined) add(`objects.${o}.readers`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${d.readers.holding}"`) : "");
    for (const [f, fd] of Object.entries(d.fields)) if (fd.readers !== undefined && fd.readers !== "every-seat" && actOf(fd.readers.holding) === undefined) add(`objects.${o}.fields.${f}.readers`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${fd.readers.holding}"`) : "");
  }
  // A role's usual groups (OS-M1): roles in force, and never itself. They give nothing, so nothing else is asked of them.
  for (const [r, d] of Object.entries(m.roles)) for (const u of d.usually ?? []) {
    if (u === r) add(`roles.${r}.usually`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a role is not given with itself") : "");
    else if (roleOf(u) === undefined) add(`roles.${r}.usually`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no role "${u}"`) : "");
  }
  const prefixes = new Map<string, string>();
  for (const x of look.all) for (const [o, d] of Object.entries(x.objects)) if (d.id !== undefined) {
    const seen = prefixes.get(d.id);
    if (seen !== undefined && seen !== o) add(`objects.${o}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its id prefix "${d.id}" is ${seen}'s too`) : "");
    prefixes.set(d.id, o);
  }
  for (const [a, d] of Object.entries(m.acts)) {
    const on = objectOf(d.on);
    if (on === undefined) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${d.on}"`) : "");
    const e = statesOfEffect(d.effect);
    if (e === null) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its effect "${d.effect}" is not "from -> to"`) : "");
    else if (on !== undefined) for (const s of [e.from, e.to]) if (s !== null && !on.states.includes(s)) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its effect's "${s}" is not one of ${d.on}'s states`) : "");
    for (const [i, id] of Object.entries(d.inputs)) for (const k of id.kinds ?? (id.kind !== undefined ? [id.kind] : [])) if (objectOf(k) === undefined) add(`acts.${a}.inputs.${i}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${k}"`) : "");
    if (whoIsRoles(d.who)) {
      for (const r of d.who) {
        const role = roleOf(r);
        if (role === undefined) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no role "${r}"`) : "");
        else if (!role.acts.includes(a)) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its who names "${r}", whose bundle does not hold it`) : "");
      }
    }
    if (d.ruleFrom !== undefined) {
      const id = d.inputs[d.ruleFrom];
      if (id === undefined || id.type !== "ref" || id.kind === undefined) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`ruleFrom names a ref input of one kind`) : "");
      else if (!Object.values(objectOf(id.kind)?.fields ?? {}).some((f) => f.type === "rule")) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`ruleFrom's "${id.kind}" carries no rule`) : "");
    }
    if (d.exactlyOne !== undefined) {
      for (const i of d.exactlyOne) {
        const id = d.inputs[i];
        if (id === undefined) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`exactlyOne names "${i}", which is not an input`) : "");
        else if (id.optional !== true) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`exactlyOne's "${i}" must be optional: exactly one is given`) : "");
      }
    }
    if (d.samePerson === true && !Object.values(d.inputs).some((i) => i.type === "seat")) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("samePerson is for an act that names a seat") : "");
    // A value read from another input's chosen row (OS-11, 2 of 4): that input is this act's, and declares its choices.
    for (const [i, id] of Object.entries(d.inputs)) {
      if (id.fills?.from !== "choice") continue;
      const source = id.fills.input === undefined ? undefined : d.inputs[id.fills.input];
      if (source === undefined || id.fills.input === i || source.choose === undefined) add(`acts.${a}.inputs.${i}.fills`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a value read from a choice names another input of this act that declares its choices") : "");
      if (source?.choose?.exchange !== undefined) add(`acts.${a}.inputs.${i}.fills`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("the other side's word for what was chosen is shown and never written: only its id is signed") : "");
      if (id.fills.field === undefined) add(`acts.${a}.inputs.${i}.fills`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a value read from a choice names the chosen row's field") : "");
    }
  }
  /* ── OS-13, 3 of 4: what an act does, declared ──────────────
     Every act of a cartridge says what it does, and the core carries it out with no code of the cartridge's; the core's
     own acts are the frame's law, in code, and declare none. Every path resolves through declared inputs and fields,
     every state named is its object's, every value written lands on a field its object declares, every code refused with
     is registered with its words, and nothing reaches the core's objects but making a thing and saying when it falls due. */
  {
    // A cartridge declares every act; the core's own are code; a module of OS-7's may declare its acts.
    const cartridge = m.kind === "cartridge";
    const theCore = m.id === "core";
    // The kinds a declared act makes: the core keeps them as plain objects, and only these does a declared act move.
    const made = new Set<string>();
    const ownMade = new Set<string>();
    for (const x of look.all)
      for (const d of Object.values(x.acts))
        if (d.does !== undefined && statesOfEffect(d.effect)?.from === null) {
          made.add(d.on);
          if (x === m) ownMade.add(d.on);
        }
    type Resolved = { readonly type: string; readonly kind?: string } | null;
    /** A path through an act's inputs and the refs they name, to what its last word names. */
    const resolve = (inputs: ActDeclInputs, path: string): Resolved => {
      const [first, ...rest] = path.split(".");
      const i = Object.prototype.hasOwnProperty.call(inputs, first!) ? inputs[first!] : undefined;
      if (i === undefined) return null;
      let here: { type: string; kind?: string } = i.type === "ref" || i.type === "new-id" ? (i.kind === undefined ? { type: "ref-of-several" } : { type: "ref", kind: i.kind }) : { type: i.type };
      for (const seg of rest) {
        if (here.type !== "ref" || here.kind === undefined) return null;
        const f = objectOf(here.kind)?.fields[seg];
        if (f === undefined || f.type === "rows" || !Object.prototype.hasOwnProperty.call(objectOf(here.kind)!.fields, seg)) return null;
        here = f.type === "ref" ? (f.kind === undefined ? { type: "ref-of-several" } : { type: "ref", kind: f.kind }) : { type: f.type };
      }
      return here;
    };
    // The highest consequence class guarding each (kind, state) across all manifests in scope (OS-13f F5, OS-13g J1):
    // every state reached by effect.to, does.also.state, or madeBy takes the guard of the highest class that reaches it.
    const stateGuard = new Map<string, (typeof CONSEQUENCES)[number]>();
    const raiseGuard = (kind: string, state: string, c: (typeof CONSEQUENCES)[number]): void => {
      const key = `${kind}\0${state}`;
      const prev = stateGuard.get(key);
      if (prev === undefined || CLASS_RANK[c] > CLASS_RANK[prev]) stateGuard.set(key, c);
    };
    for (const x of look.all) {
      for (const [an, ad] of Object.entries(x.acts)) {
        const cls = heldClass(an, ad, aboutOf, input.inForce);
        const eff = statesOfEffect(ad.effect);
        if (eff !== null) raiseGuard(ad.on, eff.to, cls);
        for (const al of ad.does?.also ?? []) {
          if ("makes" in al || al.state === undefined) continue;
          const r = resolve(ad.inputs, al.at);
          if (r !== null && r.type === "ref" && r.kind !== undefined) raiseGuard(r.kind, al.state, cls);
        }
      }
      for (const [k, od] of Object.entries(x.objects)) {
        for (const [st, makers] of Object.entries(od.madeBy ?? {})) {
          for (const an of makers) {
            const ad = actOf(an);
            if (ad !== undefined) raiseGuard(k, st, heldClass(an, ad, aboutOf, input.inForce));
          }
        }
      }
    }
    const codes = new Set<string>(look.all.flatMap((x) => Object.keys(x.refusals ?? {})));
    const fieldsOf = (kind: string): string[] => Object.entries(objectOf(kind)?.fields ?? {}).filter(([, f]) => f.type !== "rows").map(([f]) => f);
    const statesOf = (kind: string): readonly string[] => objectOf(kind)?.states ?? [];
    /** Unified state-guard rule (OS-13h): changing an object (its state or any field) needs the guard of every state it may stand in and every state it moves to. */
    const checkLintObjectTouch = (
      targetAt: string,
      cls: (typeof CONSEQUENCES)[number],
      kind: string,
      fromStates: readonly string[],
      toStates: readonly string[],
      verb: string,
    ): void => {
      for (const s of fromStates) {
        const guard = stateGuard.get(`${kind}\0${s}`);
        if (guard !== undefined && CLASS_RANK[cls] < CLASS_RANK[guard]) {
          add(targetAt, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${verb} ${kind} while in "${s}", which is guarded at "${guard}": no act below "${guard}" may change an object in that state`) : "");
        }
      }
      for (const s of toStates) {
        const guard = stateGuard.get(`${kind}\0${s}`);
        if (guard !== undefined && CLASS_RANK[cls] < CLASS_RANK[guard]) {
          add(targetAt, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${verb} ${kind} to "${s}", which is guarded at "${guard}": no act below "${guard}" may reach that state`) : "");
        }
      }
    };
    /** Whether a kind stands for the engine's engagements (OS-13, 4 of 4). */
    const engagementKind = (kind: string): boolean => {
      const e = objectOf(kind)?.engine;
      return e !== undefined && "engagement" in e;
    };
    const lintSets = (at: string, sets: Readonly<Record<string, SetDecl>>, allowed: readonly string[], inputs: ActDeclInputs, words: readonly string[]): void => {
      for (const [f, src] of Object.entries(sets)) {
        if (!allowed.includes(f)) add(`${at}.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`writes "${f}", which is not a field it may write (${allowed.join(", ")})`) : "");
        if (src === null) continue;
        if ("input" in src) {
          if (!Object.prototype.hasOwnProperty.call(inputs, src.input)) add(`${at}.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no input "${src.input}"`) : "");
          if (src.else !== undefined && resolve(inputs, src.else) === null) add(`${at}.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`else's path "${src.else}" names nothing`) : "");
        } else if ("path" in src) {
          if (resolve(inputs, src.path) === null) add(`${at}.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the path "${src.path}" names nothing`) : "");
        } else if (!words.includes(src.act)) add(`${at}.${f}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${src.act}" is not a word this act gives`) : "");
      }
    };
    for (const [a, d] of Object.entries(m.acts)) {
      if (d.boundary !== "inside") add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an act that crosses the boundary (${d.boundary.receipt}) runs only through the engine's port, never as a local act`) : "");
      const at = `acts.${a}.does`;
      if (d.does === undefined) {
        if (cartridge) add(`acts.${a}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act of a cartridge says what it does: the core runs no code of a cartridge's") : "");
        continue;
      }
      if (theCore) {
        add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("the core's own acts are the frame's law, carried out in code: none declares what it does") : "");
        continue;
      }
      const does = d.does;
      const effect = statesOfEffect(d.effect);
      const makes = effect?.from === null;
      const ownInputs = Object.entries(d.inputs).filter(([, i]) => i.kind === d.on && i.type === (makes ? "new-id" : "ref"));
      if (ownInputs.length !== 1) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the object it ${makes ? "makes" : "moves"} is named by exactly one ${makes ? "new-id" : "ref"} input of kind ${d.on}`) : "");
      if (!makes && !made.has(d.on)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`it moves a ${d.on}, which no declared act makes`) : "");
      else if (!Object.prototype.hasOwnProperty.call(m.objects, d.on)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`it moves a ${d.on}, which belongs to another manifest`) : "");
      if (effect !== null) {
        const ownInputName = ownInputs.length === 1 ? ownInputs[0]![0] : undefined;
        const ownStateChecks = ownInputName === undefined ? [] : (does.checks ?? []).filter((c): c is Extract<typeof c, { state: string }> => "state" in c && c.state === ownInputName);
        const ownFromStates = makes
          ? []
          : ownStateChecks.length === 0
            ? statesOf(d.on)
            : statesOf(d.on).filter((s) => ownStateChecks.every((c) => c.in.includes(s)));
        checkLintObjectTouch(at, d.consequence, d.on, ownFromStates, [effect.to], "changes");
      }
      const words: string[] = ["now", "by"];
      // The work: opened under the procedure's version in force, or acted on by its path; the rule is the act's then.
      if (does.work !== undefined) {
        words.push("rule");
        if (d.rule !== "procedure") add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ('an act on work is done under the procedure\'s rule ("rule": "procedure")') : "");
        if ("opens" in does.work) {
          const o = does.work.opens;
          const id = d.inputs[o.id];
          if (id === undefined || id.type !== "new-id" || id.kind !== "work") add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("opens's id names a new-id input of kind work") : "");
          const pr = d.inputs[o.procedure];
          if (pr === undefined || pr.type !== "ref" || pr.kind !== "procedure") add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("opens's procedure names a ref input of kind procedure") : "");
          if (d.ruleFrom !== o.procedure) add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("the rule is read from the procedure it opens under (ruleFrom)") : "");
          const ti = d.inputs[o.title];
          if (ti === undefined || ti.type !== "label") add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("opens's title names a label input") : "");
          if (o.thing !== undefined) {
            const r = resolve(d.inputs, o.thing);
            if (r === null || r.type !== "ref" || r.kind !== "thing") add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`opens's thing "${o.thing}" names no thing`) : "");
          }
        } else {
          const r = resolve(d.inputs, does.work.on);
          if (r === null || r.type !== "ref" || r.kind !== "work") add(`${at}.work`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`on "${does.work.on}" names no work`) : "");
        }
      } else if (d.rule === "procedure") add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act under a procedure's rule opens work or acts on it") : "");
      if (d.samePerson === true) words.push("samePerson");
      const checks = does.checks ?? [];
      const workChecks = checks.filter((c) => "work" in c).length;
      const onWork = does.work !== undefined && "on" in does.work;
      if (onWork ? workChecks !== 1 : workChecks !== 0) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (onWork ? "an act on work runs the work's checks once, where its checks say" : "only an act on work runs the work's checks") : "");
      const samePersonChecks = checks.filter((c) => "samePerson" in c).length;
      if ((d.samePerson === true) !== (samePersonChecks === 1) || samePersonChecks > 1) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act whose giver may be its receiver checks so once, and only such an act") : "");
      const namedChecks = checks.filter((c) => "named" in c).length;
      if ((d.who === "named") !== (namedChecks === 1) || namedChecks > 1) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("an act done by the seat its object names checks that once, and only such an act") : "");
      for (const [n, c] of checks.entries()) {
        const cat = `${at}.checks[${n}]`;
        if ("refuse" in c && !codes.has(c.refuse)) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.refuse}" is registered with its words by no manifest here`) : "");
        if ("state" in c) {
          const r = resolve(d.inputs, c.state);
          if (r === null || r.type !== "ref" || r.kind === undefined || !made.has(r.kind)) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the path "${c.state}" names no object a declared act makes`) : "");
          else for (const s of c.in) if (!statesOf(r.kind).includes(s)) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of ${r.kind}'s states`) : "");
        } else if ("same" in c) {
          const x = resolve(d.inputs, c.same);
          const y = resolve(d.inputs, c.as);
          if (x === null || y === null || x.type !== y.type || x.kind !== y.kind || (x.type !== "ref" && x.type !== "seat")) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.same}" and "${c.as}" name objects of one kind, or seats`) : "");
        } else if ("named" in c) {
          if (objectOf(d.on)?.fields[c.named]?.type !== "seat") add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.named}" is not a seat field of ${d.on}`) : "");
        } else if ("shape" in c) {
          const i = d.inputs[c.input];
          if (i === undefined || (i.type !== "label" && i.type !== "text")) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a shape is checked on a label or text input, and "${c.input}" is none`) : "");
          else if (c.shape === "one-of" && i.oneOf === undefined) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.input}" declares no oneOf`) : "");
        } else if ("unique" in c) {
          if (!fieldsOf(d.on).includes(c.unique) || d.inputs[c.unique] === undefined) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`unique names a field of ${d.on} and the input of that name`) : "");
        } else if ("samePerson" in c) {
          if (d.inputs[c.samePerson]?.type !== "seat") add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.samePerson}" is not a seat input`) : "");
        } else if ("accepted" in c) {
          // OS-13, 4 of 4: a milestone the engine reports accepted, in the engagement a ref input names.
          if (d.inputs[c.accepted]?.type !== "label") add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.accepted}" is not a label input`) : "");
          const of = d.inputs[c.of];
          if (of === undefined || of.type !== "ref" || of.kind === undefined || !engagementKind(of.kind)) add(cat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${c.of}" is not a ref input to a kind that stands for the engine's engagements`) : "");
        }
      }
      if (does.sets !== undefined) lintSets(`${at}.sets`, does.sets, fieldsOf(d.on), d.inputs, words);
      for (const [n, x] of (does.also ?? []).entries()) {
        const xat = `${at}.also[${n}]`;
        if ("makes" in x) {
          const id = d.inputs[x.id];
          if (id === undefined || id.type !== "new-id" || id.kind !== "thing") add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a thing made is named by a new-id input of kind thing") : "");
          lintSets(`${xat}.sets`, x.sets, ["name", "place", "dueBy"], d.inputs, words);
          continue;
        }
        const r = resolve(d.inputs, x.at);
        if (r === null || r.type !== "ref" || r.kind === undefined) {
          add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the path "${x.at}" names no object`) : "");
          continue;
        }
        if (r.kind === "thing") {
          if (x.in !== undefined || x.state !== undefined) add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a thing's state is the core's: another manifest only says when it falls due") : "");
          if (x.sets !== undefined) lintSets(`${xat}.sets`, x.sets, ["dueBy"], d.inputs, words);
        } else if (made.has(r.kind)) {
          if (!ownMade.has(r.kind)) add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a ${r.kind} belongs to another manifest: an act only moves its own manifest's objects`) : "");
          for (const s of [...(x.in ?? []), ...(x.state === undefined ? [] : [x.state])]) if (!statesOf(r.kind).includes(s)) add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of ${r.kind}'s states`) : "");
          const writesFields = x.sets !== undefined && Object.keys(x.sets).length > 0;
          if (x.state !== undefined || writesFields) {
            checkLintObjectTouch(xat, d.consequence, r.kind, x.in ?? statesOf(r.kind), x.state !== undefined ? [x.state] : [], "changes");
          }
          if (x.sets !== undefined) {
            lintSets(`${xat}.sets`, x.sets, fieldsOf(r.kind), d.inputs, words);
          }
        } else add(xat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a ${r.kind} is the core's: an act of a cartridge does nothing to it`) : "");
      }
      if (does.alone !== undefined) {
        const x = m.acts[does.alone];
        if (d.samePerson !== true) add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("alone is for an act whose giver may be its receiver") : "");
        else if (x === undefined || x.on !== d.on || x.who !== "named" || x.does === undefined || statesOfEffect(x.effect)?.from !== effect?.to) add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" is not the named act of this manifest that answers it`) : "");
        else {
          const xClass = heldClass(does.alone, x, aboutOf, input.inForce);
          if (CLASS_RANK[d.consequence] < CLASS_RANK[xClass]) add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" is "${xClass}": an act that runs it alone may not declare a lower class`) : "");
          if (heldConfirm(does.alone, x, look, input.inForce) && !heldConfirm(a, d, look, input.inForce)) add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" is confirmed: an act that runs it alone must be confirmed too`) : "");
          if (x.boundary !== "inside") add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" crosses the boundary and cannot run alone`) : "");
          if (x.helper === "no" && d.helper !== "no") add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" forbids helpers: an act that runs it alone may not allow one`) : "");
          if ((x.does.checks ?? []).some((c) => "accepted" in c)) add(`${at}.alone`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${does.alone}" requires an engine acceptance check and cannot run alone`) : "");
        }
      }
    }
    for (const [o, od] of Object.entries(m.objects)) {
      for (const [n, f] of (od.follows ?? []).entries()) {
        const fat = `objects.${o}.follows[${n}]`;
        if (theCore || !made.has(o)) add(fat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("only an object a declared act makes follows another's act") : "");
        const followed = actOf(f.act);
        const ref = od.fields[f.at];
        if (followed === undefined) add(fat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${f.act}"`) : "");
        else if (ref === undefined || ref.type !== "ref" || ref.kind !== followed.on) add(fat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f.at}" is not a ref of this object to the ${followed.on} that "${f.act}" is done on`) : "");
        for (const s of f.in ?? []) if (!od.states.includes(s)) add(fat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${s}" is not one of ${o}'s states`) : "");
        lintSets(`${fat}.sets`, f.sets, fieldsOf(o), followed?.inputs ?? {}, ["now", "by"]);
        if (followed !== undefined && Object.keys(f.sets).length > 0) {
          checkLintObjectTouch(fat, heldClass(f.act, followed, aboutOf, input.inForce), o, f.in ?? od.states, [], `follows "${f.act}" to change`);
        }
      }
    }
    /* ── OS-13, 4 of 4: what stands for the engine, declared ─────
       A kind a declared act makes may stand for the engine's engagements, or for their milestones, by fields it declares;
       a live view draws from one; an act asks the engine's joint only on a milestone's kind, sending the ref to its
       engagement and filled with the milestone's id the engine gives. The core reads nothing else of the cartridge's. */
    for (const [o, od] of Object.entries(m.objects)) {
      const e = od.engine;
      if (e === undefined) continue;
      const eat = `objects.${o}.engine`;
      if (theCore || !made.has(o)) add(eat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("only an object a declared act makes stands for the engine's") : "");
      if ("engagement" in e) {
        if (od.fields[e.engagement]?.type !== "label") add(eat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${e.engagement}" is not a label field of ${o}`) : "");
      } else {
        if (od.fields[e.milestones]?.type !== "label") add(eat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${e.milestones}" is not a label field of ${o}`) : "");
        const ref = od.fields[e.of];
        if (ref === undefined || ref.type !== "ref" || ref.kind === undefined || !engagementKind(ref.kind)) add(eat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${e.of}" is not a ref of ${o} to a kind that stands for the engine's engagements`) : "");
      }
    }
    const kindsDrawn = (r: RowsDecl | undefined, into: Set<string>): Set<string> => {
      if (r === undefined) return into;
      if (r.from !== undefined) into.add(r.from);
      for (const part of r.of ?? []) kindsDrawn(part, into);
      for (const n of Object.values(r.nest ?? {})) kindsDrawn(n, into.add(n.kind));
      return into;
    };
    for (const [at, vd] of [...Object.entries(m.views).map(([v, d]) => [`views.${v}`, d] as const), ...Object.entries(m.exports ?? {}).map(([x, d]) => [`exports.${x}`, viewOfExport(d)] as const)]) {
      if (vd.live !== true) continue;
      if (![...kindsDrawn(vd.rows, new Set([vd.object]))].some((k) => objectOf(k)?.engine !== undefined)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a live view draws from a kind that stands for the engine's") : "");
    }
    for (const [a, d] of Object.entries(m.acts)) {
      if (d.joint === undefined) continue;
      const jat = `acts.${a}`;
      if (!(ENGINE_JOINTS as readonly string[]).includes(d.joint)) {
        add(jat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a joint is one of the engine's: ${ENGINE_JOINTS.join(", ")}`) : "");
        continue;
      }
      const e = objectOf(d.on)?.engine;
      if (e === undefined || !("milestones" in e)) {
        add(jat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the engine's ${d.joint} is asked by an act on a kind that stands for its milestones, and ${d.on} does not`) : "");
        continue;
      }
      if (d.inputs[e.milestones]?.type !== "label") add(jat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the engine's answer fills "${e.milestones}", which is not a label input`) : "");
      const sent = d.inputs[e.of];
      if (sent === undefined || sent.type !== "ref" || sent.kind !== objectOf(d.on)?.fields[e.of]?.kind) add(jat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the joint sends "${e.of}", which is not a ref input to the engagement`) : "");
      // A helper records the engine's answer by making the milestone's object: the act names the object it makes.
      if (!Object.values(d.inputs).some((i) => i.type === "new-id" && i.kind === d.on)) add(jat, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`the joint's act makes no ${d.on}: it takes a new-id input of that kind`) : "");
    }
  }
  // A value read from where an act is offered (OS-13; OS-11r's recorded gap): the field is one a row offering the act sends
  // — the row, or the row it is nested in — somewhere these manifests offer it. Where a row does not send it the person is
  // asked (`filled`), so one site is enough; a name no site sends fills nothing anywhere, and is a slip. With no site that
  // offers the act from a row, the name is at least some object's field.
  {
    const sites = new Map<string, { readonly sent: readonly string[]; readonly parent: readonly string[] | null }[]>();
    for (const x of look.all)
      for (const vd of Object.values(x.views)) {
        const walk = (r: RowsDecl, outKind: string, top: boolean, parent: readonly string[] | null): void => {
          if (r.of !== undefined) return void r.of.forEach((part) => walk(part, part.from ?? outKind, top, parent));
          const sent = r.fields ?? (top ? vd.fields : Object.keys(objectOf(outKind)?.fields ?? {}));
          for (const o of r.offers ?? []) sites.set(o.act, [...(sites.get(o.act) ?? []), { sent, parent }]);
          for (const n of Object.values(r.nest ?? {})) walk(n, n.kind, false, sent);
        };
        if (vd.rows !== undefined) walk(vd.rows, vd.object, true, null);
      }
    const anyField = (f: string): boolean => look.all.some((x) => Object.values(x.objects).some((o) => Object.prototype.hasOwnProperty.call(o.fields, f)));
    for (const [a, d] of Object.entries(m.acts))
      for (const [i, id] of Object.entries(d.inputs)) {
        const f = id.fills;
        if (f === undefined || f.field === undefined || f.from === "choice") continue;
        const at = sites.get(a) ?? [];
        const sends = at.some((s) => (f.from === "row" ? s.sent : s.parent ?? []).includes(f.field!));
        if (at.length > 0 && !sends) add(`acts.${a}.inputs.${i}.fills`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads "${f.field}" from the ${f.from === "row" ? "row" : "row it is nested in"} where it is offered, and no row offering "${a}" ${f.from === "row" ? "sends" : "is nested in one that sends"} it`) : "");
        else if (at.length === 0 && !anyField(f.field)) add(`acts.${a}.inputs.${i}.fills`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads "${f.field}", which no object declares`) : "");
      }
  }
  for (const [r, d] of Object.entries(m.roles)) {
    for (const a of d.acts) {
      const act = actOf(a);
      if (act === undefined) add(`roles.${r}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${a}"`) : "");
      else if (!whoIsRoles(act.who) || !act.who.includes(r)) add(`roles.${r}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`holds "${a}", whose who does not name it`) : "");
    }
  }
  for (const [v, d] of Object.entries(m.views)) {
    const obj = objectOf(d.object);
    if (obj === undefined) add(`views.${v}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${d.object}"`) : "");
    else for (const f of d.fields) if (!Object.prototype.hasOwnProperty.call(obj.fields, f)) add(`views.${v}.fields`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a field of ${d.object}`) : "");
    for (const a of d.acts) if (actOf(a) === undefined) add(`views.${v}.acts`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${a}"`) : "");
    if (d.readers !== "every-seat" && actOf(d.readers.holding) === undefined) add(`views.${v}.readers`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no act "${d.readers.holding}"`) : "");
    if (d.opens !== undefined) {
      const target = viewOf(d.opens.view);
      if (target === undefined) add(`views.${v}.opens`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no view "${d.opens.view}"`) : "");
      else {
        if (!target.params.includes(d.opens.with)) add(`views.${v}.opens`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${d.opens.view}" takes ${target.params.length === 0 ? "no params" : target.params.join(", ")}, not "${d.opens.with}"`) : "");
        if (d.opens.from !== undefined) {
          const fd = obj?.fields[d.opens.from];
          if (fd?.type !== "ref" || fd.kind !== d.opens.with) add(`views.${v}.opens`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`from "${d.opens.from}" is not a ref to ${d.opens.with}`) : "");
        } else if (obj !== undefined && d.object !== d.opens.with) add(`views.${v}.opens`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`its rows are ${d.object}, and "${d.opens.view}" asks for ${d.opens.with}: name from`) : "");
      }
    }
    // R13 (WS-10): what a declared view's rows are computed from is read by at least the view's readers. A field or a nested
    // kind fewer seats may read could otherwise decide which rows a seat is shown, their order or their state. Since OS-13 every
    // part, nest, look-up and offer is read, and a ref read through (`work.rule`) as strictly as a field of the row's own.
    if (d.rows !== undefined && obj !== undefined) {
      const stricter = (r: Readers | undefined): boolean => r !== undefined && r !== "every-seat" && (d.readers === "every-seat" || d.readers.holding !== r.holding);
      const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const reads = (exprs: readonly string[], kind: string, on: ObjectDecl, at: string): void => {
        if (stricter(on.readers)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${kind}, which fewer seats may read than the view`) : "");
        for (const [f, fd] of Object.entries(on.fields)) {
          if (!stricter(fd.readers)) continue;
          const word = new RegExp(`(^|[^A-Za-z0-9_.])${esc(f)}([^A-Za-z0-9_]|$)`);
          if (exprs.some((e) => word.test(e))) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${kind}.${f}, which fewer seats may read than the view`) : "");
        }
        // Through a ref: the row it names is read, and any of its fields fewer seats may read (a field of that name anywhere).
        for (const [f, fd] of Object.entries(on.fields)) {
          const target = fd.type === "ref" && fd.kind !== undefined ? objectOf(fd.kind) : fd.type === "rule" ? objectOf("rule") : undefined;
          if (target === undefined || !exprs.some((e) => new RegExp(`(^|[^A-Za-z0-9_.])${esc(f)}\\.`).test(e))) continue;
          if (stricter(target.readers)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${fd.kind ?? "rule"} through "${f}", which fewer seats may read than the view`) : "");
        }
        for (const x of look.all) for (const [k, o] of Object.entries(x.objects)) for (const [f, fd] of Object.entries(o.fields)) {
          if (stricter(fd.readers) && exprs.some((e) => new RegExp(`\\.${esc(f)}([^A-Za-z0-9_]|$)`).test(e))) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${k}.${f} through a ref, which fewer seats may read than the view`) : "");
        }
      };
      const exprsOf = (r: RowsDecl): string[] =>
        [
          r.id,
          r.when,
          ...(r.order ?? []),
          ...(r.state ?? []).map((s) => s.when),
          ...Object.values(r.compute ?? {}).flatMap((c) => (typeof c === "string" ? [c] : c.flatMap((k) => [k.when, k.value]))),
          ...Object.values(r.present ?? {}),
          ...Object.values(r.days ?? {}).map((x) => x.of),
          ...Object.values(r.look ?? {}).flatMap((l) => [l.on, ...(l.also ?? []).map((x) => x.on)]),
          ...(r.offers ?? []).flatMap((o) => [o.when, o.role, o.to]),
        ].filter((e): e is string => typeof e === "string");
      const walk = (r: RowsDecl, kind: string, at: string): void => {
        if (r.of !== undefined) return void r.of.forEach((part, i) => walk(part, part.from ?? kind, `${at}.of[${i}]`));
        const srcKind = r.from ?? kind;
        const on = objectOf(srcKind);
        if (on !== undefined) reads(exprsOf(r), srcKind, on, at);
        for (const [n, l] of Object.entries(r.look ?? {})) for (const k of l.in) {
          const ko = objectOf(k);
          if (ko !== undefined) reads([l.by, l.take, ...(l.also ?? []).map((x) => x.by)], k, ko, `${at}.look.${n}`);
        }
        for (const [nf, nd] of Object.entries(r.nest ?? {})) walk(nd, nd.kind, `${at}.nest.${nf}`);
      };
      walk(d.rows, d.object, `views.${v}.rows`);
    }
    for (const a of d.whenEmpty ?? []) if (!d.acts.includes(a)) add(`views.${v}.whenEmpty`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${a}" is not one of the view's acts`) : "");
    for (const x of d.exchanges ?? []) if (!(m.exchanges ?? []).includes(x)) add(`views.${v}.exchanges`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${x}" is not one of the manifest's exchanges`) : "");
    if (d.slots !== undefined && obj !== undefined) {
      for (const [slot, f] of Object.entries(d.slots)) if (!Object.prototype.hasOwnProperty.call(obj.fields, f)) add(`views.${v}.slots.${slot}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${f}" is not a field of ${d.object}`) : "");
    }
  }

  /* ── a total of the second format says nothing of one seat, in a house of two (OS-M1; §13.3) ── */
  // The seats put in each other's place, its answer is the same; and no line is what one seat owes, or one seat's own time.
  const nextTotal = (t: string, d: TotalDecl, obj: ObjectDecl, exprs: readonly string[]): void => {
    const at = `totals.${t}`;
    // 1. Nothing it reads is a seat's: the row's fields, and those of every kind its refs reach, two hops, are looked for by
    //    name in all it reads, with what stands between quotation marks left out. A name that could be one is taken for one.
    const near = new Map<string, ObjectDecl>([[d.counts, obj]]);
    for (let hop = 0; hop < REF_HOPS; hop++) for (const o of [...near.values()]) for (const f of Object.values(o.fields)) {
      for (const k of f.type === "rule" ? ["rule"] : f.type === "ref" ? (f.kinds ?? [f.kind ?? ""]) : []) {
        const x = objectOf(k);
        if (x !== undefined) near.set(k, x);
      }
    }
    const read = new Set(exprs.flatMap((e) => e.replace(/"(?:[^"\\]|\\.)*"/g, " ").match(/[A-Za-z]+/g) ?? []));
    const whose = (f: string, fd: FieldDecl): boolean => WHOSE_TYPES.has(fd.type) || (fd.type === "bool" && names(f, WHOSE)) || (["bool", "label", "text", "measure"].includes(fd.type) && names(f, PERSONS));
    for (const [k, o] of near) for (const [f, fd] of Object.entries(o.fields)) if (read.has(f) && whose(f, fd)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${k}.${f}, which says whose it is: in a house of two seats the answer would be about one of them`) : "");
    // 2. People's time is neither counted nor summed.
    const judged = look.all.some((x) => Object.values(x.acts).some((a) => a.on === d.counts && a.consequence === "about-a-person"));
    if (judged || [d.counts, ...Object.keys(obj.fields)].some((n) => names(n, PEOPLES_TIME))) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${d.counts} is people's time, or judged about a person: no total is made of it`) : "");
    // 3. What waits on one seat's signature is not counted.
    const named = look.all.flatMap((x) => Object.entries(x.acts)).filter(([a, x]) => x.on === d.counts && statesOfEffect(x.effect)?.from === d.at && (x.who === "named" || offeredTo.has(a)));
    if (named.length > 0) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${d.at}" waits on one seat (${named.map(([a]) => a).join(", ")}): in a house of two a count of it names the other`) : "");
    // The same said elsewhere. Of a row worked out from others (no act is on it): it holds the seat, its role, or what a seat
    // holds. Of a state no act on this kind begins or ends (a task *in review*), where a signature that waits on one seat is on a kind that names this one.
    const kindsOf = (f: FieldDecl): readonly string[] => (f.type === "ref" ? (f.kinds ?? [f.kind ?? ""]) : []);
    const ofOne = ([f, fd]: [string, FieldDecl]): boolean => fd.type === "seat" && !/[a-z]By$/.test(f);
    const heldByOne = (k: string): boolean => Object.entries(objectOf(k)?.fields ?? {}).some(ofOne);
    const acts = look.all.flatMap((x) => Object.entries(x.acts));
    const turns = acts.filter(([, x]) => x.on === d.counts).map(([, x]) => statesOfEffect(x.effect));
    if (turns.length === 0) {
      for (const [f, fd] of Object.entries(obj.fields)) if (ofOne([f, fd]) || fd.type === "role" || kindsOf(fd).some(heldByOne)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${d.counts} is worked out from other rows, and its ${f} says whom one waits on: in a house of two a count of it names the other`) : "");
    } else if (obj.moves.some((mv) => statesOfEffect(mv)?.from === d.at) && !turns.some((e) => e?.from === d.at || e?.to === d.at)) {
      const by = acts.filter(([a, x]) => (x.who === "named" || offeredTo.has(a)) && typeof statesOfEffect(x.effect)?.from === "string" && Object.values(objectOf(x.on)?.fields ?? {}).some((fd) => kindsOf(fd).includes(d.counts)));
      if (by.length > 0) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${d.at}" begins and ends by what is signed on ${by[0]![1].on} (${by.map(([a]) => a).join(", ")}), and that waits on one seat: in a house of two a count of it names the other`) : "");
    }
    // 4. No line stands for a person.
    for (const g of d.by) {
      if (g === MONTH || (GROUPINGS as readonly string[]).includes(g)) continue;
      if (heldByOne(g) || names(g, OTHER_PERSON, PEOPLES_TIME, PERSONS)) add(at, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${g}" is a person, or held by one: no line of a total stands for somebody`) : "");
    }
    // 5. Two at once: the month, and one that is neither a day nor a procedure.
    const pairs = d.together ?? [];
    for (const pair of pairs) {
      for (const g of pair) if (!d.by.includes(g)) add(`${at}.together`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${g}" is not a grouping the total declares`) : "");
      const other = pair.find((g) => g !== MONTH);
      if (!pair.includes(MONTH)) add(`${at}.together`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("one of the two is the month: anything finer is one act, and so one seat's") : "");
      else if (other === "period") add(`${at}.together`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a day is in one month: the two at once say nothing more") : "");
      else if (other === "procedure") add(`${at}.together`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a procedure is often one role's, and in a house of two one seat holds it") : "");
    }
    if (new Set(pairs.map((x) => [...x].sort().join())).size !== pairs.length) add(`${at}.together`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("each pair is named once") : "");
    // 6. A sum is of whole units of an item, or of an amount with its currency.
    if (d.sum === undefined) return;
    const of = own(obj.fields, d.sum.of)?.type;
    if (of === "quantity") {
      if (d.sum.in !== undefined) add(`${at}.sum`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a quantity has its own unit: nothing else says what it is in") : "");
    } else if (of !== "label") add(`${at}.sum`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`a sum is of a quantity, or of an amount held as a label: "${d.sum.of}" is neither`) : "");
    else if (d.sum.in === undefined || d.sum.in === d.sum.of || own(obj.fields, d.sum.in)?.type !== "label") add(`${at}.sum`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`an amount is summed with its currency: in names the label of ${d.counts} that holds it`) : "");
  };
  /** The acts offered to a seat a row names, anywhere in force. */
  const offeredTo = new Set<string>();
  if (next) {
    const walk = (r: RowsDecl): void => {
      for (const o of r.offers ?? []) if (o.to !== undefined) offeredTo.add(o.act);
      for (const x of [...(r.of ?? []), ...Object.values(r.nest ?? {})]) walk(x);
    };
    for (const x of look.all) for (const v of Object.values(x.views)) if (v.rows !== undefined) walk(v.rows);
  }

  /* ── the format: totals are counts of what is not a person's ───────── */
  for (const [t, d] of Object.entries(m.totals)) {
    const obj = objectOf(d.counts);
    if (obj === undefined) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`no object "${d.counts}"`) : "");
    else if (!obj.states.includes(d.at)) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${d.at}" is not one of ${d.counts}'s states`) : "");
    if (["deviation", "exception", "account", "seat", "mandate", "invitation"].includes(d.counts)) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`nothing counts ${d.counts}s: a count of them is a count on people (d43)`) : "");
    if (d.at === "stopped" || d.at.includes("stop")) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("nothing counts stops (§9.2 test 5)") : "");
    if (obj === undefined) continue;
    // OS-13, 2 of 4: a total is counted from its declaration alone — the time that says when, the rows it counts,
    // and the ref each grouping counts by — so no code counts one.
    const tf = own(obj.fields, d.time);
    if (tf === undefined || tf.type !== "time") add(`totals.${t}.time`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${d.time}" is not a time field of ${d.counts}`) : "");
    for (const g of Object.keys(d.keys ?? {})) {
      if (g === "period") add(`totals.${t}.keys.period`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a period is the day of the total's time: it has no path of its own") : "");
      else if (next && g === MONTH) add(`totals.${t}.keys.month`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? ("a month is the month of the total's time: it has no path of its own") : "");
      else if (!(d.by as readonly string[]).includes(g)) add(`totals.${t}.keys.${g}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${g}" is not a grouping the total declares`) : "");
    }
    for (const g of d.by) {
      if (g === "period" || g === "nothing" || (next && g === MONTH)) continue;
      const path = own(d.keys, g) ?? g;
      const given = pathType(obj, d.counts, path);
      if (given === undefined || given.type !== "ref" || given.kind !== g) add(`totals.${t}.by`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${path}" is not a ref of ${d.counts} to a ${g}: nothing says which ${g} a row is counted at`) : "");
    }
    if (d.when !== undefined) for (const problem of checkCondition(d.when, followedTypesOf(obj, objectOf), { yesNo: true, seatFields: seatFieldsOf(obj) }).problems) add(`totals.${t}.when`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (problem) : "");
    // R13, for a total: what decides whether a row is counted, and where, is read by every seat that may read what is
    // counted. A field fewer seats may read could otherwise be learnt from the counts.
    const stricter = (r: Readers | undefined): boolean => r !== undefined && r !== "every-seat" && (obj.readers === undefined || obj.readers === "every-seat" || obj.readers.holding !== r.holding);
    const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exprs = [d.time, d.when, ...Object.values(d.keys ?? {}), d.sum?.of, d.sum?.in].filter((e): e is string => typeof e === "string");
    for (const [f, fd] of Object.entries(obj.fields)) {
      if (stricter(fd.readers) && exprs.some((e) => new RegExp(`(^|[^A-Za-z0-9_.])${esc(f)}([^A-Za-z0-9_]|$)`).test(e))) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${d.counts}.${f}, which fewer seats may read than ${d.counts}`) : "");
    }
    for (const x of look.all) for (const [k, o] of Object.entries(x.objects)) {
      if (stricter(o.readers) && Object.entries(obj.fields).some(([f, fd]) => fd.type === "ref" && fd.kind === k && exprs.some((e) => new RegExp(`(^|[^A-Za-z0-9_.])${esc(f)}\\.`).test(e)))) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${k} through a ref, which fewer seats may read than ${d.counts}`) : "");
      for (const [f, fd] of Object.entries(o.fields)) if (stricter(fd.readers) && exprs.some((e) => new RegExp(`\\.${esc(f)}([^A-Za-z0-9_]|$)`).test(e))) add(`totals.${t}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`reads ${k}.${f} through a ref, which fewer seats may read than ${d.counts}`) : "");
    }
    if (next) nextTotal(t, d, obj, exprs);
  }

  /* ── refusals: a code is one manifest's in force (WS-10, 3 of 3) ── */
  for (const code of Object.keys(m.refusals ?? {})) {
    const also = others.find((o) => o.refusals !== undefined && Object.prototype.hasOwnProperty.call(o.refusals, code));
    if (also !== undefined) add(`refusals.${code}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${also.id} declares it too: a code is one manifest's, so a page finds one sentence for it`) : "");
  }

  /* ── a name is one manifest's in force (OS-13, 4 of 4) ───── */
  // A cartridge is a file a host loads beside others. A name another manifest in force declares would be read as
  // whichever came first, so the host and a page could each read a different declaration; and a word written again
  // would change another manifest's sentence on every page that draws it (the frame's Stop among them). So each name,
  // and each word's key, is one manifest's, as a refusal's code is.
  for (const part of ["objects", "acts", "roles", "views", "totals", "settings", "setup", "exports"] as const) {
    for (const name of Object.keys(m[part] ?? {})) {
      const also = others.find((o) => Object.prototype.hasOwnProperty.call(o[part] ?? {}, name));
      if (also !== undefined) add(`${part}.${name}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${also.id} declares it too: a name is one manifest's, so the host and a page read one declaration`) : "");
    }
  }
  for (const x of m.exchanges ?? []) {
    const also = others.find((o) => (o.exchanges ?? []).includes(x));
    if (also !== undefined) add(`exchanges.${x}`, (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`${also.id} declares it too: a name is one manifest's, so the host and a page read one declaration`) : "");
  }
  for (const k of Object.keys(input.words)) {
    if (Object.prototype.hasOwnProperty.call(input.othersWords ?? {}, k)) add("words", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${k}" is written by another manifest in force: a word is one manifest's, so a page shows one sentence for it`) : "");
  }

  /* ── the format: every word, in all three languages ────────────────── */
  for (const k of wordKeysOf(m, others, input.inForce)) if (wordOf(k) === undefined) add("words", (typeof KASH_DIAG === "undefined" || KASH_DIAG) ? (`"${k}" is not written`) : "");

  return p;
}
