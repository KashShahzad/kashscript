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

import { checkCondition, fieldTypesOf, scopeOf, type staticTypeOf, T } from "./conditions.ts";
import { classFloorOn, CLASS_RANK, frameRequired, heldClass, heldConfirm, type InForce, statesOfEffect } from "./floor.ts";
import { CONSEQUENCES, DEVIATION_CLASSES, GROUPINGS, HELPER_MODES, KEPT_INPUT_TYPES, LANGUAGES, type Manifest, type NestDecl, type ObjectDecl, type Readers, type RowsDecl, type ViewDecl, whoIsRoles, type Words } from "./format.ts";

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
/** Words that name money held, routed or cut (lint 5). */
const MONEY_WORDS = new Set(["balance", "balances", "payout", "payouts", "split", "splits", "fee", "fees", "escrow", "escrowed", "commission", "commissions", "wallet", "custody"]);
const MONEY_JOINED = ["payout", "escrow", "balance", "commission", "heldamount", "platformcut", "servicecharge", "takerate"];
/** Words that make a field about a person rather than a thing, a place or work (lint 1). */
const PERSONAL_WORDS = new Set(["phone", "telephone", "mobile", "email", "whatsapp", "cnic", "passport", "birthday", "birth", "dob", "gender", "religion", "sect", "caste", "tribe", "ethnicity", "nationality", "health", "diagnosis", "salary", "residence", "home", "father", "mother", "husband", "wife", "spouse", "parent", "family"]);
/**
 * Names that say who powers a thing, never what it does (lint 8): the ecosystem's parts and products, and the
 * providers of models. Matched anywhere in a name or a word, in any case.
 */
export const POWERED_BY: readonly string[] = ["oreoasis", "duedale", "kashscript", "indusland", "indorania", "chakor", "hudhud", "neuron", "claude", "anthropic", "openai", "chatgpt", "gpt-", "gemini", "mistral", "llama", "deepseek", "qwen", "kimi", "ہدہد"];
/** The words a person's seat may never be grouped or filtered by (lint 3; §9.2 test 2). */
export const PERSON_WORDS: readonly string[] = ["seat", "actor", "person", "by", "people", "user", "member", "doer", "worker"];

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
export function wordKeysOf(m: Manifest, others: readonly Manifest[], inForce: InForce): string[] {
  const look = lookups(m, others);
  const keys = new Set<string>();
  for (const [o, d] of Object.entries(m.objects)) {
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
  for (const g of GROUPINGS) keys.add(`grouping.${g}`);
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
export function lintManifest(m: Manifest, input: LintInput): string[] {
  if (input.inForce === undefined || input.inForce === null) throw new TypeError("The acts in force are the checker's own input: pass NONE_IN_FORCE when there are none.");
  const p: string[] = [];
  const add = (at: string, problem: string): void => void p.push(`${at}: ${problem}`);
  const others = input.others ?? [];
  const look = lookups(m, others);
  const { objectOf, actOf, roleOf, viewOf, aboutOf } = look;
  const combined: Words = { ...(input.othersWords ?? {}), ...input.words };
  const wordOf = (key: string) => (Object.prototype.hasOwnProperty.call(combined, key) ? combined[key] : undefined);
  const seatFieldsOf = (o: ObjectDecl): string[] => Object.entries(o.fields).filter(([, f]) => f.type === "seat").map(([f]) => f);
  /** The types that may order rows, be computed, or fill a slot as plain words. */
  const PLAIN_ORDER = new Set(["label", "text", "role", "time", "day", "version", "state", "entry", "step", "sticker", "link", "class", "consequence", "helper", "bool"]);

  /* ── 1. no object is about a person; the seat's fields are closed ─── */
  for (const [o, d] of Object.entries(m.objects)) {
    if ((d.about as string) === "person" || (d.about as string) === "people") add(`objects.${o}`, "an object is about a thing, a place, work, the organisation or a seat — never a person");
    if (d.about === "seat" && o !== "seat") add(`objects.${o}`, "only the seat itself is about a seat: nothing else is kept on one (§9.2 test 9)");
    if (o === "seat") for (const f of Object.keys(d.fields)) if (!SEAT_FIELDS.includes(f)) add(`objects.seat.fields.${f}`, `a seat holds ${SEAT_FIELDS.join(", ")}, and nothing else about a person`);
    for (const f of Object.keys(d.fields)) {
      const personal = personalWordIn(f);
      if (personal !== null) add(`objects.${o}.fields.${f}`, `a field about a person ("${personal}"), whatever its object says it is about`);
    }
  }
  for (const [a, d] of Object.entries(m.acts)) {
    for (const [i, id] of Object.entries(d.inputs)) {
      const personal = personalWordIn(i);
      if (personal !== null) add(`acts.${a}.inputs.${i}`, `an input about a person ("${personal}")`);
      for (const v of id.oneOf ?? []) {
        const vp = personalWordIn(v);
        if (vp !== null) add(`acts.${a}.inputs.${i}.oneOf`, `a choice about a person ("${vp}")`);
      }
    }
  }
  for (const dev of m.devices ?? []) {
    const personal = personalWordIn(dev);
    if (personal !== null) add("devices", `a device about a person ("${personal}")`);
  }
  for (const ex of m.exchanges ?? []) {
    const personal = personalWordIn(ex);
    if (personal !== null) add("exchanges", `an exchange about a person ("${personal}")`);
  }

  /* ── 2, 3, 5: no score, no position, no money, in any name ──────────── */
  for (const { at, name } of namesOf(m)) {
    const score = scoreWordIn(name);
    if (score !== null) add(at, `"${name}" is a score, a rank, a rate or a count of mistakes ("${score}")`);
    const pos = positionWordIn(name);
    if (pos !== null) add(at, `"${name}" names a position ("${pos}")`);
    const money = moneyWordIn(name);
    if (money !== null) add(at, `"${name}" names money held, routed or cut ("${money}")`);
  }

  /* ── 3. nothing groups or filters by a seat ─────────────────────────── */
  for (const [v, d] of Object.entries(m.views)) {
    if (!(GROUPINGS as readonly string[]).includes(d.groupBy)) add(`views.${v}`, `a view groups by ${GROUPINGS.join(", ")} — never a seat`);
    // A param names an object by its kind, so its value is that object's id; never a seat's, under any name.
    for (const param of d.params) {
      const obj = objectOf(param);
      if (PERSON_WORDS.includes(param.toLowerCase()) || obj === undefined || obj.about === "seat") add(`views.${v}.params`, `"${param}": a view is asked for by an object's id, never by a seat, an actor or a person`);
    }
  }
  for (const [t, d] of Object.entries(m.totals)) {
    for (const g of d.by) if (!(GROUPINGS as readonly string[]).includes(g) || g === "nothing") add(`totals.${t}`, `a total groups by procedure, place, thing or period — never "${g}"`);
  }

  /* ── 4. no helper does an act that binds; none touches one about a person ── */
  // Read with the plan's §4.1 and §4.5 (OS-6): an act that binds is never a helper's to do, but a helper may
  // lay out its exact bytes for a person to sign — "prepares". A judgement about a person is never even drafted.
  for (const [a, d] of Object.entries(m.acts)) {
    if (d.consequence === "binds" && d.helper === "does") add(`acts.${a}`, "no helper does an act that binds: it may lay out the exact bytes, and a person signs them");
    if (d.consequence === "about-a-person" && d.helper !== "no") add(`acts.${a}`, "no helper does or prepares an act about a person");
    // An act that asks for a receipt crosses the boundary: it binds, or reaches out under a rule — never routine.
    if (d.boundary !== "inside" && d.consequence !== "binds" && d.consequence !== "reaches-out") add(`acts.${a}`, "an act that crosses the boundary binds, or reaches out under a rule");
  }

  /* ── 6. every act under a rule names its rule ──────────────────────── */
  for (const [a, d] of Object.entries(m.acts)) {
    const on = objectOf(d.on);
    // Under a procedure: an act on work, or one that names work or a step in its inputs, wherever its object is.
    const touchesWork = Object.values(d.inputs).some((i) => i.type === "step" || (i.kinds ?? (i.kind !== undefined ? [i.kind] : [])).some((k) => objectOf(k)?.about === "work"));
    if ((on?.about === "work" || touchesWork) && d.rule === null) add(`acts.${a}`, "an act on work is done under a procedure's rule, and names it");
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
    if (showsWork(d.object) && !d.acts.includes("stop")) add(`views.${v}`, "a stop is offered wherever work is");
    // Work a person lists or queues can be stopped: its object has a "stopped" state for the Stop to move it to.
    if ((d.kind === "list" || d.kind === "queue") && objectOf(d.object)?.about === "work" && !(objectOf(d.object)?.states.includes("stopped") ?? false)) add(`views.${v}`, `work listed here (${d.object}) has no "stopped" state for the Stop`);
  }
  if (Object.values(m.views).some((d) => objectOf(d.object)?.about === "work") && actOf("stop") === undefined) add("acts", "work is shown, so the stop is declared");

  /* ── 8. names say what a thing does, never who powers it ───────────── */
  if (poweredByIn(m.id) !== null) add("manifest.id", `"${m.id}" says who powers it`);
  for (const { at, name } of namesOf(m)) {
    const who = poweredByIn(name);
    if (who !== null) add(at, `"${name}" says who powers it ("${who}")`);
  }
  for (const [k, w] of Object.entries(input.words)) {
    for (const [lang, text] of Object.entries(w)) {
      const who = poweredByIn(text);
      if (who !== null) add(`words.${k}.${lang}`, `says who powers it ("${who}")`);
    }
  }
  for (const [o, d] of Object.entries(m.objects)) {
    const who = poweredByIn(d.term);
    if (who !== null) add(`objects.${o}.term`, `says who powers it ("${who}")`);
  }
  for (const [a, d] of Object.entries(m.acts)) {
    const entryWho = poweredByIn(d.entry);
    if (entryWho !== null) add(`acts.${a}.entry`, `says who powers it ("${entryWho}")`);
    if (d.joint !== undefined) {
      const jointWho = poweredByIn(d.joint);
      if (jointWho !== null) add(`acts.${a}.joint`, `says who powers it ("${jointWho}")`);
    }
    if (d.boundary !== "inside") {
      const recWho = poweredByIn(d.boundary.receipt);
      if (recWho !== null) add(`acts.${a}.boundary.receipt`, `says who powers it ("${recWho}")`);
    }
  }
  for (const [v, d] of Object.entries(m.views)) {
    for (const [f, src] of Object.entries(d.rows?.compute ?? {})) {
      const who = poweredByIn(src);
      if (who !== null) add(`views.${v}.rows.compute.${f}`, `says who powers it ("${who}")`);
    }
    for (const [n, nd] of Object.entries(d.rows?.nest ?? {})) {
      for (const [f, src] of Object.entries(nd.compute ?? {})) {
        const who = poweredByIn(src);
        if (who !== null) add(`views.${v}.rows.nest.${n}.compute.${f}`, `says who powers it ("${who}")`);
      }
    }
  }

  /* ── 9. no act declares a consequence below its floor (R3), nor below an act in force's pinned class (OS-11r) ── */
  for (const [a, d] of Object.entries(m.acts)) {
    const floor = classFloorOn(d, aboutOf);
    if (CLASS_RANK[d.consequence] < CLASS_RANK[floor]) add(`acts.${a}`, `what this act does gives it the floor "${floor}": a manifest may not declare it "${d.consequence}"`);
    else if (CLASS_RANK[d.consequence] < CLASS_RANK[heldClass(a, d, aboutOf, input.inForce)]) add(`acts.${a}`, `an act in force is pinned at "${heldClass(a, d, aboutOf, input.inForce)}": no manifest may declare it "${d.consequence}", whatever shape it gives it`);
  }

  /* ── 10. the frame's own stay the frame's (R5) ──────────────────────── */
  for (const [v, d] of Object.entries(m.views)) {
    const obj = objectOf(d.object);
    const required = obj?.about === "seat" || d.object === "helper" || d.object === "model";
    if (required && d.frame !== true) add(`views.${v}`, "a view over seats, helpers or models is the frame's own: declare it frame");
  }
  for (const [a, d] of Object.entries(m.acts)) {
    if (frameRequired(d, aboutOf) && d.frame !== true) add(`acts.${a}`, "an act that grants, ends or opens authority is the frame's own: declare it frame");
  }
  for (const [v, d] of Object.entries(m.views)) {
    if (d.frame === true) continue;
    for (const a of d.acts) {
      const act = actOf(a);
      if (act?.frame === true) add(`views.${v}.acts`, `"${a}" is the frame's own, and is offered on frame views alone`);
    }
  }

  /* ── 11. a seat is shown only beside its row's subject (R6) ─────────── */
  for (const [o, d] of Object.entries(m.objects)) {
    const seats = seatFieldsOf(d);
    if (seats.length === 0) continue;
    if (d.subject === undefined) add(`objects.${o}`, "an object that shows a seat names its subject: the field that says what the row is");
    else {
      const sd = d.fields[d.subject];
      if (sd === undefined) add(`objects.${o}`, `its subject "${d.subject}" is not one of its fields`);
      else if (sd.type !== "label" && sd.type !== "text") add(`objects.${o}`, "a subject is a label or text");
    }
  }
  for (const [v, d] of Object.entries(m.views)) {
    const obj = objectOf(d.object);
    if (obj === undefined) continue;
    const shownSeats = d.fields.filter((f) => obj.fields[f]?.type === "seat");
    if (shownSeats.length > 0 && obj.subject !== undefined && !d.fields.includes(obj.subject)) {
      add(`views.${v}`, `it shows ${shownSeats.join(", ")} without the row's subject "${obj.subject}": a seat is never drawn without what the row is`);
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
        if (w[lang] !== undefined && /[\p{So}\p{Sk}]/u.test(w[lang])) add(`words.${k}.${lang}`, `"${w[lang]}" carries a symbol: a heading with a tick or a mark beside it would be a false tick (R7)`);
        if (text !== undefined && stateWords.get(lang)!.has(text)) add(`words.${k}.${lang}`, `"${w[lang]}" is a state's word: a heading that reads as a state would be a false tick (R7)`);
      }
    }
  }

  /* ── 13. every confirmed act says its sentence, covering what it records (R8) ── */
  for (const [a, d] of Object.entries(m.acts)) {
    if (!heldConfirm(a, d, look, input.inForce)) continue;
    const w = wordOf(`act.${a}.confirm`);
    if (w === undefined) {
      add(`acts.${a}`, "a confirmed act says its sentence: write act." + a + ".confirm in every language");
      continue;
    }
    for (const slot of confirmSlotsOf(m, a)) {
      for (const lang of LANGUAGES) {
        if (w[lang] !== undefined && !w[lang].includes(`{${slot}}`)) add(`words.act.${a}.confirm.${lang}`, `the sentence must cover every input a tap records: no {${slot}}`);
      }
    }
  }

  /* ── 14. conditions: FEEL only, never over who somebody is ──────────── */
  const checkRowsDecl = (at: string, rows: RowsDecl | NestDecl, obj: ObjectDecl, extra: Readonly<Record<string, ReturnType<typeof staticTypeOf>>>, objKind: string): void => {
    const seatFields = seatFieldsOf(obj);
    const names = scopeOf(obj, extra, objectOf);
    const feel = (path: string, src: string, yesNo: boolean): void => {
      const r = checkCondition(src, names, { yesNo, seatFields });
      for (const problem of r.problems) add(path, problem);
    };
    if (rows.when !== undefined) feel(`${at}.when`, rows.when, true);
    for (const [i, s] of (rows.state ?? []).entries()) {
      if (!obj.states.includes(s.is)) add(`${at}.state[${i}]`, `"${s.is}" is not a state of ${objKind}`);
      feel(`${at}.state[${i}].when`, s.when, true);
    }
    for (const [f, src] of Object.entries(rows.compute ?? {})) {
      const fd = obj.fields[f];
      if (fd === undefined) {
        add(`${at}.compute.${f}`, `not a field of ${objKind}`);
        continue;
      }
      if (!PLAIN_ORDER.has(fd.type) || fd.type === "class" || fd.type === "consequence" || fd.type === "helper") {
        if (!["label", "text", "sticker", "link", "bool", "version", "time", "day"].includes(fd.type)) add(`${at}.compute.${f}`, "a computed field is plain words, a yes or no, a number or a time");
      }
      feel(`${at}.compute.${f}`, src, false);
    }
    for (const f of rows.order ?? []) {
      if (f === "id") continue;
      const fd = obj.fields[f];
      if (fd === undefined) add(`${at}.order`, `"${f}" is not a field of ${objKind}`);
      else if (!PLAIN_ORDER.has(fd.type)) add(`${at}.order`, `rows are never ordered by a ${fd.type}`);
    }
  };
  for (const [v, d] of Object.entries(m.views)) {
    if (d.rows === undefined) continue;
    const obj = objectOf(d.object);
    if (obj === undefined) continue;
    const extra: Record<string, ReturnType<typeof staticTypeOf>> = {};
    for (const param of d.params) extra[param] = T.string;
    checkRowsDecl(`views.${v}.rows`, d.rows, obj, extra, d.object);
    for (const [f, n] of Object.entries(d.rows.nest ?? {})) {
      const fd = obj.fields[f];
      if (fd === undefined || fd.type !== "rows") {
        add(`views.${v}.rows.nest.${f}`, `not a rows field of ${d.object}`);
        continue;
      }
      if (fd.kind !== n.kind) add(`views.${v}.rows.nest.${f}`, `it nests ${fd.kind}, not ${n.kind}`);
      const child = objectOf(n.kind);
      if (child === undefined) {
        add(`views.${v}.rows.nest.${f}`, `no object "${n.kind}"`);
        continue;
      }
      const parentFields = fieldTypesOf(obj, objectOf);
      checkRowsDecl(`views.${v}.rows.nest.${f}`, n, child, { ...extra, parent: T.context(parentFields) }, n.kind);
    }
  }
  // choices: a view's rows, or the offered row's nested rows; narrowed only over what the chosen thing is, never who.
  for (const [a, d] of Object.entries(m.acts)) {
    for (const [i, id] of Object.entries(d.inputs)) {
      const c = id.choose;
      if (c === undefined) continue;
      const at = `acts.${a}.inputs.${i}.choose`;
      let chosenKind: string | undefined;
      if (c.view !== undefined) {
        const view = viewOf(c.view);
        if (view === undefined) {
          add(at, `no view "${c.view}"`);
          continue;
        }
        chosenKind = view.object;
        if (c.at !== undefined) {
          const fd = objectOf(view.object)?.fields[c.at];
          if (fd?.type !== "rows" || fd.kind === undefined) {
            add(at, `"${c.at}" is not a rows field of ${view.object}`);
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
          add(at, `"${c.at}" must be a rows field of exactly one kind (found ${kinds.size})`);
          continue;
        }
        chosenKind = [...kinds][0];
      }
      const chosen = chosenKind !== undefined ? objectOf(chosenKind) : undefined;
      if (chosen === undefined) {
        add(at, "the chosen object cannot be found");
        continue;
      }
      if (c.when !== undefined) {
        const aboutSeat = chosen.about === "seat";
        // `you` is refused since WS-10 (OS-11r): it compared a row's seat with the viewer's, which the founder's ruling of
        // 2026-12-04 refuses, and no evaluator ever bound it. It stays in scope only to be refused by name.
        const r = checkCondition(c.when, scopeOf(chosen, aboutSeat ? { you: T.boolean } : {}, objectOf), { yesNo: true, seatFields: [...seatFieldsOf(chosen), ...(aboutSeat ? ["you"] : [])], allowYou: false });
        for (const problem of r.problems) add(`${at}.when`, problem);
      }
    }
  }

  /* ── 15. settings and set-up ────────────────────────────────────────── */
  for (const [name, s] of Object.entries(m.settings ?? {})) {
    if (actOf(s.act) === undefined) add(`settings.${name}`, `no act "${s.act}"`);
    if (viewOf(s.view) === undefined) add(`settings.${name}`, `no view "${s.view}"`);
  }
  for (const [name, s] of Object.entries(m.setup ?? {})) {
    if (s.act !== undefined && actOf(s.act) === undefined) add(`setup.${name}`, `no act "${s.act}"`);
    if (s.view !== undefined && viewOf(s.view) === undefined) add(`setup.${name}`, `no view "${s.view}"`);
    if (viewOf(s.done.view) === undefined) add(`setup.${name}.done`, `no view "${s.done.view}"`);
    // The done-view's rows, typed by its object (OS-11r): before, anything, so a step could be done when a named person had opened work.
    const doneObject = viewOf(s.done.view) === undefined ? undefined : objectOf(viewOf(s.done.view)!.object);
    const r = checkCondition(s.done.when, { rows: doneObject === undefined ? T.list(T.context({ id: T.string, state: T.string })) : T.list(T.context(fieldTypesOf(doneObject, objectOf))), asOf: T.dateTime }, { yesNo: true });
    for (const problem of r.problems) add(`setup.${name}.done.when`, problem);
    if (s.after !== undefined && (s.after === name || !Object.prototype.hasOwnProperty.call(m.setup ?? {}, s.after))) add(`setup.${name}`, `after names another step of this set-up`);
  }

  /* ── the format: references resolve ────────────────────────────────── */
  for (const [o, d] of Object.entries(m.objects)) {
    for (const [f, fd] of Object.entries(d.fields)) for (const k of fd.kinds ?? (fd.kind !== undefined ? [fd.kind] : [])) if (objectOf(k) === undefined) add(`objects.${o}.fields.${f}`, `no object "${k}"`);
    for (const mv of d.moves) {
      const e = statesOfEffect(mv);
      if (e === null) add(`objects.${o}.moves`, `"${mv}" is not "from -> to"`);
      else for (const s of [e.from, e.to]) if (s !== null && !d.states.includes(s)) add(`objects.${o}.moves`, `"${s}" is not one of its states`);
    }
    for (const s of d.over ?? []) if (!d.states.includes(s)) add(`objects.${o}.over`, `"${s}" is not one of its states`);
    for (const [s, acts] of Object.entries(d.madeBy ?? {})) {
      if (!d.states.includes(s)) add(`objects.${o}.madeBy`, `"${s}" is not one of its states`);
      for (const a of acts) {
        const act = actOf(a);
        if (act === undefined) add(`objects.${o}.madeBy.${s}`, `no act "${a}"`);
        else if (act.on !== o) add(`objects.${o}.madeBy.${s}`, `"${a}" acts on ${act.on}, not ${o}`);
      }
    }
    // WS-10: each act's moment is a time field of the object, and the act is one that makes a state of it.
    const makers = new Set(Object.values(d.madeBy ?? {}).flat());
    for (const [a, f] of Object.entries(d.madeAt ?? {})) {
      if (!makers.has(a)) add(`objects.${o}.madeAt.${a}`, `"${a}" makes none of ${o}'s states`);
      const fd = d.fields[f];
      if (fd === undefined || (fd.type !== "time" && fd.type !== "day")) add(`objects.${o}.madeAt.${a}`, `"${f}" is not a time field of ${o}`);
    }
    if (d.readers !== undefined && d.readers !== "every-seat" && actOf(d.readers.holding) === undefined) add(`objects.${o}.readers`, `no act "${d.readers.holding}"`);
    for (const [f, fd] of Object.entries(d.fields)) if (fd.readers !== undefined && fd.readers !== "every-seat" && actOf(fd.readers.holding) === undefined) add(`objects.${o}.fields.${f}.readers`, `no act "${fd.readers.holding}"`);
  }
  const prefixes = new Map<string, string>();
  for (const x of look.all) for (const [o, d] of Object.entries(x.objects)) if (d.id !== undefined) {
    const seen = prefixes.get(d.id);
    if (seen !== undefined && seen !== o) add(`objects.${o}`, `its id prefix "${d.id}" is ${seen}'s too`);
    prefixes.set(d.id, o);
  }
  for (const [a, d] of Object.entries(m.acts)) {
    const on = objectOf(d.on);
    if (on === undefined) add(`acts.${a}`, `no object "${d.on}"`);
    const e = statesOfEffect(d.effect);
    if (e === null) add(`acts.${a}`, `its effect "${d.effect}" is not "from -> to"`);
    else if (on !== undefined) for (const s of [e.from, e.to]) if (s !== null && !on.states.includes(s)) add(`acts.${a}`, `its effect's "${s}" is not one of ${d.on}'s states`);
    for (const [i, id] of Object.entries(d.inputs)) for (const k of id.kinds ?? (id.kind !== undefined ? [id.kind] : [])) if (objectOf(k) === undefined) add(`acts.${a}.inputs.${i}`, `no object "${k}"`);
    if (whoIsRoles(d.who)) {
      for (const r of d.who) {
        const role = roleOf(r);
        if (role === undefined) add(`acts.${a}`, `no role "${r}"`);
        else if (!role.acts.includes(a)) add(`acts.${a}`, `its who names "${r}", whose bundle does not hold it`);
      }
    }
    if (d.ruleFrom !== undefined) {
      const id = d.inputs[d.ruleFrom];
      if (id === undefined || id.type !== "ref" || id.kind === undefined) add(`acts.${a}`, `ruleFrom names a ref input of one kind`);
      else if (!Object.values(objectOf(id.kind)?.fields ?? {}).some((f) => f.type === "rule")) add(`acts.${a}`, `ruleFrom's "${id.kind}" carries no rule`);
    }
    if (d.exactlyOne !== undefined) {
      for (const i of d.exactlyOne) {
        const id = d.inputs[i];
        if (id === undefined) add(`acts.${a}`, `exactlyOne names "${i}", which is not an input`);
        else if (id.optional !== true) add(`acts.${a}`, `exactlyOne's "${i}" must be optional: exactly one is given`);
      }
    }
    if (d.samePerson === true && !Object.values(d.inputs).some((i) => i.type === "seat")) add(`acts.${a}`, "samePerson is for an act that names a seat");
    // A value read from another input's chosen row (OS-11, 2 of 4): that input is this act's, and declares its choices.
    for (const [i, id] of Object.entries(d.inputs)) {
      if (id.fills?.from !== "choice") continue;
      const source = id.fills.input === undefined ? undefined : d.inputs[id.fills.input];
      if (source === undefined || id.fills.input === i || source.choose === undefined) add(`acts.${a}.inputs.${i}.fills`, "a value read from a choice names another input of this act that declares its choices");
      if (id.fills.field === undefined) add(`acts.${a}.inputs.${i}.fills`, "a value read from a choice names the chosen row's field");
    }
  }
  for (const [r, d] of Object.entries(m.roles)) {
    for (const a of d.acts) {
      const act = actOf(a);
      if (act === undefined) add(`roles.${r}`, `no act "${a}"`);
      else if (!whoIsRoles(act.who) || !act.who.includes(r)) add(`roles.${r}`, `holds "${a}", whose who does not name it`);
    }
  }
  for (const [v, d] of Object.entries(m.views)) {
    const obj = objectOf(d.object);
    if (obj === undefined) add(`views.${v}`, `no object "${d.object}"`);
    else for (const f of d.fields) if (!Object.prototype.hasOwnProperty.call(obj.fields, f)) add(`views.${v}.fields`, `"${f}" is not a field of ${d.object}`);
    for (const a of d.acts) if (actOf(a) === undefined) add(`views.${v}.acts`, `no act "${a}"`);
    if (d.readers !== "every-seat" && actOf(d.readers.holding) === undefined) add(`views.${v}.readers`, `no act "${d.readers.holding}"`);
    if (d.opens !== undefined) {
      const target = viewOf(d.opens.view);
      if (target === undefined) add(`views.${v}.opens`, `no view "${d.opens.view}"`);
      else {
        if (!target.params.includes(d.opens.with)) add(`views.${v}.opens`, `"${d.opens.view}" takes ${target.params.length === 0 ? "no params" : target.params.join(", ")}, not "${d.opens.with}"`);
        if (d.opens.from !== undefined) {
          const fd = obj?.fields[d.opens.from];
          if (fd?.type !== "ref" || fd.kind !== d.opens.with) add(`views.${v}.opens`, `from "${d.opens.from}" is not a ref to ${d.opens.with}`);
        } else if (obj !== undefined && d.object !== d.opens.with) add(`views.${v}.opens`, `its rows are ${d.object}, and "${d.opens.view}" asks for ${d.opens.with}: name from`);
      }
    }
    // R13 (WS-10): what a declared view's rows are computed from is read by at least the view's readers. A field or a nested
    // kind fewer seats may read could otherwise decide which rows a seat is shown, their order or their state.
    if (d.rows !== undefined && obj !== undefined) {
      const stricter = (r: Readers | undefined): boolean => r !== undefined && r !== "every-seat" && (d.readers === "every-seat" || d.readers.holding !== r.holding);
      const reads = (exprs: readonly (string | undefined)[], kind: string, on: ObjectDecl, at: string): void => {
        if (stricter(on.readers)) add(at, `reads ${kind}, which fewer seats may read than the view`);
        for (const [f, fd] of Object.entries(on.fields)) {
          if (!stricter(fd.readers)) continue;
          const word = new RegExp(`(^|[^A-Za-z0-9_.])${f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^A-Za-z0-9_]|$)`);
          if (exprs.some((e) => e !== undefined && word.test(e))) add(at, `reads ${kind}.${f}, which fewer seats may read than the view`);
        }
      };
      const rows = d.rows;
      reads([rows.when, ...(rows.order ?? []), ...(rows.state ?? []).map((s) => s.when), ...Object.values(rows.compute ?? {})], d.object, obj, `views.${v}.rows`);
      for (const [nf, nd] of Object.entries(rows.nest ?? {})) {
        const inner = objectOf(nd.kind);
        if (inner !== undefined) reads([nd.when, ...(nd.order ?? []), ...(nd.state ?? []).map((s) => s.when), ...Object.values(nd.compute ?? {})], nd.kind, inner, `views.${v}.rows.nest.${nf}`);
      }
    }
    for (const a of d.whenEmpty ?? []) if (!d.acts.includes(a)) add(`views.${v}.whenEmpty`, `"${a}" is not one of the view's acts`);
    for (const x of d.exchanges ?? []) if (!(m.exchanges ?? []).includes(x)) add(`views.${v}.exchanges`, `"${x}" is not one of the manifest's exchanges`);
    if (d.slots !== undefined && obj !== undefined) {
      for (const [slot, f] of Object.entries(d.slots)) if (!Object.prototype.hasOwnProperty.call(obj.fields, f)) add(`views.${v}.slots.${slot}`, `"${f}" is not a field of ${d.object}`);
    }
  }

  /* ── the format: totals are counts of what is not a person's ───────── */
  for (const [t, d] of Object.entries(m.totals)) {
    const obj = objectOf(d.counts);
    if (obj === undefined) add(`totals.${t}`, `no object "${d.counts}"`);
    else if (!obj.states.includes(d.at)) add(`totals.${t}`, `"${d.at}" is not one of ${d.counts}'s states`);
    if (["deviation", "exception", "account", "seat", "mandate", "invitation"].includes(d.counts)) add(`totals.${t}`, `nothing counts ${d.counts}s: a count of them is a count on people (d43)`);
    if (d.at === "stopped" || d.at.includes("stop")) add(`totals.${t}`, "nothing counts stops (§9.2 test 5)");
  }

  /* ── refusals: a code is one manifest's in force (WS-10, 3 of 3) ── */
  for (const code of Object.keys(m.refusals ?? {})) {
    const also = others.find((o) => o.refusals !== undefined && Object.prototype.hasOwnProperty.call(o.refusals, code));
    if (also !== undefined) add(`refusals.${code}`, `${also.id} declares it too: a code is one manifest's, so a page finds one sentence for it`);
  }

  /* ── the format: every word, in all three languages ────────────────── */
  for (const k of wordKeysOf(m, others, input.inForce)) if (wordOf(k) === undefined) add("words", `"${k}" is not written`);

  return p;
}
