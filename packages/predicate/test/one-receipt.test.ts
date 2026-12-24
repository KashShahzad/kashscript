/**
 * KS-A1e, step 2 (ADR-0050's note *KS-A1e, the plan* of 2026-12-24): one booking, one receipt, wherever a rule counts.
 *
 * A person may hold several copies of one record, made so that nobody can tell they are of one. So a yes never rests on
 * two receipts that may be one record. The validator asks for the record id where one criterion takes two receipts of
 * one type; where it does not ask, and under a rule an older validator let through, the evaluator holds it, in the one
 * place a condition is read, for the desk and for the person's own checklist.
 *
 * Real signatures and real copies, by keys made for the test. The last part makes its views by hand, for what no packet
 * of a few receipts reaches.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ATTESTATION_VCT, copyClaimsOfCountersigned, recordHashOf } from "@kashscript/attest/attestation";
import type { CountersignBundle } from "@kashscript/attest/countersign";
import { issueSdJwt } from "@kashscript/attest/sd-jwt";
import type { Criterion, RuleBody1_1 as RuleBody } from "@kashscript/lexicons/extensions/door";
import { checklist } from "../src/checklist";
import { evaluateCriterion, type MatchedReceipt } from "../src/criteria";
import { BOOKING_DELIVERED_PROFILE, bookingReviewRule, WORK_RECORD_TYPE } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketEntry } from "../src/packet";
import { readReceipt, type ReceiptView } from "../src/receipts";
import { route } from "../src/route";
import { ruleHash, ruleRequest, validateRule, type ReadRule } from "../src/rule";
import { AS_OF, bookingDelivered, DAY, party, T0, type Party } from "./world";

type Query = Extract<Criterion["answer"], { by: "receipts" }>["query"][number];

let desk: Party;
let host: Party;
let guest: Party;
/** The key the guest's copies are bound to. */
let holder: Party;
/** Three bookings the guest took, one after another. */
let bookings: CountersignBundle[];
beforeAll(async () => {
  [desk, host, guest, holder] = await Promise.all([party(), party(), party(), party()]);
  bookings = [];
  for (const ago of [5, 15, 25]) bookings.push(await bookingDelivered(host, guest, { start: T0 - ago * DAY, end: T0 - (ago - 3) * DAY }));
});

/** One more copy of a booking: fresh salts, so nothing in it says which other copy is of the same record. */
async function copyOf(booking: CountersignBundle): Promise<string> {
  const { claims, sdProperties, decoys } = await copyClaimsOfCountersigned(booking, { issuer: host.did, holderKey: holder.publicKey, iatUnix: T0 - DAY, grade: 1 });
  return issueSdJwt({ header: { kid: host.did }, claims, sdProperties, decoys, signer: host });
}
/** A copy of another kind of record, under a type of its own, from the same host. */
const practiceCopy = (vct: string, visible: Readonly<Record<string, unknown>> = {}): Promise<string> =>
  issueSdJwt({ header: { kid: host.did }, claims: { iss: host.did, iat: T0 - DAY, vct, cnf: { jwk: { kty: "OKP", crv: "Ed25519", x: Buffer.from(holder.publicKey).toString("base64url") } }, ...visible }, signer: host });

/* ── rules ─────────────────────────────────────────────────────────────── */

const RECORD = { id: "record", path: ["record"] };
/** A query for one attestation copy, reading the record id or not. */
const copyQuery = (id: string, over: { readonly record?: boolean; readonly more?: Partial<Query> } = {}): Query =>
  ({
    id,
    format: "dc+sd-jwt",
    meta: { vct_values: [ATTESTATION_VCT] },
    claims: [
      { id: "kind", path: ["attestation", "kind"], values: ["receipt"] },
      { id: "outcome", path: ["attestation", "outcome"], values: ["accepted"] },
      { id: "profile", path: ["attestation", "profile"], values: [BOOKING_DELIVERED_PROFILE] },
      ...(over.record === true ? [RECORD] : []),
    ],
    ...over.more,
  }) as unknown as Query;
/** A query for the countersigned record itself. */
const recordQuery = (id: string): Query =>
  ({ id, format: "kash-artifact", meta: { dst_values: [WORK_RECORD_TYPE], attestation: "countersigned", holder: "countersigner" }, claims: [{ id: "shape", path: ["shape"], values: ["accepted"] }] }) as unknown as Query;
/** A query for one receipt of a practice type. */
const typeQuery = (id: string, vcts: readonly string[], claims: readonly unknown[] = [{ id: "iss", path: ["iss"] }], more: Partial<Query> = {}): Query => ({ id, format: "dc+sd-jwt", meta: { vct_values: vcts }, claims, ...more }) as unknown as Query;

const criterion = (id: string, query: readonly Query[], feel: string, types: Record<string, string> = {}): Criterion =>
  ({
    ...bookingReviewRule({ author: desk.did }).criteria[0]!,
    id,
    label: `Delivered bookings, ${id}`,
    purpose: "Only someone the bookings were delivered to may review; each says one was delivered and accepted.",
    answer: { by: "receipts", query },
    condition: { feel, types },
  }) as unknown as Criterion;
const ruleBody = (criteria: readonly Criterion[]): RuleBody => ({ ...bookingReviewRule({ author: desk.did }), id: `${desk.did}/rule/counted`, parameters: {}, criteria }) as unknown as RuleBody;
/** The refusals of a rule with this one criterion, as `code at path`. */
const refusals = (query: readonly Query[], feel = "count(receipts) >= 2"): string[] =>
  validateRule(ruleBody([criterion("booked", query, feel)])).refusals.map((r) => `${r.code} ${r.path.replace("$.criteria[0].answer.", "")}`);

/* ── a desk, and the person before it ──────────────────────────────────── */

const copy = (queryId: string, held: string): PacketEntry => ({ kind: "sd-jwt", queryId, held, signer: holder });
const record = (queryId: string, artifact: CountersignBundle): PacketEntry => ({ kind: "artifact", queryId, artifact: artifact as unknown as Record<string, unknown>, signer: guest });
let nonces = 0;
/**
 * What the desk does with a packet the person's own builder made, and what their checklist said first of the same
 * receipts. The rule is read round the validator, as one an older version let through is.
 */
async function shown(criteria: readonly Criterion[], entries: readonly PacketEntry[]) {
  const body = ruleBody(criteria);
  const rule = { body, hash: await ruleHash(body), envelope: {}, validation: validateRule(body) } as unknown as ReadRule;
  const request = ruleRequest(rule, { nonce: `ks-a1e-one-receipt-${String(nonces++).padStart(3, "0")}`, responseUri: "https://desk.practice.invalid/in" });
  const packet = await buildPacket({ rule, request, entries, iatUnix: T0 });
  const check = await checkPacket({ rule, request, vp_token: packet.vp_token, ctx: {}, asOf: AS_OF });
  const routed = await route(rule, check, { asOf: AS_OF });
  const own = await checklist(rule, entries.map((e, i) => ({ ref: `r${i}`, value: e.kind === "sd-jwt" ? e.held : (e as { artifact: unknown }).artifact })), { asOf: AS_OF });
  return {
    validates: validateRule(body).ok,
    problems: check.problems.map((p) => p.why),
    route: routed.route,
    restsOn: routed.rows.map((r) => r.receipts.length),
    checklist: own.rows.map((r) => r.state),
    notes: own.rows.flatMap((r) => r.notes),
  };
}
const YES = { problems: [], route: "automatic-yes" };
const NOT_YET = { problems: [], route: "not-yet" };
/** The note a person reads where their receipts do not add up because two of them may be one. */
const NOTE = "some of these receipts are, or may be, one record shown more than once, so they count as one";

describe("the validator: one criterion that takes two receipts of one type reads the record id of each", () => {
  test("two queries for one receipt each, of one type: COUNTS_COPIES on each that does not read it, whatever the condition says", () => {
    const claims = (j: number): string => `COUNTS_COPIES query[${j}].claims`;
    expect(refusals([copyQuery("booked"), copyQuery("booked_2")])).toEqual([claims(0), claims(1)]);
    expect(refusals([copyQuery("booked"), copyQuery("booked_2")], "count(receipts) >= 1")).toEqual([claims(0), claims(1)]);
    expect(refusals([copyQuery("booked", { record: true }), copyQuery("booked_2")])).toEqual([claims(1)]);
    expect(refusals([copyQuery("booked", { record: true }), copyQuery("booked_2", { record: true })])).toEqual([]);
    expect(refusals([copyQuery("booked"), recordQuery("booked_raw"), copyQuery("booked_2")])).toEqual([claims(0), claims(2)]);
    // One query for several, as before.
    expect(refusals([copyQuery("booked", { more: { multiple: true } as Partial<Query> })])).toEqual([claims(0)]);
    expect(refusals([copyQuery("booked", { record: true, more: { multiple: true } as Partial<Query> })])).toEqual([]);
  });

  test("two lists of types that share one, and no two that share none", () => {
    const [a, b, c] = ["https://practice.invalid/vct/a/1", "https://practice.invalid/vct/b/1", "https://practice.invalid/vct/c/1"];
    expect(refusals([typeQuery("booked", [a, b]), typeQuery("booked_2", [b, c])])).toEqual(["COUNTS_COPIES query[0].claims", "COUNTS_COPIES query[1].claims"]);
    expect(refusals([typeQuery("booked", [a]), typeQuery("booked_2", [b])])).toEqual([]);
    expect(refusals([typeQuery("booked", [a]), typeQuery("booked_2", [b]), typeQuery("booked_3", [a])])).toEqual(["COUNTS_COPIES query[0].claims", "COUNTS_COPIES query[2].claims"]);
  });

  test("the record id is in every option of claim_sets, as for a query for several", () => {
    const sets = { claim_sets: [["kind", "outcome", "profile", "record"], ["kind", "outcome", "profile"]] } as unknown as Partial<Query>;
    expect(refusals([copyQuery("booked", { record: true, more: sets }), copyQuery("booked_2", { record: true })])).toEqual(["DISCLOSURE_GAP query[0].claim_sets"]);
  });

  test("on an attestation's copy the record id is the claim record and no other; what names a record of another type is its issuer's to say", () => {
    const at = (path: readonly unknown[], id = "booked", more: Partial<Query> = {}): Query => {
      const q = copyQuery(id, { more }) as unknown as { claims: unknown[] };
      return { ...q, claims: [...q.claims, { id: "record", path }] } as unknown as Query;
    };
    const several = { multiple: true } as Partial<Query>;
    for (const path of [["attestation", "kind"], ["reference", "sha256"], ["record", "id"], ["cnf"], ["statement"]]) {
      expect({ path, two: refusals([at(path), copyQuery("booked_2", { record: true })]), several: refusals([at(path, "booked", several)]) }).toEqual({ path, two: ["COUNTS_COPIES query[0].claims"], several: ["COUNTS_COPIES query[0].claims"] });
    }
    expect(refusals([at(["record"], "booked", several)])).toEqual([]);
    const receipt = "https://practice.invalid/vct/hours/1";
    expect(refusals([typeQuery("booked", [receipt], [{ id: "record", path: ["recordId"] }], several)])).toEqual([]);
  });

  test("what asks for no more than it needs is not refused: one query a criterion, two criteria of one type, the record or a copy of it", () => {
    expect(refusals([copyQuery("booked")], "count(receipts) >= 1")).toEqual([]);
    expect(refusals([recordQuery("booked"), copyQuery("booked_copy")])).toEqual([]);
    const two = ruleBody([criterion("booked", [copyQuery("booked")], "count(receipts) >= 1"), criterion("again", [copyQuery("again")], "count(receipts) >= 1")]);
    expect(validateRule(two).refusals).toEqual([]);
  });
});

describe("the desk and the person's checklist: a yes never rests on two receipts that may be one record", () => {
  test("two queries of one type and two copies of one booking: not yet, though a rule like that is read round the validator", async () => {
    const [a, b] = [await copyOf(bookings[0]!), await copyOf(bookings[0]!)];
    const got = await shown([criterion("booked", [copyQuery("booked"), copyQuery("booked_2")], "count(receipts) >= 2")], [copy("booked", a), copy("booked_2", b)]);
    expect(got).toMatchObject({ validates: false, ...NOT_YET, checklist: ["missing"], notes: [NOTE] });
  });

  test("two criteria, one receipt each: the copy sent for the other does not make two", async () => {
    const [a, b] = [await copyOf(bookings[0]!), await copyOf(bookings[0]!)];
    const rule = (reads: boolean) => [criterion("booked", [copyQuery("booked", { record: reads })], "count(receipts) >= 2"), criterion("again", [copyQuery("again", { record: reads })], "count(receipts) >= 1")];
    expect(await shown(rule(false), [copy("booked", a), copy("again", b)])).toMatchObject({ validates: true, ...NOT_YET, checklist: ["missing", "answered"], notes: [NOTE] });
    // Read by their record ids they are one, and that is known, so nothing is left to say.
    expect(await shown(rule(true), [copy("booked", a), copy("again", b)])).toMatchObject({ validates: true, ...NOT_YET, checklist: ["missing", "answered"], notes: [] });
    // Two different bookings: yes where the rule can tell, and not yet where it cannot.
    const other = await copyOf(bookings[1]!);
    expect(await shown(rule(true), [copy("booked", a), copy("again", other)])).toMatchObject({ validates: true, ...YES, restsOn: [2, 1], checklist: ["answered", "answered"], notes: [] });
    expect(await shown(rule(false), [copy("booked", a), copy("again", other)])).toMatchObject({ validates: true, ...NOT_YET, checklist: ["missing", "answered"], notes: [NOTE] });
  });

  test("the countersigned record beside a copy of it: one receipt, whether or not the rule reads the copy's record id", async () => {
    const one = await copyOf(bookings[0]!);
    const other = await copyOf(bookings[1]!);
    const rule = (reads: boolean) => [criterion("booked", [recordQuery("booked"), copyQuery("booked_copy", { record: reads })], "count(receipts) >= 2")];
    for (const reads of [false, true]) {
      expect({ reads, ...(await shown(rule(reads), [record("booked", bookings[0]!), copy("booked_copy", one)])) }).toMatchObject({ reads, validates: true, ...NOT_YET, checklist: ["missing"], notes: [NOTE] });
    }
    // A copy of another booking is another receipt, where the rule reads which record it is of.
    expect(await shown(rule(true), [record("booked", bookings[0]!), copy("booked_copy", other)])).toMatchObject({ ...YES, restsOn: [2], checklist: ["answered"], notes: [] });
    expect(await shown(rule(false), [record("booked", bookings[0]!), copy("booked_copy", other)])).toMatchObject({ ...NOT_YET, checklist: ["missing"], notes: [NOTE] });
  });

  test("two records told apart make two, whatever copy is sent beside them", async () => {
    const several = [criterion("booked", [{ ...recordQuery("booked"), multiple: true } as Query, copyQuery("booked_copy")], "count(receipts) >= 2")];
    const one = await copyOf(bookings[0]!);
    expect(await shown(several, [record("booked", bookings[0]!), record("booked", bookings[1]!), copy("booked_copy", one)])).toMatchObject({ validates: true, ...YES, restsOn: [2], notes: [] });
    const three = [criterion("booked", [{ ...recordQuery("booked"), multiple: true } as Query, copyQuery("booked_copy")], "count(receipts) >= 3")];
    expect(await shown(three, [record("booked", bookings[0]!), record("booked", bookings[1]!), copy("booked_copy", one)])).toMatchObject({ ...NOT_YET, notes: [NOTE] });
  });

  test("two receipts of two types are two, and two copies beside them stay one", async () => {
    const licence = "https://practice.invalid/vct/licence/1";
    const rule = (atLeast: number) => [criterion("booked", [copyQuery("booked"), copyQuery("booked_2"), typeQuery("booked_licence", [licence])], `count(receipts) >= ${atLeast}`)];
    const entries = [copy("booked", await copyOf(bookings[0]!)), copy("booked_2", await copyOf(bookings[0]!)), copy("booked_licence", await practiceCopy(licence))];
    expect(await shown(rule(2), entries)).toMatchObject({ ...YES, restsOn: [2], notes: [] });
    expect(await shown(rule(3), entries)).toMatchObject({ ...NOT_YET, notes: [NOTE] });
  });

  test("a sum over two copies of one record is that record's amount", async () => {
    const hours = "https://practice.invalid/vct/hours/1";
    const rule = (n: number) => [criterion("booked", [typeQuery("booked", [hours], [{ id: "hours", path: ["hours"] }]), typeQuery("booked_2", [hours], [{ id: "hours", path: ["hours"] }])], `sum(receipts.hours) >= ${n}`, { hours: "number" })];
    const entries = [copy("booked", await practiceCopy(hours, { hours: 6 })), copy("booked_2", await practiceCopy(hours, { hours: 8 }))];
    expect(await shown(rule(8), entries)).toMatchObject({ ...YES, restsOn: [1], notes: [] });
    expect(await shown(rule(9), entries)).toMatchObject({ ...NOT_YET, notes: [NOTE] });
  });

  test("a condition nothing meets is not met as before, and says nothing of copies", async () => {
    const [a, b] = [await copyOf(bookings[0]!), await copyOf(bookings[0]!)];
    expect(await shown([criterion("booked", [copyQuery("booked"), copyQuery("booked_2")], "count(receipts) >= 3")], [copy("booked", a), copy("booked_2", b)])).toMatchObject({ ...NOT_YET, checklist: ["missing"], notes: [] });
  });
});

describe("the evaluator, over views made by hand", () => {
  const TYPE = "https://practice.invalid/vct/a/1";
  const view = (id: string, over: Readonly<Record<string, unknown>> = {}): ReceiptView => ({ id, contentId: id, counts: true, issuer: "did:kash:sample", format: "dc+sd-jwt", type: TYPE, ...over }) as unknown as ReceiptView;
  const matched = (id: string, values: Readonly<Record<string, unknown>> = {}, over: Readonly<Record<string, unknown>> = {}): MatchedReceipt => ({ queryId: "booked", view: view(id, over), values });
  const ids = (n: number, prefix = "r"): string[] => Array.from({ length: n }, (_, i) => `${prefix}${String(i).padStart(5, "0")}`);
  const evaluate = (receipts: readonly MatchedReceipt[], feel: string, types: Record<string, string> = {}) => {
    const c = criterion("booked", [typeQuery("booked", [TYPE])], feel, types);
    return evaluateCriterion(ruleBody([c]), c, { receipts, predicates: [], word: null }, { asOf: AS_OF, thresholds: { kind: "values", values: {} } });
  };
  const summary = (r: ReturnType<typeof evaluate>) => ({ met: r.met, chosen: r.chosen.map((m) => m.view.id), exhausted: r.exhausted });
  /** A view that holds an id, an issuer and that it counts, and nothing else. */
  const bare = (id: string, values: Readonly<Record<string, unknown>> = {}): MatchedReceipt => ({ queryId: "booked", view: { id, contentId: id, counts: true, issuer: "did:kash:sample" } as unknown as ReceiptView, values });

  test("each type is cut by itself: two types with two copies each make two receipts, and never three", () => {
    const other = { type: "https://practice.invalid/vct/b/1" };
    const four = [matched("a1"), matched("a2"), matched("b1", {}, other), matched("b2", {}, other)];
    const two = evaluate(four, "count(receipts) >= 2");
    expect({ met: two.met, types: two.chosen.map((m) => m.view.type).sort() }).toEqual({ met: true, types: [TYPE, other.type] });
    expect(summary(evaluate(four, "count(receipts) >= 3"))).toMatchObject({ met: false, exhausted: false });
  });

  test("where one copy alone would do it is found among the others, wherever it stands", () => {
    for (const before of [0, 1, 3]) {
      // Dropping what the condition holds without, in the order of their ids, leaves the two fives. The ten alone would do.
      const copies = [...Array<number>(before).fill(1), 10, 5, 5].map((hours, i) => matched(ids(6)[i]!, { hours }));
      const r = evaluate(copies, "sum(receipts.hours) >= 10", { hours: "number" });
      expect({ before, ...summary(r), more: r.more.length }).toEqual({ before, met: true, chosen: [ids(6)[before]!], exhausted: false, more: before + 2 });
    }
    const fives = [5, 5, 4].map((hours, i) => matched(ids(3)[i]!, { hours }));
    expect(summary(evaluate(fives, "sum(receipts.hours) >= 10", { hours: "number" }))).toEqual({ met: false, chosen: ids(3), exhausted: false });
  });

  test("more copies than the readings there may be: a person decides, and the desk never says yes or not yet for them", () => {
    expect(summary(evaluate(ids(1_000).map((id) => matched(id)), "count(receipts) >= 2"))).toMatchObject({ met: false, exhausted: false });
    expect(summary(evaluate(ids(1_100).map((id) => matched(id)), "count(receipts) >= 2"))).toMatchObject({ met: null, exhausted: true });
  });

  test("a reading that takes more steps than a condition may: a person decides", () => {
    const long = Array.from({ length: 400 }, (_, i) => i + 1);
    const two = [matched("a", { n: long }), matched("b", { n: long })];
    // Both together meet it at once; one alone sends it through every pair of the list.
    const r = evaluate(two, "count(receipts) >= 2 or (some a in receipts[1].n, b in receipts[1].n satisfies a + b < 0)", { n: "list of number" });
    expect(summary(r)).toEqual({ met: null, chosen: ["a", "b"], exhausted: true });
  });

  test("a view with no form or no type is told apart by its own id, as it was", () => {
    // The two policy doors measure a rule over views like these.
    expect(summary(evaluate([bare("a"), bare("b")], "count(receipts) >= 2"))).toEqual({ met: true, chosen: ["a", "b"], exhausted: false });
    expect(summary(evaluate([matched("a", {}, { type: null }), matched("b", {}, { type: null })], "count(receipts) >= 2"))).toEqual({ met: true, chosen: ["a", "b"], exhausted: false });
    expect(summary(evaluate([bare("a", { record: "r0" }), bare("b", { record: "r0" }), bare("c", { record: "r1" })], "count(receipts) >= 2"))).toEqual({ met: true, chosen: ["a", "c"], exhausted: false });
  });

  test("two of those hide no two copies beside them", () => {
    const four = [bare("a"), bare("b"), matched("c"), matched("d")];
    expect(summary(evaluate(four, "count(receipts) >= 3"))).toEqual({ met: true, chosen: ["a", "b", "c"], exhausted: false });
    expect(summary(evaluate(four, "count(receipts) >= 4"))).toMatchObject({ met: false, exhausted: false });
  });

  test("the record itself stands for its copies, whichever is read first, since it says what they do not", () => {
    const record = (id: string): MatchedReceipt => matched(id, { hours: 5 }, { format: "kash-artifact", type: WORK_RECORD_TYPE, recordHash: "first" });
    const copied = (id: string, of: string): MatchedReceipt => matched(id, { record: of }, { type: ATTESTATION_VCT });
    for (const [three, itself] of [
      [[copied("a", "second"), copied("m", "first"), record("z")], "z"],
      [[copied("a", "second"), record("m"), copied("z", "first")], "m"],
    ] as const) {
      const r = evaluate(three, "count(receipts) >= 2 and (some r in receipts satisfies r.hours = 5)", { hours: "number" });
      expect(summary(r)).toEqual({ met: true, chosen: ["a", itself], exhausted: false });
    }
  });
});

describe("the view of a record", () => {
  test("holds the hash a copy's record id names it by; a copy's own view holds none, since only the rule says whether it is read", async () => {
    const ctx = { nowSec: T0 };
    const hash = await recordHashOf(bookings[0]!);
    const [whole, copied] = [await readReceipt({ ref: "", value: bookings[0]! }, ctx), await readReceipt({ ref: "", value: await copyOf(bookings[0]!) }, ctx)];
    expect({ whole: whole?.recordHash, copy: copied?.recordHash, named: (copied?.claims as { record?: unknown }).record }).toEqual({ whole: hash, copy: null, named: hash });
    // An envelope of no countersigner's is named by its own payload too.
    expect((await readReceipt({ ref: "", value: bookings[0]!.subject }, ctx))?.recordHash).toBe(hash);
  });

  test("is that hash in every worked example that has a record and a copy of it, whichever of the two makers made the copy", async () => {
    const examples = join(import.meta.dir, "..", "..", "..", "specs", "attestation", "examples");
    const read = async (value: unknown) => (await readReceipt({ ref: "", value }, { nowSec: T0 }))!;
    const named: string[] = [];
    // Sorted: a folder is listed in the file system's own order, which is by name on Windows and is not on Linux.
    for (const dir of readdirSync(examples).sort()) {
      const files = readdirSync(join(examples, dir)).sort();
      const record = files.find((f) => f === "record.dsse.json" || f === "record.countersign.json");
      for (const copied of record === undefined ? [] : files.filter((f) => /^copy.*\.sd-jwt\.txt$/.test(f))) {
        const whole = await read(JSON.parse(readFileSync(join(examples, dir, record!), "utf8")));
        const { claims } = await read(readFileSync(join(examples, dir, copied), "utf8"));
        expect({ dir, hash: whole.recordHash }).toEqual({ dir, hash: (claims as { record: string }).record });
        named.push(`${dir}: ${copied.replace(".sd-jwt.txt", "")}`);
      }
    }
    expect(named).toEqual(["finding-under-mandate: copy", "receipt-booking: copy", "receipt-booking-countersigned: copy-a", "receipt-booking-countersigned: copy-b", "supersession: copy"]);
  });
});
