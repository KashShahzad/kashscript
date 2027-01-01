/**
 * next-format.test.ts — `module-manifest/3` (OS-M1 (2/2)): what it adds, each addition with the faults that must be
 * refused, and the floor under the new totals, tried against a house of two seats. What a `/2` manifest may say does not
 * move: each new part is refused there, in the words of an older reader.
 */
import { describe, expect, test } from "bun:test";

import { deriveDid, generateKeyPair } from "@kashscript/identity-core";

import { fixtureWords, HOUSE_SAMPLE, STOCK_SAMPLE } from "../fixtures/index.ts";
import { checkSignedManifest, lintManifest, type Manifest, MANIFEST_FORMAT, MANIFEST_FORMAT_3, MANIFEST_FORMATS, NONE_IN_FORCE, readManifest, SHAPES, SHAPES_3, signManifest, wordKeysOf, wordsDocsOf, wordsHashesOf } from "../src/index.ts";

const house = (edit: (m: any) => void = () => {}): any => {
  const m = structuredClone(HOUSE_SAMPLE) as any;
  edit(m);
  return m;
};
const reads = (m: unknown): readonly string[] => {
  const r = readManifest(m, MANIFEST_FORMATS);
  return r.ok ? [] : r.problems;
};
/** What a check says: the reader's problems, or else the lints'. */
const says = (edit: (m: any) => void): readonly string[] => {
  const m = house(edit);
  const problems = reads(m);
  return problems.length > 0 ? problems : lintManifest(m, { words: fixtureWords(m), inForce: NONE_IN_FORCE });
};
const refusedAt = (path: string, saying: RegExp, edit: (m: any) => void): void => {
  const found = says(edit);
  expect(found.filter((p) => p.startsWith(`${path}: `) && saying.test(p)).length, `${path} ${saying}\n${found.join("\n")}`).toBeGreaterThan(0);
};

describe("the format's id", () => {
  test("there are two, each its own; the first is the one it was", () => {
    expect([MANIFEST_FORMAT, MANIFEST_FORMAT_3] as string[]).toEqual(["module-manifest/2", "module-manifest/3"]);
    expect([...MANIFEST_FORMATS] as string[]).toEqual([MANIFEST_FORMAT, MANIFEST_FORMAT_3]);
  });
  test("the sample reads and breaks no lint, so each refusal below is the planted one", () => expect(says(() => {})).toEqual([]));
  test("a caller takes the second format by saying so: one that does not know it refuses the manifest whole, as an older version does", async () => {
    expect(readManifest(HOUSE_SAMPLE)).toEqual({ ok: false, problems: ["manifest: the format is module-manifest/2"] });
    expect(readManifest(HOUSE_SAMPLE, [MANIFEST_FORMAT_3]).ok).toBe(true);
    const pair = await generateKeyPair();
    const keyid = deriveDid(pair.publicKey);
    const docs = wordsDocsOf(fixtureWords(HOUSE_SAMPLE));
    const m = { ...HOUSE_SAMPLE, publisher: keyid, words: await wordsHashesOf(docs) };
    const envelope = await signManifest(m, { keyid, privateKey: pair.privateKey, publicKey: pair.publicKey });
    const input = { words: docs, trusted: [keyid], inForce: NONE_IN_FORCE };
    expect(await checkSignedManifest(envelope, input)).toEqual({ ok: false, problems: ["manifest: the format is module-manifest/2"] });
    expect((await checkSignedManifest(envelope, { ...input, formats: MANIFEST_FORMATS })).ok).toBe(true);
  });
  test("a format nobody has written is refused, even by a caller who names it", () => {
    // Of a manifest with no newer part too, which nothing else would refuse.
    for (const m of [HOUSE_SAMPLE, STOCK_SAMPLE]) expect(readManifest({ ...m, format: "module-manifest/4" }, ["module-manifest/4"] as never).ok).toBe(false);
  });
  test("a format nobody has written is refused", () => refusedAt("manifest", /the format is/, (m) => (m.format = "module-manifest/4")));
  test("a part this reader does not know is refused, at every level", () => {
    refusedAt("manifest", /"scores" is not in the format/, (m) => (m.scores = {}));
    refusedAt("totals.billed", /"per" is not in the format/, (m) => (m.totals.billed.per = "seat"));
    refusedAt("totals.billed.sum", /"average" is not in the format/, (m) => (m.totals.billed.sum.average = true));
    refusedAt("roles.keeper", /"grants" is not in the format/, (m) => (m.roles.keeper.grants = ["turn.take"]));
    refusedAt("views.low.rows.look.held.also[0]", /"take" is not in the format/, (m) => (m.views.low.rows.look.held.also[0].take = "item"));
  });
});

describe("a manifest that says module-manifest/2 has none of it", () => {
  const two = (edit: (m: any) => void): any =>
    house((m) => {
      m.format = "module-manifest/2";
      m.totals = { "rooms-turned": { counts: "turn", at: "done", time: "takenAt", by: ["room", "period"] } };
      delete m.roles.keeper.usually;
      delete m.views.low.rows.look.held.also;
      edit(m);
    });
  const older = (edit: (m: any) => void): readonly string[] => {
    const m = two(edit);
    const problems = reads(m);
    return problems.length > 0 ? problems : lintManifest(m, { words: fixtureWords(m), inForce: NONE_IN_FORCE });
  };
  test("without the new parts it reads and lints", () => expect(older(() => {})).toEqual([]));
  test("sum", () => expect(older((m) => (m.totals["rooms-turned"].sum = { of: "title" }))).toEqual(['totals.rooms-turned: "sum" is not in the format']));
  test("together", () => expect(older((m) => (m.totals["rooms-turned"].together = [["room", "month"]]))).toEqual(['totals.rooms-turned: "together" is not in the format']));
  test("a month", () => expect(older((m) => m.totals["rooms-turned"].by.push("month"))[0]).toBe(`totals.rooms-turned: a total groups by procedure, place, thing, period or an object's kind — never "month"`));
  test("a kind with a hyphen", () => expect(older((m) => (m.totals["rooms-turned"].by = ["stock-item"]))).toEqual(['totals.rooms-turned.by: "stock-item" is a grouping\'s name, as words']));
  test("a second reference", () => expect(older((m) => (m.views.low.rows.look.held.also = [{ by: "store", on: "store" }]))).toEqual(['views.low.rows.look.held: "also" is not in the format']));
  test("usual groups", () => expect(older((m) => (m.roles.keeper.usually = ["lead"]))).toEqual(['roles.keeper: "usually" is not in the format']));
  test("the floor of the new totals does not reach back: a count a /2 manifest may keep, it keeps", () => expect(older((m) => (m.totals["rooms-turned"].when = "samePerson = true"))).toEqual([]));
});

describe("a month", () => {
  test("its word is asked for where a total uses it, and nowhere else", () => {
    expect(wordKeysOf(house(), [], NONE_IN_FORCE)).toContain("grouping.month");
    expect(wordKeysOf(house((m) => (m.totals = {})), [], NONE_IN_FORCE)).not.toContain("grouping.month");
  });
  test("it has no path of its own, as a period has none", () => refusedAt("totals.billed.keys.month", /no path/, (m) => (m.totals.billed.keys = { month: "room" })));
  test("a view is not grouped by it", () => refusedAt("views.low", /groups by/, (m) => (m.views.low.groupBy = "month")));
});

describe("a kind whose name has a hyphen", () => {
  test("its path is still a reference to that kind", () => refusedAt("totals.parts-used.by", /not a ref/, (m) => (m.totals["parts-used"].keys["stock-item"] = "room")));
  test("with no path it is refused, since no field has a hyphen", () => refusedAt("totals.parts-used.by", /not a ref/, (m) => delete m.totals["parts-used"].keys));
  test("a name that is not one is refused by the reader", () => refusedAt("totals.parts-used.by", /grouping's name/, (m) => m.totals["parts-used"].by.push("Stock Item")));
});

describe("a sum", () => {
  const sum = "totals.parts-used.sum";
  test("of a quantity: its unit is its own, so nothing else is named", () => refusedAt(sum, /its own unit/, (m) => (m.totals["parts-used"].sum.in = "title")));
  test("of an amount: the field that holds its currency is named", () => refusedAt("totals.billed.sum", /currency/, (m) => delete m.totals.billed.sum.in));
  test("the currency is a label of the same kind, and not the amount itself", () => {
    refusedAt("totals.billed.sum", /currency/, (m) => (m.totals.billed.sum.in = "preparedAt"));
    refusedAt("totals.billed.sum", /currency/, (m) => (m.totals.billed.sum.in = "amount"));
    refusedAt("totals.billed.sum", /currency/, (m) => (m.totals.billed.sum.in = "money"));
  });
  test("of nothing else: not a time, a yes or no, a reference, a seat, or a field that is not there", () => {
    for (const of of ["usedAt", "room", "usedBy", "hours"]) refusedAt(sum, /a sum is of/, (m) => (m.totals["parts-used"].sum.of = of));
    refusedAt("totals.rooms-turned.sum", /a sum is of/, (m) => (m.totals["rooms-turned"].sum = { of: "urgent" }));
  });
  test("its shape is an object of fields' names", () => {
    refusedAt("totals.billed", /sum/, (m) => (m.totals.billed.sum = "amount"));
    refusedAt("totals.billed.sum", /names a field/, (m) => (m.totals.billed.sum.of = "room.name"));
    refusedAt("totals.billed.sum", /"of" is required/, (m) => (m.totals.billed.sum = { in: "currency" }));
  });
  test("a field fewer seats may read is not learnt from a sum (R13)", () => {
    refusedAt("totals.billed", /fewer seats/, (m) => (m.objects.bill.fields.amount.readers = { holding: "room.define" }));
    refusedAt("totals.billed", /fewer seats/, (m) => (m.objects.bill.fields.currency.readers = { holding: "room.define" }));
  });
});

describe("two at once", () => {
  const at = "totals.rooms-turned.together";
  const pairs = (...p: unknown[]) => (m: any) => void (m.totals["rooms-turned"].together = p);
  test("each is one the total groups by", () => refusedAt(at, /not a grouping the total declares/, pairs(["stock-item", "month"])));
  test("one of the two is the month", () => {
    refusedAt(at, /the month/, pairs(["room", "period"]));
    refusedAt("totals.parts-used.together", /the month/, (m) => (m.totals["parts-used"].together = [["stock-item", "room"]]));
  });
  test("the other is not a day, and not a procedure: that is often one seat's", () => {
    refusedAt(at, /a day/, pairs(["period", "month"]));
    refusedAt(at, /one seat/, (m) => {
      m.objects.procedure = { about: "organisation", fields: { title: { type: "label" } }, states: ["in-force"], moves: ["-> in-force"], term: "Kept.", subject: "title" };
      m.objects.turn.fields.procedure = { type: "ref", kind: "procedure" };
      m.totals["rooms-turned"].by.push("procedure");
      pairs(["procedure", "month"])(m);
    });
  });
  test("two and no more, each pair once, and at least one", () => {
    refusedAt("totals.rooms-turned", /pairs/, pairs(["room", "period", "month"]));
    refusedAt("totals.rooms-turned", /pairs/, pairs(["month", "month"]));
    refusedAt("totals.rooms-turned", /pairs/, pairs());
    refusedAt("totals.rooms-turned", /pairs/, pairs("room"));
    refusedAt(at, /once/, pairs(["room", "month"], ["month", "room"]));
  });
});

describe("a look-up by two references", () => {
  const at = "views.low.rows.look.held";
  const also = (v: unknown) => (m: any) => void (m.views.low.rows.look.held.also = v);
  test("the second is held as the first is: a reference on each side, to one kind", () => {
    refusedAt(at, /not a ref field/, also([{ by: "store", on: "title" }]));
    refusedAt(at, /not a ref field/, also([{ by: "store", on: "shelf" }]));
    refusedAt(at, /not a ref of stock-level/, also([{ by: "quantity", on: "store" }]));
    refusedAt(at, /not a ref of stock-level/, also([{ by: "item", on: "store" }]));
    refusedAt(at, /not a ref of stock-level/, also([{ by: "store", on: "id" }]));
  });
  test("one or more, each once, and never the first again", () => {
    refusedAt(at, /also/, also([]));
    refusedAt(at, /also/, also({ by: "store", on: "store" }));
    refusedAt(at, /once/, also([{ by: "item", on: "item" }]));
    refusedAt(at, /once/, also([{ by: "store", on: "store" }, { by: "store", on: "store" }]));
  });
  test("a field fewer seats may read is not matched on (R13)", () => {
    refusedAt(at, /fewer seats/, (m) => (m.objects["stock-level"].fields.store.readers = { holding: "room.define" }));
    refusedAt("views.low.rows", /fewer seats/, (m) => (m.objects["reorder-rule"].fields.store.readers = { holding: "room.define" }));
  });
});

describe("a role's usual groups", () => {
  const usually = (v: unknown) => (m: any) => void (m.roles.keeper.usually = v);
  test("each is a role in force, and not itself", () => {
    refusedAt("roles.keeper.usually", /no role "cook"/, usually(["cook"]));
    refusedAt("roles.keeper.usually", /itself/, usually(["keeper"]));
  });
  test("a list of roles, each once", () => {
    refusedAt("roles.keeper", /usually/, usually([]));
    refusedAt("roles.keeper", /usually/, usually("lead"));
    refusedAt("roles.keeper", /usually/, usually(["lead", "lead"]));
  });
  test("it gives nothing: the role's bundle is its own acts, and an act's who is asked as before", () => {
    refusedAt("acts.room.define", /whose bundle does not hold it/, (m) => (m.acts["room.define"].who = ["lead", "keeper"]));
  });
});

describe("the shape of a host's name", () => {
  test("it is in the second format's list, as another part's UUID is, and not in the first's", () => {
    expect([...SHAPES_3] as string[]).toEqual([...SHAPES, "foreign-uuid", "host"]);
    for (const s of ["foreign-uuid", "host"]) expect((SHAPES as readonly string[]).includes(s)).toBe(false);
  });
  const withShape = (format: string) =>
    house((m) => {
      m.format = format;
      if (format === MANIFEST_FORMAT) {
        m.totals = {};
        delete m.roles.keeper.usually;
        delete m.views.low.rows.look.held.also;
      }
      m.acts["room.define"].does = { checks: [{ input: "name", shape: "host", refuse: "ROOM_HOST", says: "a host's name" }], sets: { name: { input: "name" } } };
    });
  test("a /3 manifest may ask for it, and a /2 one may not", () => {
    expect(reads(withShape(MANIFEST_FORMAT_3))).toEqual([]);
    expect(reads(withShape(MANIFEST_FORMAT))).toEqual([`acts.room.define.does.checks[0]: a shape is one of ${SHAPES.join(", ")}`]);
  });
});

describe("an offer to a seat, in a cartridge, is by an act on the row's own kind: else a page names who has not signed", () => {
  const offered = (act: string, kind: string) => (m: any) => {
    m.kind = kind;
    for (const a of Object.values<any>(m.acts)) a.does ??= {};
    m.acts["room.remark"] = { ...m.acts["room.define"], inputs: { room: { type: "ref", kind: "room" } }, effect: "in-use -> in-use", who: "anyone" };
    m.views.turns = { kind: "list", object: "turn", fields: ["title", "room"], groupBy: "nothing", acts: [act], params: [], readers: "every-seat", rows: { offers: [{ act, to: "to" }] } };
  };
  const mine = (edit: (m: any) => void) => says(edit).filter((p) => /row's own kind/.test(p));
  test("by an act on another kind: refused", () => expect(mine(offered("room.remark", "cartridge"))).toHaveLength(1));
  test("by an act on the row's kind: made", () => expect(mine(offered("turn.take", "cartridge"))).toEqual([]));
  test("a module's is its host's own code to hold", () => expect(mine(offered("room.remark", "module"))).toEqual([]));
  test("and a /2 cartridge keeps what it had", () =>
    expect(
      mine((m) => {
        offered("room.remark", "cartridge")(m);
        m.format = MANIFEST_FORMAT;
        m.totals = {};
        delete m.roles.keeper.usually;
        delete m.views.low.rows.look.held.also;
      }),
    ).toEqual([]));
});

describe("a choice from a list another service brings in", () => {
  // A room's listing where visitors book: the other side names its listings, and the id of one is signed.
  const brought = (more: (m: any) => void = () => {}) => (m: any) => {
    m.kind = "cartridge";
    for (const a of Object.values<any>(m.acts)) a.does ??= {};
    m.exchanges = ["days-and-listings"];
    m.refusals = { LISTING_SHAPE: "refusal.listing" };
    m.objects.room.fields.listing = { type: "label" };
    const d = m.acts["room.define"];
    d.inputs.listing = { type: "label", optional: true, choose: { exchange: "days-and-listings", list: "listings" } };
    d.does = { checks: [{ input: "listing", shape: "foreign-uuid", refuse: "LISTING_SHAPE", says: "a listing is named by its id" }], sets: { name: { input: "name" }, listing: { input: "listing" } } };
    more(m);
  };
  const AT = "acts.room.define.inputs.listing";
  const input = (m: any) => m.acts["room.define"].inputs.listing;
  const mine = (edit: (m: any) => void) => says(brought(edit)).filter((p) => p.startsWith("acts.room.define.inputs"));
  test("it names the exchange and the list, and is read and linted", () => expect(says(brought()).filter((p) => !p.startsWith("acts.turn"))).toEqual([]));
  test("the two stand together, and with nothing a view's choice has", () => {
    for (const c of [{ exchange: "days-and-listings" }, { list: "listings" }, { exchange: "days-and-listings", list: "listings", view: "low" }, { exchange: "days-and-listings", list: "listings", at: "rows" }, { exchange: "days-and-listings", list: "listings", when: "true" }]) refusedAt(`${AT}.choose`, /an exchange and its list/, brought((m) => (input(m).choose = c)));
    for (const list of ["", "the listings", 3]) refusedAt(`${AT}.choose`, /list is a word/, brought((m) => (input(m).choose.list = list)));
    refusedAt(`${AT}.choose`, /exchange names one/, brought((m) => (input(m).choose.exchange = 3)));
  });
  test("nothing in it can close the field: no member says so, and it stands beside no closed choice", () => {
    for (const k of ["only", "required", "closed"]) refusedAt(`${AT}.choose`, new RegExp(`"${k}" is not in the format`), brought((m) => (input(m).choose[k] = true)));
    refusedAt(`${AT}.choose`, /still typed/, brought((m) => (input(m).oneOf = ["one", "two"])));
  });
  test("the exchange is declared, here or by what this one stands on", () => {
    refusedAt(`${AT}.choose`, /no exchange/, brought((m) => (input(m).choose.exchange = "days")));
    refusedAt(`${AT}.choose`, /no exchange/, brought((m) => delete m.exchanges));
    const m = house(brought());
    const other = house((o) => Object.assign(o, { id: "booking-base", format: MANIFEST_FORMAT, exchanges: ["days-and-listings"], objects: {}, acts: {}, roles: {}, views: {}, totals: {} }));
    delete m.exchanges;
    const found = (o: any) => lintManifest(m, { others: [o], words: fixtureWords(m), othersWords: fixtureWords(o), inForce: NONE_IN_FORCE }).filter((p) => p.startsWith(AT));
    expect(found(other)).toEqual([]);
    expect(found({ ...other, exports: { "days-and-listings": {} } })[0]).toMatch(/gives out/);
  });
  test("and it brings in: one that writes a file gives out", () => refusedAt(`${AT}.choose`, /gives out/, brought((m) => (m.exports = { "days-and-listings": { as: "csv", file: "rooms.csv", object: "room", fields: ["name"], rows: {}, columns: [{ column: "room", is: "name" }] } }))));
  test("what is signed is an id held to a shape: a field with none, or one that only says what it is not, takes no choice", () => {
    refusedAt(`${AT}.choose`, /held to a shape/, brought((m) => delete m.acts["room.define"].does.checks));
    for (const shape of ["no-contact", "no-link", "host", "amount", "currency"]) refusedAt(`${AT}.choose`, /held to a shape/, brought((m) => (m.acts["room.define"].does.checks[0].shape = shape)));
    // The shape of another field holds nothing here.
    refusedAt(`${AT}.choose`, /held to a shape/, brought((m) => (m.acts["room.define"].does.checks[0].input = "name")));
    for (const shape of ["foreign-ulid", "fingerprint"]) expect(mine((m) => (m.acts["room.define"].does.checks[0].shape = shape))).toEqual([]);
    expect(mine((m) => Object.assign(m.acts["room.define"].does.checks[0], { shape: "foreign-id", prefix: "lst" }))).toEqual([]);
  });
  test("it is a label: never a seat, a reference, a text or an id of this house", () => {
    for (const t of [{ type: "seat" }, { type: "role" }, { type: "text" }, { type: "ref", kind: "room" }, { type: "new-id", kind: "room" }]) refusedAt(`${AT}.choose`, /a label alone/, brought((m) => (m.acts["room.define"].inputs.listing = { ...t, choose: input(m).choose })));
  });
  test("and never somebody: not by its name, the list's, the field it is written to, or what the act is on", () => {
    const whom = /a person or a counterparty/;
    for (const list of ["guests", "clients", "bookings", "arrivals", "staffMembers"]) refusedAt(`${AT}.choose`, whom, brought((m) => (input(m).choose.list = list)));
    for (const name of ["guest", "customerId", "doer"]) refusedAt(`acts.room.define.inputs.${name}.choose`, whom, brought((m) => {
      const d = m.acts["room.define"];
      d.inputs[name] = d.inputs.listing;
      delete d.inputs.listing;
      d.does.checks[0].input = name;
      d.does.sets.listing = { input: name };
    }));
    refusedAt(`${AT}.choose`, whom, brought((m) => {
      m.objects.room.fields.tenant = { type: "label" };
      m.acts["room.define"].does.sets.tenant = { input: "listing" };
    }));
    refusedAt(`${AT}.choose`, whom, brought((m) => {
      m.objects.client = { about: "organisation", id: "cli", fields: { name: { type: "label" } }, states: ["in-use"], moves: ["-> in-use"], term: "Kept.", subject: "name" };
      m.acts["room.define"].on = "client";
    }));
    refusedAt(`${AT}.choose`, whom, brought((m) => (m.acts["room.define"].on = "seat")));
    refusedAt(`${AT}.choose`, whom, brought((m) => (m.acts["room.define"].consequence = "about-a-person")));
  });
  test("the other side's word is never written: no other field is filled from the choice", () =>
    refusedAt("acts.room.define.inputs.name.fills", /the other side's word/, brought((m) => (m.acts["room.define"].inputs.name.fills = { from: "choice", input: "listing", field: "title" }))));
  test("a /2 manifest may not say it", () =>
    expect(
      reads(
        house(
          brought((m) => {
            m.format = MANIFEST_FORMAT;
            m.totals = {};
            delete m.roles.keeper.usually;
            delete m.views.low.rows.look.held.also;
            m.acts["room.define"].does.checks = [];
          }),
        ),
      ).filter((p) => p.startsWith(AT)),
    ).toEqual([`${AT}.choose: "exchange" is not in the format`, `${AT}.choose: "list" is not in the format`, `${AT}.choose: choose names a view, or a rows field of the offered row`]));
});

/* ── the floor: a house of two seats ────────────────────────────────────── */

interface Row {
  readonly id: string;
  readonly state: string;
  readonly fields: Readonly<Record<string, any>>;
}

/** A total as the specification says a host answers it, and no more: the test's own reading, in a few lines. */
function answer(m: Manifest, name: string, rows: readonly Row[], by: readonly string[], holds: (r: Row) => boolean = () => true): string {
  const t = m.totals[name]! as any;
  const lines = new Map<string, { count: number; sums: Map<string, bigint> }>();
  for (const r of rows) {
    if (r.state !== t.at || !holds(r)) continue;
    const key = by.map((g) => (g === "month" ? r.fields[t.time].slice(0, 7) : g === "period" ? r.fields[t.time].slice(0, 10) : r.fields[t.keys?.[g] ?? g])).join(" · ");
    const line = lines.get(key) ?? { count: 0, sums: new Map<string, bigint>() };
    line.count += 1;
    if (t.sum !== undefined) {
      const v = r.fields[t.sum.of];
      const [unit, value] = t.sum.in === undefined ? [v.unit, BigInt(v.value)] : [r.fields[t.sum.in], BigInt(v)];
      line.sums.set(unit, (line.sums.get(unit) ?? 0n) + value);
    }
    lines.set(key, line);
  }
  return [...lines].map(([k, l]) => `${k}: ${l.count}${[...l.sums].map(([u, v]) => ` · ${v} ${u}`).join("")}`).sort().join("\n");
}

const A = "seat-a";
const B = "seat-b";
/** Every row with each seat in the other's place: what it says of who did it is then of the other. */
const swapped = (rows: readonly Row[]): Row[] => rows.map((r) => ({ ...r, fields: Object.fromEntries(Object.entries(r.fields).map(([k, v]) => [k, v === A ? B : v === B ? A : v])) }));

describe("each new total, in a house of two seats", () => {
  const used: Row[] = [
    { id: "1", state: "used", fields: { item: "fuse", room: "one", amount: { value: 2, unit: "piece" }, usedAt: "2026-12-03T08:00:00Z", usedBy: A } },
    { id: "2", state: "used", fields: { item: "fuse", room: "two", amount: { value: 1, unit: "piece" }, usedAt: "2026-12-19T08:00:00Z", usedBy: B } },
    { id: "3", state: "used", fields: { item: "oil", room: "two", amount: { value: 7, unit: "litre" }, usedAt: "2027-01-01T08:00:00Z", usedBy: A } },
  ];
  const bills: Row[] = [
    { id: "1", state: "prepared", fields: { room: "one", amount: "70000", currency: "PKR", preparedAt: "2026-12-03T08:00:00Z", preparedBy: A } },
    { id: "2", state: "prepared", fields: { room: "one", amount: "1000000", currency: "PKR", preparedAt: "2026-12-20T08:00:00Z", preparedBy: B } },
    { id: "3", state: "prepared", fields: { room: "two", amount: "400", currency: "USD", preparedAt: "2026-12-21T08:00:00Z", preparedBy: B } },
  ];
  const turns: Row[] = [
    { id: "1", state: "done", fields: { room: "one", from: A, to: B, urgent: false, takenAt: "2026-12-03T08:00:00Z" } },
    { id: "2", state: "done", fields: { room: "one", from: B, to: A, urgent: false, takenAt: "2026-12-05T08:00:00Z" } },
    { id: "3", state: "given", fields: { room: "two", from: A, to: B, urgent: false, takenAt: null } },
  ];
  const ROWS: Readonly<Record<string, Row[]>> = { "parts-used": used, billed: bills, "rooms-turned": turns };

  test("each says what an owner asked", () => {
    expect(answer(HOUSE_SAMPLE, "billed", bills, ["month"])).toBe("2026-12: 3 · 1070000 PKR · 400 USD");
    expect(answer(HOUSE_SAMPLE, "parts-used", used, ["stock-item", "month"])).toBe("fuse · 2026-12: 2 · 3 piece\noil · 2027-01: 1 · 7 litre");
    expect(answer(HOUSE_SAMPLE, "rooms-turned", turns, ["room", "month"])).toBe("one · 2026-12: 2");
  });

  test("put each seat in the other's place, and no total and no pair of any changes", () => {
    for (const [name, t] of Object.entries(HOUSE_SAMPLE.totals)) for (const by of [...t.by.map((g) => [g]), ...(t.together ?? [])]) expect({ name, by, says: answer(HOUSE_SAMPLE, name, swapped(ROWS[name]!), by) }).toEqual({ name, by, says: answer(HOUSE_SAMPLE, name, ROWS[name]!, by) });
  });

  test("the trial bites: a total narrowed to one seat does change, and the lint refuses it", () => {
    const mine = (r: Row): boolean => r.fields.usedBy === A;
    expect(answer(HOUSE_SAMPLE, "parts-used", swapped(used), ["month"], mine)).not.toBe(answer(HOUSE_SAMPLE, "parts-used", used, ["month"], mine));
    refusedAt("totals.parts-used", /says whose it is/, (m) => (m.totals["parts-used"].when = "usedBy != null"));
  });

  describe("what says something of one of the two is refused", () => {
    const narrowed = (when: string) => (m: any) => void (m.totals["rooms-turned"].when = when);
    test("a seat is not read, not even whether one is there", () => refusedAt("totals.rooms-turned", /says whose it is/, narrowed("from != null")));
    test("nor is a role, which one seat holds", () => refusedAt("totals.rooms-turned", /says whose it is/, narrowed('role = "keeper"')));
    test("nor whether one seat did both halves", () => refusedAt("totals.rooms-turned", /says whose it is/, narrowed("samePerson = true")));
    test("nor whether everybody has signed", () => refusedAt("totals.rooms-turned", /says whose it is/, narrowed("allSigned = false")));
    test("nor any of these through a reference, or inside a longer expression", () => {
      refusedAt("totals.rooms-turned", /says whose it is/, (m) => {
        m.objects.room.fields.holder = { type: "seat" };
        m.totals["rooms-turned"].when = "room.holder != null";
      });
      refusedAt("totals.rooms-turned", /says whose it is/, narrowed("urgent = false and (kindOf = \"deep\" or not(samePerson))"));
    });
    test("nor words that hold somebody's name", () =>
      refusedAt("totals.rooms-turned", /says whose it is/, (m) => {
        m.objects.turn.fields.doerName = { type: "label" };
        m.totals["rooms-turned"].when = 'doerName = "Ali"';
      }));
    test("a word of it inside a text is a text", () => expect(says(narrowed('kindOf = "from the store to the room"'))).toEqual([]));
    test("what waits on one seat is not counted: in a house of two it names the other", () =>
      refusedAt("totals.rooms-turned", /waits on one seat/, (m) => {
        m.totals["rooms-turned"].at = "given";
        m.totals["rooms-turned"].time = "givenAt";
      }));
    test("nor where the act is only offered to that seat", () =>
      refusedAt("totals.rooms-turned", /waits on one seat/, (m) => {
        m.acts["turn.take"].who = ["keeper"];
        m.roles.keeper.acts.push("turn.take");
        m.views.turns = { kind: "list", object: "turn", fields: ["title"], groupBy: "nothing", acts: ["turn.take"], params: [], readers: "every-seat", rows: { offers: [{ act: "turn.take", to: "to" }] } };
        m.totals["rooms-turned"].at = "given";
      }));
    // What a page works out from the turns: no act is on it, and it says what they say.
    const line = (fields: object) => (m: any) => {
      m.objects.line = { about: "organisation", id: "lin", fields: { title: { type: "label" }, since: { type: "time" }, ...fields }, states: ["waits"], moves: ["-> waits"], term: "Worked out each time.", subject: "title" };
      m.totals.lines = { counts: "line", at: "waits", time: "since", by: ["month"] };
    };
    test("nor a row worked out from what waits: it holds the seat, its role, or the thing a seat holds", () => {
      for (const f of [{ to: { type: "seat" } }, { waitsOn: { type: "role" } }, { turn: { type: "ref", kind: "turn" } }, { on: { type: "ref", kinds: ["room", "turn"] } }]) refusedAt("totals.lines", /worked out from other rows/, line(f));
      // One that holds none of them is counted, and so is one that says who signed: that is over.
      for (const f of [{}, { bill: { type: "ref", kind: "bill" } }, { preparedBy: { type: "seat" } }]) expect(says(line(f)).filter((p) => p.startsWith("totals.lines"))).toEqual([]);
    });
    test("nor a state that only another kind's signatures begin and end, where one of them waits on one seat", () => {
      const task = (more: (m: any) => void = () => {}) => (m: any) => {
        m.objects.task = { about: "organisation", id: "tsk", fields: { title: { type: "label" }, openedAt: { type: "time" } }, states: ["doing", "in-review", "ready"], moves: ["-> doing", "doing -> in-review", "in-review -> ready"], term: "Kept.", subject: "title" };
        m.acts["task.open"] = { ...m.acts["room.define"], on: "task", inputs: {}, effect: "-> doing" };
        m.objects.turn.fields.task = { type: "ref", kind: "task" };
        m.totals.tasks = { counts: "task", at: "in-review", time: "openedAt", by: ["month"] };
        more(m);
      };
      const of = (edit: (m: any) => void) => says(edit).filter((p) => p.startsWith("totals.tasks"));
      refusedAt("totals.tasks", /what is signed on turn/, task());
      // It is over; or an act on the task itself begins it, or ends it; or no signature that waits names it.
      for (const at of ["ready", "doing"]) expect(of(task((m) => void (m.totals.tasks.at = at)))).toEqual([]);
      expect(of(task((m) => void (m.acts["task.pass"] = { ...m.acts["task.open"], effect: "in-review -> ready" })))).toEqual([]);
      expect(of(task((m) => void delete m.objects.turn.fields.task))).toEqual([]);
      // A signature that begins a row waits on nobody: it is there once it is given.
      expect(of(task((m) => void Object.assign(m.acts["turn.take"], { effect: "-> given" })))).toEqual([]);
    });
    const people = (kind: string, fields: object = {}) => (m: any) => {
      m.objects[kind] = { about: "organisation", id: "ppl", fields: { title: { type: "label" }, startsAt: { type: "time" }, room: { type: "ref", kind: "room" }, much: { type: "quantity" }, ...fields }, states: ["kept"], moves: ["-> kept"], term: "Kept.", subject: "title" };
      m.totals["of-people"] = { counts: kind, at: "kept", time: "startsAt", by: ["month"] };
    };
    test("people's time is neither counted nor summed, by a month or at all", () => {
      for (const kind of ["shift", "hours", "swap", "availability", "leave", "attendance-line", "night-shift", "shifts"]) refusedAt("totals.of-people", /people's time/, people(kind));
      refusedAt("totals.of-people", /people's time/, people("duty", { holder: { type: "seat" } }));
      refusedAt("totals.of-people", /people's time/, (m) => {
        people("duty")(m);
        m.acts["duty.judge"] = { ...m.acts["room.define"], on: "duty", inputs: {}, effect: "kept -> kept", consequence: "about-a-person", helper: "no" };
      });
    });
    const grouped = (kind: string, fields: object = {}) => (m: any) => {
      m.objects[kind] = { about: "organisation", id: "cpy", fields: { name: { type: "label" }, ...fields }, states: ["kept"], moves: ["-> kept"], term: "Kept.", subject: "name" };
      m.objects.bill.fields.whom = { type: "ref", kind };
      m.totals.billed.by.push(kind);
      m.totals.billed.keys = { [kind]: "whom" };
    };
    test("no line stands for a person on the other side", () => {
      for (const kind of ["guest", "customer", "client", "patient", "tenant", "day-guest", "team-member", "guests", "seats-held"]) refusedAt("totals.billed", /a person/, grouped(kind));
    });
    test("nor for what one seat is given, or for somebody's own time", () => {
      for (const kind of ["mandate", "invitation", "shift", "availability"]) refusedAt("totals.billed", /a person/, grouped(kind));
    });
    test("nor for a kind that one seat holds", () => refusedAt("totals.billed", /a person/, grouped("locker", { holder: { type: "seat" } })));
    test("a kind that only says who signed it is a kind like any other", () => expect(says(grouped("site", { openedBy: { type: "seat" } }))).toEqual([]));
  });
});

describe("no score, no rate, no percentage", () => {
  test("a total's name, and a field it sums, are held to lint 2", () => {
    refusedAt("totals.billing-rate", /a score, a rank, a rate/, (m) => (m.totals["billing-rate"] = m.totals.billed));
    refusedAt("objects.bill.fields.points", /a score, a rank, a rate/, (m) => {
      m.objects.bill.fields.points = { type: "quantity" };
      m.totals.billed.sum = { of: "points" };
    });
  });
  test("there is no member for one", () => {
    for (const k of ["share", "percent", "average", "rate", "best", "order"]) refusedAt("totals.billed", new RegExp(`"${k}" is not in the format`), (m) => (m.totals.billed[k] = true));
  });
});
