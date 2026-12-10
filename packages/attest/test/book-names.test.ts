/**
 * BK-0 — the book's names (specs/book.md; the adopted plan `Duedale 2.0/docs/adr/a-book-a-stranger-can-check-plan.md` §2).
 * The entry's tag joins DST_REGISTRY (family `merkle-leaf`); the line's label, the log id's slug and the two files' names
 * join FORMAT_REGISTRY. All of them sit inside what clients sign or inside hash inputs, so they are frozen here, and the
 * registry holds a rule the tags have always relied on and no test held: **no registered tag is another's beginning.**
 */
import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DST_REGISTRY, FORMAT_REGISTRY, isRegisteredDst, isRegisteredFormat, lookupDst, lookupFormat } from "../src/dst";
import { isLogId, logKeyOf } from "../src/log";

const TAG = "kash-book-entry-v1\n";
const BOOK = "duedale → core-host";
const FORMATS = ["book/1", "/log/book", "book-outline/1", "book-whole/1"];

describe("BK-0: the book's entry tag", () => {
  it("registers kash-book-entry-v1\\n once, a merkle leaf of the engine's book, not reserved", () => {
    expect(DST_REGISTRY.filter((e) => e.tag === TAG)).toHaveLength(1);
    const e = lookupDst(TAG);
    expect({ family: e?.family, owner: e?.owner, reserved: e?.reserved }).toEqual({ family: "merkle-leaf", owner: BOOK, reserved: undefined });
    expect(e?.kind).toContain("held");
    expect(e?.kind).toContain("kept");
    expect(isRegisteredDst(TAG)).toBe(true);
  });

  it("no registered tag is another's beginning — the registry is prefix-free", () => {
    const tags = DST_REGISTRY.map((e) => e.tag);
    for (const a of tags) {
      for (const b of tags) {
        if (a === b) continue;
        expect({ a, beginsWith: b.startsWith(a) ? a : null }).toEqual({ a, beginsWith: null });
      }
    }
  });
});

describe("BK-0: the frozen words, each settled once", () => {
  it("registers the line's label, the log id's slug and the two files' names, none of them a DST", () => {
    for (const id of FORMATS) {
      expect(FORMAT_REGISTRY.filter((e) => e.id === id)).toHaveLength(1);
      expect(isRegisteredFormat(id)).toBe(true);
      expect(lookupFormat(id)?.owner).toBe(BOOK);
      expect((lookupFormat(id)?.kind ?? "").length).toBeGreaterThan(20);
      expect(lookupFormat(id)?.refused).toBeUndefined();
      expect(isRegisteredDst(id)).toBe(false);
    }
  });

  it("names no product: book is the public vocabulary's word (d91(f)), and the ids carry nothing else", () => {
    const products = ["oreoasis", "duedale", "indusland", "indorania", "kashscript", "kashverse", "chakor", "hudhud", "neuron"];
    for (const name of [TAG, ...FORMATS]) {
      for (const p of products) expect({ name, product: name.toLowerCase().includes(p) }).toEqual({ name, product: false });
    }
  });

  it("the book's log id rides the kernel's one rule for both slugs: <did:kash>/log/book beside /log/ledger", () => {
    // A real key's did (the book vectors' SAMPLE key) names both logs under the one rule; a body that is no key names neither.
    const keys = JSON.parse(readFileSync(join(import.meta.dir, "vectors", "book", "keys.json"), "utf8")) as { did: string };
    expect(logKeyOf(`${keys.did}/log/book`)).toBe(keys.did);
    expect(logKeyOf(`${keys.did}/log/ledger`)).toBe(keys.did);
    expect(isLogId(`${keys.did}/log/book/extra`)).toBe(false);
    for (const slug of ["book", "ledger"]) expect(isLogId(`did:kash:abc/log/${slug}`)).toBe(false);
  });
});
