/**
 * The four SAMPLE fixtures (OS-11, step 2): the format says each of §3.4's modules — stock, upkeep, people, money —
 * with no code naming it. Each reads strictly and breaks no lint; none is built.
 */
import { describe, expect, test } from "bun:test";

import { fixtureWords, MONEY_SAMPLE, PEOPLE_SAMPLE, STOCK_SAMPLE, UPKEEP_SAMPLE } from "../fixtures/index.ts";
import { lintManifest, NONE_IN_FORCE, readManifest } from "../src/index.ts";

const SAMPLES = [
  ["stock (a quantity moved between two stores, two signatures)", STOCK_SAMPLE],
  ["upkeep (a check that falls due, derived at read time)", UPKEEP_SAMPLE],
  ["people (a shift offered and accepted; never a score or a count)", PEOPLE_SAMPLE],
  ["money (a statement, and a payment note; nothing held or moved)", MONEY_SAMPLE],
] as const;

describe("each sample reads and lints clean", () => {
  for (const [name, m] of SAMPLES) {
    test(name, () => {
      const read = readManifest(m);
      expect(read.ok ? [] : read.problems).toEqual([]);
      expect(lintManifest(m, { words: fixtureWords(m), inForce: NONE_IN_FORCE })).toEqual([]);
    });
  }
});

describe("what the samples exercise of the format", () => {
  test("a quantity in whole units; a day; two signatures confirmed; a derived state; a setting; set-up steps in order", () => {
    expect(STOCK_SAMPLE.objects.movement!.fields.amount!.type).toBe("quantity");
    expect(UPKEEP_SAMPLE.objects.machine!.fields.dueBy!.type).toBe("day");
    expect(STOCK_SAMPLE.acts["stock.move"]!.signs.length).toBe(2);
    expect(UPKEEP_SAMPLE.views.machines!.rows?.state?.[0]?.is).toBe("due");
    expect(MONEY_SAMPLE.settings?.["payment-note"]?.topic).toBe("connections");
    expect(MONEY_SAMPLE.setup?.["first-statement"]?.after).toBe("payment-note-first");
  });
});
