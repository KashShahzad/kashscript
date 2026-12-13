/**
 * TM-29 (ADR-0042): the `kash.rule@1.5.0` fixture against its committed vector —
 * the shape a consumer outside this implementation would read, byte for byte,
 * as `address.test.ts` holds the 1.0.0 vectors (KS-Q1's precedent).
 */

import { describe, expect, test } from "bun:test";
import { validate } from "@kashscript/lexicons/schema";
import { KASH_RULE_1_4_BODY_SCHEMA, KASH_RULE_1_5_BODY_SCHEMA } from "@kashscript/lexicons/extensions/door";
import { bookingReviewAboutRule } from "../src/fixtures";
import { readRule, ruleHash, signRule, validateRule, type RuleBody } from "../src/rule";
import { party } from "./world";
import about150 from "./vectors/booking-review-about-rule-1.5.0.json";

/** The DID the vector was written with — KS-Q1's fixed fixture DID (ae3ccd7). */
const A = "did:kash:21UhTqUdjZYWvw3jPz5emqdYskRqdQBLofo3MupZN3Jt";

describe("the 1.5.0 booking review vector (TM-29)", () => {
  test("the fixture is the vector exactly, with the same hash", async () => {
    const body = bookingReviewAboutRule({ author: A });
    expect(body).toEqual(about150 as RuleBody);
    expect(await ruleHash(body)).toBe(await ruleHash(about150 as RuleBody));
  });

  test("the vector validates clean, and only 1.5.0 reads it", () => {
    const v = validateRule(about150);
    expect(v.refusals).toEqual([]);
    expect(v.ok).toBe(true);
    expect(validate(KASH_RULE_1_5_BODY_SCHEMA, about150).ok).toBe(true);
    // An older reader refuses the whole rule (§4.3): closed shapes, so about is never silently dropped.
    expect(validate(KASH_RULE_1_4_BODY_SCHEMA, about150).ok).toBe(false);
  });

  test("it signs and reads back with about intact", async () => {
    const author = await party();
    const rule = await readRule(await signRule(bookingReviewAboutRule({ author: author.did }), author));
    expect(rule.body.about).toEqual({ kind: "listing", criterion: "delivered", path: ["meta", "listing"] });
  });
});
