/**
 * KS-B3: a number is one FEEL can hold.
 *
 * FEEL's number is a decimal128: 34 significant digits. A text of more was rounded to 34 and judged as another number
 * than the one it states, and a text of any length was read whole. So a text names a number only where FEEL holds that
 * number exactly, and it is counted before anything reads it. What is past the bound is no number, and a door answers
 * it as it answers any text that is no number: a machine says yes or not yet, and never more.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { buildPacket, checkPacket, type PacketEntry } from "../src/packet";
import { route } from "../src/route";
import { readRule, ruleRequest, signRule, type ReadRule } from "../src/rule";
import { checkFeel, Decimal, evaluateFeel, fromJson, MOST_NUMBER_CHARACTERS, parseDuration, show, T, type FeelValue } from "../src/feel";
import { cpdRule, PRACTICE_VCT, registerPracticeTypes } from "../src/fixtures";
import { AS_OF, DAY, dateOf, party, T0, trustList, type Party } from "./world";

const NINES = (n: number): string => "9".repeat(n);

/** The longest text a pattern was asked to look at, or the runtime to make a whole number of, while `call` ran. */
function longestAsked(call: () => unknown): number {
  const real = globalThis.BigInt;
  const exec = RegExp.prototype.exec;
  let most = 0;
  const watched = Object.assign((v: string | number | bigint | boolean) => {
    if (typeof v === "string") most = Math.max(most, v.length);
    return real(v);
  }, { asIntN: real.asIntN, asUintN: real.asUintN });
  globalThis.BigInt = watched as unknown as BigIntConstructor;
  RegExp.prototype.exec = function (this: RegExp, s: string) {
    most = Math.max(most, s.length);
    return exec.call(this, s);
  };
  try {
    call();
  } finally {
    globalThis.BigInt = real;
    RegExp.prototype.exec = exec;
  }
  return most;
}

describe("a text that states a number", () => {
  test("of 34 significant digits is that number, and of 35 it is none: nothing is rounded as it is read", () => {
    for (const s of [NINES(34), `-${NINES(34)}`, `${NINES(30)}.9999`, `.${NINES(34)}`, `0.${NINES(34)}`]) {
      const d = Decimal.parse(s)!;
      expect(d.toString()).toBe(s.startsWith(".") ? `0${s}` : s);
      expect(fromJson(s, "number")).toEqual(d);
    }
    for (const s of [NINES(35), `-${NINES(35)}`, `${NINES(31)}.9999`, `0.${NINES(35)}`, `1${"0".repeat(33)}1`]) {
      expect([s, Decimal.parse(s), fromJson(s, "number")]).toEqual([s, null, null]);
    }
  });

  test("counts its digits from the first that is not a zero to the last that is not", () => {
    expect(Decimal.parse(`1${"0".repeat(40)}`)!.toString()).toBe(`1${"0".repeat(40)}`);
    expect(Decimal.parse(`${"0".repeat(20)}${NINES(34)}`)!.toString()).toBe(NINES(34));
    expect(Decimal.parse(`0.${"0".repeat(20)}${NINES(34)}`)!.toString()).toBe(`0.${"0".repeat(20)}${NINES(34)}`);
    expect(Decimal.parse(`2.50${"0".repeat(40)}`)!.toString()).toBe("2.5");
    expect(Decimal.parse("0".repeat(MOST_NUMBER_CHARACTERS))!.isZero()).toBe(true);
  });

  test("is at most 64 characters long, whatever it states", () => {
    expect(MOST_NUMBER_CHARACTERS).toBe(64);
    const long = `1.${"0".repeat(62)}`;
    expect(long.length).toBe(64);
    expect(Decimal.parse(long)!.toString()).toBe("1");
    expect([Decimal.parse(`${long}0`), fromJson(`${long}0`, "number")]).toEqual([null, null]);
  });

  test("past the bound is given to nothing: the length is asked first", () => {
    for (const n of [65, 66, 130]) {
      expect(longestAsked(() => Decimal.parse("1".repeat(n)))).toBe(0);
      expect(longestAsked(() => fromJson("1".repeat(n), "number"))).toBe(0);
      expect(longestAsked(() => parseDuration(`PT${"1".repeat(n)}S`))).toBe(0);
      expect(longestAsked(() => fromJson(`PT${"1".repeat(n)}S`, "days and time duration"))).toBe(0);
    }
    expect(longestAsked(() => Decimal.parse(NINES(34)))).toBe(34);
  });

  test("with an exponent is held to decimal128's own range, and every number JSON can carry reads as it did", () => {
    expect(Decimal.parse("1e6144")!.exponent).toBe(6144);
    expect(Decimal.parse("9.5e6144")!.exponent).toBe(6143);
    expect(Decimal.parse("1e-6176")!.exponent).toBe(-6176);
    for (const s of ["1e6145", "10e6144", "1e-6177", "1e999999", "1e-999999"]) expect([s, Decimal.parse(s)]).toEqual([s, null]);
    expect(Decimal.parse("0e999999")!.isZero()).toBe(true);
    for (const n of [0, -0, 0.1, 1e21, 12.5, Number.MAX_VALUE, Number.MIN_VALUE, Number.MAX_SAFE_INTEGER, -1.7976931348623157e308]) {
      expect(fromJson(n, "number")).not.toBeNull();
      expect((fromJson(n, "number") as Decimal).toNumber()).toBe(n === 0 ? 0 : n);
    }
  });
});

describe("a duration", () => {
  test("holds numbers of at most 34 significant digits, in a text of at most 64 characters", () => {
    expect(show(parseDuration(`PT${NINES(34)}S`) as FeelValue)).toContain("P");
    expect(parseDuration(`P${NINES(34)}D`)).not.toBeNull();
    for (const s of [`PT${NINES(35)}S`, `P${NINES(35)}D`, `PT${NINES(35)}H`, `PT${NINES(35)}M`, `PT1${"0".repeat(33)}1S`]) expect([s, parseDuration(s)]).toEqual([s, null]);
    const long = `PT${"0".repeat(60)}1S`;
    expect(long.length).toBe(64);
    expect(parseDuration(long)).toEqual(parseDuration("PT1S"));
    expect(parseDuration(`PT0${"0".repeat(60)}1S`)).toBeNull();
    // What a rule or a claim writes reads as it did.
    for (const s of ["P1M", "P24M", "-P1Y6M", "P1D", "-P999999999DT23H59M59.999999999S", "PT0S"]) expect(parseDuration(s)).not.toBeNull();
  });
});

describe("a rule's own number", () => {
  test("that FEEL cannot hold is said to its author when the rule is read, and is never rounded", () => {
    expect(show(evaluateFeel(`x + ${NINES(33)}`, { x: Decimal.ONE }).value)).toBe(`1${"0".repeat(33)}`);
    for (const bad of [NINES(35), `0.${"0".repeat(63)}1`]) {
      const c = checkFeel(`x > ${bad}`, { x: T.number });
      expect(c.ok).toBe(false);
      expect(c.problems[0]!.message).toContain("34 significant digits");
    }
  });
});

describe("a door's answer", () => {
  let body: Party;
  let provider: Party;
  let rule: ReadRule;
  let list: Awaited<ReturnType<typeof trustList>>;
  beforeAll(async () => {
    registerPracticeTypes();
    const publisher = await party();
    [body, provider] = await Promise.all([party(), party()]);
    list = await trustList(publisher, "providers", [{ did: provider.did, label: "A practice CPD provider", dsts: [PRACTICE_VCT.cpdRecord] }]);
    rule = await readRule(await signRule(cpdRule({ body: body.did, providerList: `${publisher.did}#providers` }), body));
  });

  /** What a member of a body is answered whose provider states these hours. */
  async function answered(hours: unknown) {
    const key = await party();
    const iat = T0 - 40 * DAY - ((T0 - 40 * DAY) % DAY);
    const held = await issueSdJwt({
      header: { kid: provider.did },
      claims: { iss: provider.did, iat, exp: T0 + 365 * DAY, vct: PRACTICE_VCT.cpdRecord, cnf: { jwk: jwkOf(key.publicKey) }, practice: true },
      sdProperties: { recordId: "cpd-long", hours, structured: true, completedOn: dateOf(T0 - 10 * DAY) },
      signer: provider,
    });
    const entries: PacketEntry[] = [
      { kind: "sd-jwt", queryId: "cycle-hours", held, signer: key },
      { kind: "own-word", queryId: "declaration_word", fields: { declared: true }, signer: await party() },
    ];
    const request = ruleRequest(rule, { nonce: "door-nonce-0123456789", responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({ rule, request, entries, iatUnix: T0 });
    const check = await checkPacket({ rule, request, vp_token: packet.vp_token, ctx: { trustLists: [list] }, asOf: AS_OF });
    const { route: said, rows, missing, reasons } = await route(rule, check, { asOf: AS_OF });
    return { route: said, reasons, missing, rows: rows.map((r) => ({ criterion: r.criterion, met: r.met })) };
  }

  test("to a number past the bound is what it is to a text that is no number, and never a refusal", async () => {
    const none = await answered("abc");
    expect(none.route).toBe("not-yet");
    for (const hours of [NINES(35), "1".repeat(65), `120.${"0".repeat(61)}`]) expect(await answered(hours)).toEqual(none);
    // One that FEEL holds counts, as text or as a number.
    for (const hours of ["120", 120, `120.${"0".repeat(60)}`]) expect((await answered(hours)).route).toBe("automatic-yes");
  });
});
