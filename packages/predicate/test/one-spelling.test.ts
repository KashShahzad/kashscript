/**
 * KS-A1e, step 1 (ADR-0050's note *KS-A1e, the plan* of 2026-12-24): one token, one id, where predicate reads a
 * stranger's token itself. attest's own readers are held by `packages/attest/test/one-spelling.test.ts`; here are a
 * door's signed request, the binding of a record sent to a door, a seat's signature on a decision, and what a desk
 * makes of one receipt sent in several spellings.
 *
 * Every part is signed as it is written, so what is refused is its spelling and never a signature that does not check.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { canonicalize, toDidKey } from "@kashscript/identity-core";
import { ATTESTATION_VCT, copyClaimsOfCountersigned } from "@kashscript/attest/attestation";
import { bytesToBase64Url, signRaw } from "@kashscript/attest/ed25519";
import { decodeJws, issueSdJwt, signJws, type DecodedJws } from "@kashscript/attest/sd-jwt";
import { answersFor, asIs, everywhere, inEveryWay, jwsAsWritten, others, partOf, PARTS, type Part } from "../../attest/test/helpers/spellings";
import { decidePerson, SEAT_JWS_TYP, validateDecision, type DecisionBody } from "../src/decision";
import { BOOKING_DELIVERED_PROFILE, bookingReviewAboutRule, bookingReviewRule, incomeRule, registerPracticeTypes } from "../src/fixtures";
import { buildPacket, checkPacket } from "../src/packet";
import { DID_CLIENT_PREFIX, openRuleRequest, readRule, REQUEST_OBJECT_TYP, ruleRequest, RuleError, signRule, signRuleRequest, type ReadRule } from "../src/rule";
import { AS_OF, bookingDelivered, DAY, party, T0, type Party } from "./world";

const NONCE = "ks-a1e-nonce-0000001";
const RESPONSE = "https://desk.practice.invalid/in";
const enc = new TextEncoder();
const digestOf = async (s: string): Promise<string> => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));

let host: Party;
let guest: Party;
let desk: Party;
let seat: Party;
beforeAll(async () => {
  registerPracticeTypes();
  [host, guest, desk, seat] = await Promise.all([party(), party(), party(), party()]);
});

/** The one refusal an answer carries, or what it gave. */
async function refusalOf(ask: () => Promise<unknown>): Promise<string> {
  try {
    await ask();
    return "read";
  } catch (err) {
    if (err instanceof RuleError) return `${err.code}, ${/not a compact JWS/.test(err.message) ? "not a compact JWS" : err.message}`;
    throw err;
  }
}

describe("a token in another spelling than RFC 7515's is not read, though its signature holds over it", () => {
  test("a door's signed request: RULE_REQUEST, before anything in it is read", async () => {
    const rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
    const { claims } = await signRuleRequest(rule, { nonce: NONCE, responseUri: RESPONSE, state: "s-0", iatUnix: T0 }, desk);
    const did = toDidKey(desk.did);
    const request = async (part: Part | null = null, how = asIs) => ({
      client_id: `${DID_CLIENT_PREFIX}${did}`,
      request: await jwsAsWritten({ alg: "EdDSA", typ: REQUEST_OBJECT_TYP, kid: `${did}#${did.slice("did:key:".length)}` }, (n) => ({ ...claims, state: `s-${n}` }), desk, part, how),
    });
    const reading = (input: unknown): Promise<string> => refusalOf(() => openRuleRequest(input, T0));
    expect(await reading(await request())).toBe("read");
    expect(await answersFor(PARTS, async (part, how) => reading(await request(part, how)))).toEqual(everywhere(PARTS, "RULE_REQUEST, not a compact JWS"));
  });

  test("the binding of a record sent to a door: a problem that says it does not read, and the record does not count", async () => {
    const rule = await readRule(await signRule(bookingReviewRule({ author: desk.did }), desk));
    const request = ruleRequest(rule, { nonce: NONCE, responseUri: RESPONSE });
    const artifact = (await bookingDelivered(host, guest, { start: T0 - 5 * DAY, end: T0 - 2 * DAY })) as unknown as Record<string, unknown>;
    const packet = await buildPacket({ rule, request, entries: [{ kind: "artifact", queryId: "delivered", artifact, signer: guest }], iatUnix: T0 });
    const own = decodeJws((packet.vp_token as unknown as Record<string, { kb: string }[]>).delivered![0]!.kb) as DecodedJws;
    const answer = async (part: Part | null = null, how = asIs): Promise<string> => {
      const kb = await jwsAsWritten(own.header, (n) => ({ ...own.payload, n }), guest, part, how);
      const c = await checkPacket({ rule, request, vp_token: { delivered: [{ artifact, kb }] }, ctx: {}, asOf: AS_OF });
      return `${c.byCriterion.delivered!.receipts.length} counted${c.problems.map((p) => `; ${p.why}`).join("")}`;
    };
    expect(await answer()).toBe("1 counted");
    expect(await answersFor(PARTS, answer)).toEqual(everywhere(PARTS, "0 counted; its binding does not read"));
  });

  test("a seat's signature on a decision: the decision's shape refuses all but spare bits, and those are SEAT_SIGNATURE", async () => {
    const income = await readRule(await signRule(incomeRule({ lender: host.did, predicateIssuer: guest.did }), host));
    const seated = { role: "Credit officer", did: seat.did, signer: seat };
    const decided = await decidePerson({ rule: income, outcome: "yes", reasons: ["income-shown"], fired: income.body.criteria.map((c) => c.id), missing: [], reliedOn: [], seat: seated, decidedAt: AS_OF });
    // What a seat signs: the body without the signature, in JCS (`specs/decision.md`).
    const payload = bytesToBase64Url(enc.encode(canonicalize({ ...decided, decidedBy: { kind: "person", role: seated.role, seat: seated.did } })));
    const signature = async (part: "header" | "signature" | null = null, how = asIs): Promise<string> => {
      for (let n = 0; ; n++) {
        const one = partOf({ alg: "EdDSA", typ: SEAT_JWS_TYP, kid: seat.did, n });
        const header = part === "header" ? how(one) : one;
        const sig = bytesToBase64Url(await signRaw(enc.encode(`${header}.${payload}`), seat.privateKey, seat.publicKey));
        if (inEveryWay(sig)) return `${header}..${part === "signature" ? how(sig) : sig}`;
      }
    };
    const judged = async (text: string): Promise<string> => {
      const body = { ...decided, decidedBy: { ...decided.decidedBy, signature: text } } as DecisionBody;
      return (await validateDecision(body, income)).refusals.map((r) => r.code).join(", ") || "read";
    };
    expect(await judged(await signature())).toBe("read");
    const parts = ["header", "signature"] as const;
    const inAPart = { ...everywhere(["one"], "SHAPE").one, "its spare bits set": "SEAT_SIGNATURE" };
    expect(await answersFor(parts, async (part, how) => judged(await signature(part, how)))).toEqual({ header: inAPart, signature: inAPart });
    for (const after of [".", ".x", "..", ".AAAA"]) expect({ after, judged: await judged(`${await signature()}${after}`) }).toEqual({ after, judged: "SHAPE" });
  });
});

describe("a desk", () => {
  test("shown one receipt in six spellings counts one receipt, and says of the others that they do not read", async () => {
    const base = bookingReviewRule({ author: desk.did });
    const rule: ReadRule = await readRule(
      await signRule(
        {
          ...base,
          id: `${desk.did}/rule/delivered-bookings`,
          parameters: {},
          criteria: [
            {
              ...base.criteria[0]!,
              answer: {
                by: "receipts",
                query: [
                  {
                    id: "delivered",
                    format: "dc+sd-jwt",
                    multiple: true,
                    meta: { vct_values: [ATTESTATION_VCT] },
                    claims: [
                      { id: "kind", path: ["attestation", "kind"], values: ["receipt"] },
                      { id: "outcome", path: ["attestation", "outcome"], values: ["accepted"] },
                      { id: "profile", path: ["attestation", "profile"], values: [BOOKING_DELIVERED_PROFILE] },
                      { id: "record", path: ["record"] },
                    ],
                  },
                ],
              },
              condition: { feel: "count(receipts) >= 2", types: {} },
            },
          ],
        } as unknown as Parameters<typeof signRule>[0],
        desk,
      ),
    );
    const request = ruleRequest(rule, { nonce: NONCE, responseUri: RESPONSE });
    const booking = await bookingDelivered(host, guest, { start: T0 - 5 * DAY, end: T0 - 2 * DAY });
    const holder = await party();
    const { claims, sdProperties, decoys } = await copyClaimsOfCountersigned(booking, { issuer: host.did, holderKey: holder.publicKey, iatUnix: T0 - DAY, grade: 1 });
    let held = "";
    do held = await issueSdJwt({ header: { kid: host.did }, claims, sdProperties, decoys, signer: host });
    while (!inEveryWay(held.split("~")[0]!.split(".")[2]!));
    const [issuerJwt, ...disclosures] = held.split("~");
    const [h, p, s] = issuerJwt!.split(".");
    const presented = async (jwt: string): Promise<string> => {
      const token = [jwt, ...disclosures].join("~");
      return token + (await signJws({ typ: "kb+jwt" }, { iat: T0, aud: request.client_id, nonce: NONCE, sd_hash: await digestOf(token) }, holder));
    };
    const spelt = await Promise.all([issuerJwt!, ...others(s!).map(([, signature]) => `${h}.${p}.${signature}`)].map(presented));
    const c = await checkPacket({ rule, request, vp_token: { delivered: spelt }, ctx: {}, asOf: AS_OF });
    const other = { queryId: "delivered", why: "not a receipt this version reads" };
    expect({ sent: spelt.length, counted: c.byCriterion.delivered!.receipts.length, problems: c.problems }).toEqual({ sent: 6, counted: 1, problems: [other, other, other, other, other] });
  });
});
