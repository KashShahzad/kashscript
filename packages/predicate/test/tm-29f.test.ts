/**
 * TM-29f — closing the fresh read's findings on TM-29 (`8b26556`), test-first: each test here failed on
 * `8b26556` before its fix (DUEDALE-SESSIONS-2026-11-24, TM-29's status note of 2026-12-10 (checked)).
 * The read's own words for each finding are in RUN-LOG.md's TM-29 entry; the closures are ADR-0042's
 * dated note of 2026-12-10.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { MANDATE_DST, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { decodeJws, issueSdJwt, jwkOf, parseSdJwt, signJws } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT } from "../src/constants";
import { DecisionError, decidePerson, decisionFromRoute, issueDecision, readDecision, validateDecision, type DecisionBody } from "../src/decision";
import { BOOKING_DELIVERED_PROFILE, bookingReviewAboutRule, registerPracticeTypes, WORK_RECORD_TYPE } from "../src/fixtures";
import { buildPacket, checkPacket, type PacketAbout, type PacketCheck, type PacketEntry } from "../src/packet";
import { route } from "../src/route";
import { readRule, ruleRequest, signRule, validateRule, type ReadRule } from "../src/rule";
import type { StatusListReport } from "@kashscript/attest/holder";
import type { TrustListReport } from "@kashscript/attest/holder";
import { AS_OF, DAY, T0, countersigned, iso, party, statusListAt, trustList, type Party } from "./world";

let desk: Party;
let seat: Party;
let hostA: Party;
let hostB: Party;
let guest: Party;
/** TM-29h (finding 4): the hosts this desk recognises, on a list it pinned — hostA, for its work records. */
let knownHosts: TrustListReport;
/** TM-29h (5): the fresh key a copy binds for the door it is shown at — never the guest's key the packet showed. */
let doorKey: Party;
let rule: ReadRule;
let personRule: ReadRule;

let seq = 0;
const nonce = (tag: string): string => `tm29f-nonce-${tag}`.padEnd(20, "0");

/** OA-V1's `booking.delivered/1`, signed by `signer`, countersigned by the guest; `listing` undefined leaves `meta.listing` out. */
async function booking(signer: Party, accepter: Party, listing: string | undefined, at: number = T0 - 3 * DAY): Promise<Record<string, unknown>> {
  const n = (++seq).toString().padStart(4, "0");
  const meta: Record<string, unknown> = {
    profile: BOOKING_DELIVERED_PROFILE,
    reference: `kash-trade:0x${n.repeat(16)}`,
    door: "sabaat",
    window: { start: iso(at - 2 * DAY), end: iso(at) },
  };
  if (listing !== undefined) meta.listing = listing;
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: `01JCPRACT1CE0TM29F0K${n}0`,
    org: "practice-host",
    actor: { class: "organisation", id: signer.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(at),
    meta,
  };
  return (await countersigned(signer, accepter, payload, at)) as unknown as Record<string, unknown>;
}

async function checked(r: ReadRule, entries: readonly PacketEntry[], tag: string, statusLists: readonly StatusListReport[] = []): Promise<PacketCheck> {
  const req = ruleRequest(r, { nonce: nonce(tag), responseUri: "https://desk.practice.invalid/in" });
  const packet = await buildPacket({ rule: r, request: req, entries, iatUnix: T0 });
  return checkPacket({ rule: r, request: req, vp_token: packet.vp_token, ctx: { statusLists, trustLists: [knownHosts] }, asOf: AS_OF });
}

beforeAll(async () => {
  registerPracticeTypes();
  doorKey = await party();
  [desk, seat, hostA, hostB, guest] = await Promise.all([party(), party(), party(), party(), party()]);
  knownHosts = await trustList(desk, "about-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE] }]);
  rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
  personRule = await readRule(
    await signRule(bookingReviewAboutRule({ author: desk.did }, { id: `${desk.did}/rule/booking-review-listing-person`, outcome: { ...bookingReviewAboutRule({ author: desk.did }).outcome, automaticYes: false } }), desk),
  );
});

/* ── (1) a typed about is never signed ─────────────────────────────────────────────────────────────── */

describe("TM-29f (1) · issueDecision and decidePerson sign only an about the packet's derivation gave", () => {
  const listingA = (): string => `${hostA.did}/listing/room-a`;
  const neverBooked = (): string => `${hostB.did}/listing/never-booked`;

  async function resolvedA(): Promise<{ check: PacketCheck; body: DecisionBody }> {
    const check = await checked(rule, [{ kind: "artifact", queryId: "delivered", artifact: await booking(hostA, guest, listingA()), signer: guest }], `one-${++seq}`);
    const body = decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF });
    return { check, body };
  }
  const issue = (body: DecisionBody, packetAbout?: PacketAbout) =>
    issueDecision({ body, rule, issuer: desk, holderPublicKey: doorKey.publicKey, iatUnix: T0, expUnix: T0 + 365 * DAY, forAskingDoor: true, ...(packetAbout !== undefined ? { packetAbout } : {}) });

  test("a typed about, with no derivation beside it, is refused — the read's probe (another host's never-booked listing) is never signed", async () => {
    const { body } = await resolvedA();
    const typed = { ...body, about: { id: neverBooked() } };
    await expect(issue(typed)).rejects.toThrow(DecisionError);
    // The genuine body too: an about is signed only with the derivation it came from.
    await expect(issue(body)).rejects.toThrow(DecisionError);
  });

  test("with the derivation beside it, a typed about is refused and the derived one is signed, visible in the head", async () => {
    const { check, body } = await resolvedA();
    await expect(issue({ ...body, about: { id: neverBooked() } }, check.about)).rejects.toThrow(DecisionError);
    const held = await issue(body, check.about);
    const head = decodeJws(parseSdJwt(held)!.issuerJwt)!.payload.decision as Record<string, unknown>;
    expect(head.about).toEqual({ id: listingA() });
  });

  test("decidePerson takes the packet's derivation, never a typed about", async () => {
    const check = await checked(personRule, [{ kind: "artifact", queryId: "delivered", artifact: await booking(hostA, guest, listingA()), signer: guest }], "person-1");
    const routed = await route(personRule, check, { asOf: AS_OF });
    expect(routed.route).toBe("to-a-person");
    const base = { rule: personRule, outcome: "yes" as const, reasons: ["delivered-and-accepted"], fired: routed.fired, missing: [], reliedOn: routed.reliedOn, seat: { role: "Reviews desk", did: seat.did, signer: seat }, decidedAt: AS_OF };

    // The read's probe: a typed listing the evidence never named.
    await expect(decidePerson({ ...base, about: { id: neverBooked() } } as unknown as Parameters<typeof decidePerson>[0])).rejects.toThrow();
    // A yes needs the derivation, and one that resolved.
    await expect(decidePerson(base)).rejects.toThrow();
    await expect(decidePerson({ ...base, packetAbout: { state: "missing", why: "none" } })).rejects.toThrow();

    const signed = await decidePerson({ ...base, packetAbout: check.about });
    expect(signed.about).toEqual({ id: listingA() });
    expect((await validateDecision(signed, personRule, undefined, { about: check.about })).refusals).toEqual([]);
  });
});

/* ── (2) what the record proves ───────────────────────────────────────────────────────────────────── */

describe("TM-29f (2) · the specs say derivation is a property of a conforming engine, not of the record", () => {
  const spec = (name: string): string => readFileSync(join(import.meta.dir, "..", "..", "..", "specs", name), "utf8");
  test("decision.md and rule.md each say what the record proves, and what it does not", () => {
    for (const name of ["decision.md", "rule.md"]) {
      const text = spec(name);
      expect(text).toContain("a property of a conforming engine, not of the record");
      expect(text).toContain("the deciding organisation signed that this decision is about that record");
    }
  });
});

/* ── (3) readDecision binds the issuer to the rule, and checks the head ──────────────────────────── */

describe("TM-29f (3) · readDecision checks the head's shape and reads ok only bound to the rule it names", () => {
  const listing = (): string => `${hostA.did}/listing/room-a`;
  const head = () => ({ rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash }, about: { id: listing() }, outcome: "yes", automatic: true });
  const mint = (signer: Party, decision: Record<string, unknown>) =>
    issueSdJwt({ header: { kid: signer.did }, claims: { iss: signer.did, iat: T0 - (T0 % DAY), exp: T0 + 30 * DAY, vct: DECISION_VCT, cnf: { jwk: jwkOf(guest.publicKey) }, decision }, signer });

  test("a stranger's own key carrying the real rule's id and hash and an arbitrary about reads not ok", async () => {
    const stranger = await party();
    const forged = await mint(stranger, { ...head(), about: { id: `${hostB.did}/listing/never-booked` } });
    const read = await readDecision(forged, { nowSec: T0, rule });
    expect(read).not.toBeNull();
    expect(read!.ok).toBe(false);
  });

  test("the deciding organisation's own copy reads ok bound to its rule — and not ok when no rule is bound", async () => {
    const genuine = await mint(desk, head());
    expect((await readDecision(genuine, { nowSec: T0, rule }))!.ok).toBe(true);
    const unbound = (await readDecision(genuine, { nowSec: T0 }))!;
    expect(unbound.ok).toBe(false);
    expect(unbound.notes.join(" ")).toContain("not bound");
    // Another rule of the same author: the head names another rule.
    expect((await readDecision(genuine, { nowSec: T0, rule: personRule }))!.ok).toBe(false);
  });

  test("a head outside the closed shape reads not ok, even from the deciding organisation", async () => {
    for (const bad of [{ ...head(), score: 1 }, { ...head(), outcome: "maybe" }, { ...head(), about: { id: `${hostA.did}/person/alice` } }, { rule: head().rule, outcome: "yes" }]) {
      expect((await readDecision(await mint(desk, bad), { nowSec: T0, rule }))!.ok).toBe(false);
    }
  });
});

/* ── (4) a receipt signed under a mandate that chains to the publisher ───────────────────────────── */

describe("TM-29f (4) · a receipt a book or seat key signed under the publisher's kash.mandate resolves; one with no listing still reads not yet", () => {
  const listing = (): string => `${hostA.did}/listing/room-a`;
  const RECEIPT_AT = T0 - 3 * DAY;
  const mandateOf = (principal: Party, delegate: Party, over: Partial<MandateBody> = {}): MandateBody => ({
    id: `${principal.did}/mandate/front-desk`,
    principal: principal.did,
    delegate: { key: delegate.did, kind: "seat", role: "Front desk" },
    scope: { kinds: ["receipt"] },
    dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: "https://host.practice.invalid/status/mandates" },
    practice: true,
    ...over,
  });
  const signed = (m: MandateBody, by: Party): Promise<DsseEnvelope> => signEnvelope(m, MANDATE_DST, by, { canonical: true });
  // TM-29g (N1): a mandate counts only beside its principal's current list, so hostA's is carried — each case below then fails for what it names.
  const derive = async (signer: Party, mandate: DsseEnvelope | undefined, l: string | null = listing()): Promise<PacketCheck> =>
    checked(
      rule,
      [{ kind: "artifact", queryId: "delivered", artifact: await booking(signer, guest, l ?? undefined, RECEIPT_AT), signer: guest, ...(mandate !== undefined ? { mandate } : {}) } as PacketEntry],
      `mandate-${++seq}`,
      [await statusListAt(hostA, "https://host.practice.invalid/status/mandates")],
    );

  test("a seat's receipt under hostA's mandate to that seat resolves hostA's listing, and the route grants", async () => {
    const frontDesk = await party();
    const check = await derive(frontDesk, await signed(mandateOf(hostA, frontDesk), hostA));
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("automatic-yes");
  });

  test("no mandate, another's mandate, a forged one, another delegate, an ended one or one whose scope misses receipts — none resolves", async () => {
    const frontDesk = await party();
    const other = await party();
    const cases: [string, DsseEnvelope | undefined][] = [
      ["none presented", undefined],
      ["hostB's mandate naming hostA's listing", await signed(mandateOf(hostB, frontDesk), hostB)],
      ["hostA's mandate signed by hostB", await signed(mandateOf(hostA, frontDesk), hostB)],
      ["to another key", await signed(mandateOf(hostA, other), hostA)],
      ["ended before the receipt", await signed(mandateOf(hostA, frontDesk, { dates: { from: iso(T0 - 60 * DAY), until: iso(RECEIPT_AT - DAY) } }), hostA)],
      ["scope: decisions only", await signed(mandateOf(hostA, frontDesk, { scope: { kinds: ["decision"] } }), hostA)],
    ];
    for (const [label, m] of cases) {
      const check = await derive(frontDesk, m);
      expect([label, check.about.state]).toEqual([label, "conflict"]);
      expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
    }
  });

  test("a receipt with no listing still reads not yet — the guest's other way is d93's second route, built at OE-6", async () => {
    const frontDesk = await party();
    const check = await derive(frontDesk, await signed(mandateOf(hostA, frontDesk), hostA), null);
    expect(check.about.state).toBe("missing");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });
});

/* ── (8) own-word about on a person-side door ──────────────────────────────────────────────────────── */

describe("TM-29f (8) · an own-word about is refused in ABOUT_INVALID unless its criterion is about an organisation or a place", () => {
  /** Choice 1's shape (the host's own word naming its listing), with the criterion's subject set or left out. */
  const ownWordRule = (subject: string | undefined): Record<string, unknown> => ({
    id: `${desk.did}/rule/host-stay-listing`,
    version: 1,
    author: desk.did,
    title: "Admit a stay listing",
    purpose: "A host states what the place offers and names the listing this decision covers, so a person at the desk reads each new listing.",
    visibility: "public",
    dates: bookingReviewAboutRule({ author: desk.did }).dates,
    decider: { role: "Listing desk" },
    outcome: { grants: "The listing is admitted to the place directory.", binds: false, sensitive: false, automaticYes: false },
    reasons: [
      { code: "admitted", outcome: "yes", text: "The host's statement and listing were read and admitted." },
      { code: "missing-details", outcome: "not-yet", text: "The listing statement is missing." },
      { code: "declined", outcome: "no", text: "The listing desk explains why this listing was not admitted." },
    ],
    contest: { windowDays: 30, answerDays: 14, how: "Reply to the decision receipt, or write to the listing desk." },
    anotherWay: "Send the listing details on paper to the listing desk for a person to read.",
    criteria: [
      {
        id: "what-it-is",
        ...(subject !== undefined ? { subject } : {}),
        label: "What the place is and which listing it is",
        purpose: "The host states in plain words what the place offers and names the listing this decision covers.",
        answer: { by: "own-word", statement: "I describe the place I offer and name the listing it belongs to.", fields: { listing: "string", places: "string" } },
      },
    ],
    about: { kind: "listing", criterion: "what-it-is", path: ["word", "fields", "listing"] },
    practice: true,
  });
  const codes = (b: Record<string, unknown>): readonly string[] => validateRule(b).refusals.map((r) => r.code);

  test("a person's own word (no subject, person, or product) is a free-text channel in the visible head — refused", () => {
    for (const s of [undefined, "person", "product"]) expect([s, codes(ownWordRule(s))]).toEqual([s, ["ABOUT_INVALID"]]);
  });

  test("the host's own word naming its listing (the adopted Choice 1, subject organisation or place) stays valid", () => {
    for (const s of ["organisation", "place"]) expect([s, codes(ownWordRule(s))]).toEqual([s, []]);
  });
});

/* ── (9) a nested _sd inside the decision head ─────────────────────────────────────────────────────── */

describe("TM-29f (9) · a disclosure nested inside the decision head is refused", () => {
  const b64u = (s: string): string => Buffer.from(s, "utf8").toString("base64url");
  const digest = (d: string): string => createHash("sha256").update(d, "ascii").digest("base64url");

  /** A non-conforming issuer's copy: one head key made a disclosure inside the `decision` object, so a holder could strip it. */
  async function nested(name: "about" | "outcome", value: unknown): Promise<string> {
    const disclosure = b64u(JSON.stringify(["c2FsdC10bTI5Zi1uZXN0ZWQ", name, value]));
    const head: Record<string, unknown> = { rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash }, about: { id: `${hostA.did}/listing/room-a` }, outcome: "yes", automatic: true };
    delete head[name];
    head._sd = [digest(disclosure)];
    const jwt = await signJws(
      { kid: desk.did, typ: "dc+sd-jwt" },
      { iss: desk.did, iat: T0 - (T0 % DAY), exp: T0 + 30 * DAY, vct: DECISION_VCT, cnf: { jwk: jwkOf(guest.publicKey) }, decision: head, _sd_alg: "sha-256" },
      desk,
    );
    return `${jwt}~${disclosure}~`;
  }

  test("about or outcome hidden behind a nested _sd reads not ok, disclosed or not", async () => {
    for (const [name, value] of [["about", { id: `${hostA.did}/listing/room-a` }], ["outcome", "yes"]] as const) {
      const held = await nested(name, value);
      const read = await readDecision(held, { nowSec: T0, rule });
      expect([name, read?.ok]).toEqual([name, false]);
      expect(read!.notes.join(" ")).toContain("inside the visible head");
      // Withheld by the holder: the head still carries the issuer's nested _sd, outside the closed shape.
      const withheld = await readDecision(`${held.split("~")[0]}~`, { nowSec: T0, rule });
      expect([name, withheld?.ok]).toEqual([name, false]);
      expect(withheld!.notes.join(" ")).toContain("inside it");
    }
  });
});

/* ── (10) exp floored to the day ──────────────────────────────────────────────────────────────────── */

describe("TM-29f (10) · a copy's exp is floored to the day, as its iat is", () => {
  test("exp = issue time + N leaks no second of issue; a copy that would not outlive its own day is refused", async () => {
    const check = await checked(rule, [{ kind: "artifact", queryId: "delivered", artifact: await booking(hostA, guest, `${hostA.did}/listing/room-a`), signer: guest }], "exp-1");
    const body = decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF });
    const at = T0 + 12_345; // a desk's exact second of issue
    const issue = (expUnix: number) => issueDecision({ body, rule, issuer: desk, holderPublicKey: doorKey.publicKey, iatUnix: at, expUnix, packetAbout: check.about });
    const p = decodeJws(parseSdJwt(await issue(at + 365 * DAY))!.issuerJwt)!.payload;
    expect((p.iat as number) % DAY).toBe(0);
    expect((p.exp as number) % DAY).toBe(0);
    expect(p.exp).toBe(at + 365 * DAY - ((at + 365 * DAY) % DAY));
    await expect(issue(at + 60)).rejects.toThrow(DecisionError);
  });
});
