/**
 * TM-29g — closing the fresh read of TM-29f (`c6f1dc6`..`d47d245`), test-first: each test here failed on `d47d245`
 * before its fix, unless it says it is a guard that already held (DUEDALE-SESSIONS-2026-11-24, TM-29's status note of
 * 2026-12-10 (TM-29f checked)). The closures are ADR-0042's dated note of 2026-12-12.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { MANDATE_DST, MANDATE_SCOPE_SCHEMA, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { bytesToBase64 } from "@kashscript/attest/ed25519";
import type { StatusListReport, TrustListReport } from "@kashscript/attest/holder";
import { checkpointHash, InMemoryLogStore, newLogSalt, openTrustLog, saltedRecordHash } from "@kashscript/attest/log";
import { fakeTimeStampResp } from "../../attest/test/witness/fake-tsa";
import { BOOKING_DELIVERED_PROFILE, bookingReviewAboutRule, PRACTICE_VCT, registerPracticeTypes, WORK_RECORD_TYPE } from "../src/fixtures";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { DecisionError, decidePerson, decisionFromRoute, issueDecision } from "../src/decision";
import { buildPacket, checkPacket, type PacketAbout, type PacketCheck, type PacketEntry, type RecordWitness } from "../src/packet";
import { route } from "../src/route";
import { readRule, ruleRequest, signRule, type ReadRule } from "../src/rule";
import { OWN_WORD_VCT } from "../src/constants";
import { AS_OF, DAY, T0, countersigned, iso, party, statusListAt, trustList, type Party } from "./world";

let hostA: Party;
let hostB: Party;
let guest: Party;
/** TM-29h (finding 4): the hosts this desk recognises, on a list it pinned — hostA, for its work records. */
let knownHosts: TrustListReport;
/** TM-29h (5): the fresh key a copy binds for the door it is shown at — never the guest's key the packet showed. */
let doorKey: Party;
let rule: ReadRule;
let personRule: ReadRule;
let desk: Party;
let seat: Party;

let seq = 0;
const nonce = (tag: string): string => `tm29g-nonce-${tag}`.padEnd(20, "0");
const MANDATE_LIST = "https://host.practice.invalid/status/mandates";
const RECEIPT_AT = T0 - 3 * DAY;
const listing = (): string => `${hostA.did}/listing/room-a`;

/** OA-V1's `booking.delivered/1`, signed by `signer` (a seat of hostA's, here), countersigned by the guest, naming hostA's listing. */
async function booking(signer: Party, at: number): Promise<Record<string, unknown>> {
  const n = (++seq).toString().padStart(4, "0");
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: `01JCPRACT1CE0TM29G0K${n}0`,
    org: "practice-host",
    actor: { class: "organisation", id: signer.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(at),
    meta: { profile: BOOKING_DELIVERED_PROFILE, reference: `kash-trade:0x${n.repeat(16)}`, door: "sabaat", window: { start: iso(at - 2 * DAY), end: iso(at) }, listing: listing() },
  };
  return (await countersigned(signer, guest, payload, at)) as unknown as Record<string, unknown>;
}

const mandateOf = (delegate: Party, over: Partial<MandateBody> = {}): MandateBody => ({
  id: `${hostA.did}/mandate/front-desk`,
  principal: hostA.did,
  delegate: { key: delegate.did, kind: "seat", role: "Front desk" },
  scope: { kinds: ["receipt"] },
  dates: { from: iso(T0 - 60 * DAY), until: iso(T0 + 300 * DAY) },
  credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "3", statusListCredential: MANDATE_LIST },
  practice: true,
  ...over,
});
const signed = (m: MandateBody, by: Party = hostA): Promise<DsseEnvelope> => signEnvelope(m, MANDATE_DST, by, { canonical: true });

/** The principal's revocation list for its mandates, as the desk carries it: signed by `issuer`, issued `issuedAt`, with `revoked` set. */
const mandateList = (issuer: Party, opts: { readonly revoked?: readonly number[]; readonly issuedAt?: number } = {}): Promise<StatusListReport> => statusListAt(issuer, MANDATE_LIST, opts);

/** The desk's check of one seat-signed receipt, presented with the mandate (and a witness) beside it, against the lists the desk carries. */
async function checked(entry: PacketEntry, statusLists: readonly StatusListReport[]): Promise<PacketCheck> {
  const req = ruleRequest(rule, { nonce: nonce(`${++seq}`), responseUri: "https://desk.practice.invalid/in" });
  const packet = await buildPacket({ rule, request: req, entries: [entry], iatUnix: T0 });
  // The desk's RFC 3161 check stands in here as passing: the tokens below are a test double (attest's fake TSA).
  return checkPacket({ rule, request: req, vp_token: packet.vp_token, ctx: { statusLists, trustLists: [knownHosts] }, asOf: AS_OF, witness: { verifyRfc3161Signature: async () => true } });
}
const entryOf = (artifact: Record<string, unknown>, mandate: DsseEnvelope, witness?: RecordWitness): PacketEntry => ({ kind: "artifact", queryId: "delivered", artifact, signer: guest, mandate, ...(witness !== undefined ? { witness } : {}) });
const whys = (c: PacketCheck): string => c.problems.map((p) => p.why).join(" | ");

/**
 * A trust-log witness for a record (specs/trust-log.md §5): one `attestation` entry by its salted hash, the head that
 * holds it, and an RFC 3161 token over that head at `witnessedAt` — the inclusion proof and the salt, as the issuer
 * hands them to the holder. `contentId` is the record's, as the desk reads it.
 */
async function witnessOf(contentId: string, witnessedAt: number, opts: { readonly saltFor?: string } = {}): Promise<RecordWitness> {
  const logKey = await party();
  const log = await openTrustLog({ logId: `${logKey.did}/log/practice`, store: new InMemoryLogStore(), signer: logKey, maxBatchDelaySec: DAY });
  const salt = newLogSalt();
  await log.append({ v: 1, kind: "attestation", issuer: hostA.did, salted: await saltedRecordHash(salt, opts.saltFor ?? contentId), claimedAtUnix: witnessedAt - 600 });
  const head = await log.checkpoint(witnessedAt - 60);
  const proofBase64 = bytesToBase64(fakeTimeStampResp({ digestHex: await checkpointHash(head), genTimeUnix: witnessedAt }));
  return { inclusion: await log.inclusionProof(0, 1, [{ kind: "rfc3161", proofBase64 }]), salt };
}

beforeAll(async () => {
  registerPracticeTypes();
  doorKey = await party();
  [desk, seat, hostA, hostB, guest] = await Promise.all([party(), party(), party(), party(), party()]);
  knownHosts = await trustList(desk, "about-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE] }]);
  rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
  const base = bookingReviewAboutRule({ author: desk.did });
  personRule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }, { id: `${desk.did}/rule/booking-review-listing-person`, outcome: { ...base.outcome, automaticYes: false } }), desk));
});

/* ── (N1) a mandate counts in force at the desk's time, its record's time a witness's where one is carried, its status read ── */

describe("TM-29g (N1) · a mandate counts only in force at the desk's own time, with the record's time inside its dates, and a current list of its principal's read", () => {
  test("guard: a seat's receipt under hostA's mandate in force, with hostA's current list carried and the bit clear, resolves and grants", async () => {
    const seat = await party();
    const check = await checked(entryOf(await booking(seat, RECEIPT_AT), await signed(mandateOf(seat))), [await mandateList(hostA)]);
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("automatic-yes");
  });

  test("the read's reproduction: a mandate that ended ten days before the desk's time, used with a receipt dated inside it, does not resolve", async () => {
    const seat = await party();
    const ended = mandateOf(seat, { dates: { from: iso(T0 - 60 * DAY), until: iso(T0 - 10 * DAY) } });
    const check = await checked(entryOf(await booking(seat, T0 - 20 * DAY), await signed(ended)), [await mandateList(hostA)]);
    expect(check.about.state).toBe("conflict");
    expect(whys(check)).toContain("not in force at this desk's time");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("no current list of the principal's for the mandate — none carried, another's at its address, a stale one, a revoked bit — never resolves", async () => {
    const seat = await party();
    const cases: [string, StatusListReport[], string][] = [
      ["no list carried", [], "no current status list"],
      ["hostB's list at hostA's address", [await mandateList(hostB)], "no current status list"],
      ["hostA's list, past its cache time", [await mandateList(hostA, { issuedAt: T0 - 3 * DAY })], "past its cache time"],
      ["hostA's list, the mandate's bit set", [await mandateList(hostA, { revoked: [3] })], "revoked"],
    ];
    for (const [label, lists, why] of cases) {
      const check = await checked(entryOf(await booking(seat, RECEIPT_AT), await signed(mandateOf(seat))), lists);
      expect([label, check.about.state]).toEqual([label, "conflict"]);
      expect([label, whys(check).includes(why)]).toEqual([label, true]);
      expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
    }
  });

  test("a witness carried beside the record decides its time: witnessed before the mandate began, it does not resolve, whatever the record states", async () => {
    const seat = await party();
    const late = mandateOf(seat, { dates: { from: iso(T0 - 5 * DAY), until: iso(T0 + 300 * DAY) } });
    const artifact = await booking(seat, RECEIPT_AT); // states T0 - 3 days, inside the mandate's dates
    const bare = await checked(entryOf(artifact, await signed(late)), [await mandateList(hostA)]);
    expect(bare.about.state).toBe("resolved"); // the stated time alone passes
    const contentId = bare.byCriterion.delivered!.receipts[0]!.view.contentId;
    const check = await checked(entryOf(artifact, await signed(late), await witnessOf(contentId, T0 - 30 * DAY)), [await mandateList(hostA)]);
    expect(check.about.state).toBe("conflict");
    expect(whys(check)).toContain("its witness's time is outside the mandate's dates");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("a witness inside the mandate's dates resolves; one of another record, or one that does not check, never does", async () => {
    const seat = await party();
    const artifact = await booking(seat, RECEIPT_AT);
    const m = await signed(mandateOf(seat));
    const lists = [await mandateList(hostA)];
    const contentId = (await checked(entryOf(artifact, m), lists)).byCriterion.delivered!.receipts[0]!.view.contentId;

    const inside = await checked(entryOf(artifact, m, await witnessOf(contentId, T0 - 2 * DAY)), lists);
    expect(inside.about).toEqual({ state: "resolved", about: { id: listing() } });

    const another = await checked(entryOf(artifact, m, await witnessOf(contentId, T0 - 2 * DAY, { saltFor: "a".repeat(64) })), lists);
    expect(another.about.state).toBe("conflict");
    expect(whys(another)).toContain("of another record");

    const w = await witnessOf(contentId, T0 - 2 * DAY);
    const broken = await checked(entryOf(artifact, m, { ...w, inclusion: { ...w.inclusion, leafIndex: 5 } }), lists);
    expect(broken.about.state).toBe("conflict");
    expect(whys(broken)).toContain("does not check");
  });
});

/* ── (N2) every field of the mandate's scope is honoured, failing closed ─────────────────────────────────────────── */

describe("TM-29g (N2) · every bound a mandate's scope names is read against the record, and one that is not met keeps it from counting", () => {
  /** A scope for each field of kash.mandate's scope that the seat's booking receipt does not meet. */
  const missing: Readonly<Record<string, MandateBody["scope"]>> = {
    kinds: { kinds: ["finding"] },
    outcomes: { kinds: ["receipt"], outcomes: ["finding"] }, // the read's reproduction: a mandate limited to findings
    dsts: { kinds: ["receipt"], dsts: ["application/vnd.practice.other+json"] },
    profiles: { kinds: ["receipt"], profiles: ["practice.other/1"] },
    references: { kinds: ["receipt"], references: [{ kind: "agreement", sha256: "a".repeat(64) }] },
  };

  test("the table names every field kash.mandate's scope has — a field added to the format fails here until the check reads it", () => {
    expect(Object.keys(missing).sort()).toEqual(Object.keys(MANDATE_SCOPE_SCHEMA.properties).sort());
  });

  test("a scope that does not cover the record, field by field, never resolves; one whose outcomes cover the receipt's does", async () => {
    const seat = await party();
    const lists = [await mandateList(hostA)];
    for (const [field, scope] of Object.entries(missing)) {
      const check = await checked(entryOf(await booking(seat, RECEIPT_AT), await signed(mandateOf(seat, { scope }))), lists);
      expect([field, check.about.state]).toEqual([field, "conflict"]);
      expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
    }
    const accepted = await checked(entryOf(await booking(seat, RECEIPT_AT), await signed(mandateOf(seat, { scope: { kinds: ["receipt"], outcomes: ["accepted"] } }))), lists);
    expect(accepted.about).toEqual({ state: "resolved", about: { id: listing() } });
  });
});

/* ── (1) only checkPacket's own derivation is signed ──────────────────────────────────────────────────────────── */

describe("TM-29g (1) · issueDecision and decidePerson sign only a derivation checkPacket made, and it cannot be changed after", () => {
  /** hostA's own booking receipt naming its own listing: no mandate needed, so the derivation resolves. */
  async function hostChecked(r: ReadRule): Promise<PacketCheck> {
    const req = ruleRequest(r, { nonce: nonce(`own-${++seq}`), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({ rule: r, request: req, entries: [{ kind: "artifact", queryId: "delivered", artifact: await booking(hostA, RECEIPT_AT), signer: guest }], iatUnix: T0 });
    return checkPacket({ rule: r, request: req, vp_token: packet.vp_token, ctx: { trustLists: [knownHosts] }, asOf: AS_OF });
  }
  /** The same fields, made by hand: a plain object any caller can build (the read's partial finding on (1)). */
  const copyOf = (pa: PacketAbout): PacketAbout => JSON.parse(JSON.stringify(pa)) as PacketAbout;

  test("issueDecision refuses a derivation that is a copy of the genuine one, field for field — and signs with the genuine one", async () => {
    const check = await hostChecked(rule);
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    const body = decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF });
    const issue = (packetAbout: PacketAbout) => issueDecision({ body, rule, issuer: desk, holderPublicKey: doorKey.publicKey, iatUnix: T0, expUnix: T0 + 365 * DAY, packetAbout });
    await expect(issue(copyOf(check.about))).rejects.toThrow(DecisionError);
    await expect(issue({ state: "resolved", about: { id: listing() } })).rejects.toThrow(DecisionError);
    expect(typeof (await issue(check.about))).toBe("string");
  });

  test("decidePerson refuses a derivation checkPacket did not make, whatever its state — and copies the record from the genuine one", async () => {
    const check = await hostChecked(personRule);
    const routed = await route(personRule, check, { asOf: AS_OF });
    expect(routed.route).toBe("to-a-person");
    const base = { rule: personRule, fired: routed.fired, missing: [], reliedOn: routed.reliedOn, seat: { role: "Reviews desk", did: seat.did, signer: seat }, decidedAt: AS_OF };
    await expect(decidePerson({ ...base, outcome: "yes", reasons: ["delivered-and-accepted"], packetAbout: copyOf(check.about) })).rejects.toThrow();
    await expect(decidePerson({ ...base, outcome: "not-yet", reasons: ["no-receipt"], missing: ["delivered"], packetAbout: { state: "missing", why: "typed" } })).rejects.toThrow();
    const yes = await decidePerson({ ...base, outcome: "yes", reasons: ["delivered-and-accepted"], packetAbout: check.about });
    expect(yes.about).toEqual({ id: listing() });
  });

  test("the derivation checkPacket made is frozen: its record cannot be swapped for another after the check", async () => {
    const check = await hostChecked(rule);
    const pa = check.about as { state: string; about: { id: string } };
    expect(() => {
      pa.about.id = `${hostB.did}/listing/never-booked`;
    }).toThrow(TypeError);
    expect(() => {
      pa.state = "none";
    }).toThrow(TypeError);
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
  });
});

/* ── (8) an own word names a listing only when the desk recognises its signer ─────────────────────────────────── */

describe("TM-29g (8) · an own word names a listing only when its signer is listed for own words on a pinned trust list the desk carries (the founder's ruling, 2026-12-12)", () => {
  /** Choice 1's shape (the host's own word naming its listing), on a criterion about `subject`; no standing yes. */
  const ownWordRule = (subject: "organisation" | "place"): Record<string, unknown> => ({
    id: `${desk.did}/rule/stay-listing-${subject}`,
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
        subject,
        label: "What the place is and which listing it is",
        purpose: "The host states in plain words what the place offers and names the listing this decision covers.",
        answer: { by: "own-word", statement: "I describe the place I offer and name the listing it belongs to.", fields: { listing: "string", places: "string" } },
      },
    ],
    about: { kind: "listing", criterion: "what-it-is", path: ["word", "fields", "listing"] },
    practice: true,
  });
  const read = async (subject: "organisation" | "place"): Promise<ReadRule> => readRule(await signRule(ownWordRule(subject) as unknown as Parameters<typeof signRule>[0], desk));

  /** `signer`'s own word naming `listingId`, checked by a desk carrying `trustLists`. */
  async function ownWord(r: ReadRule, signer: Party, listingId: string, trustLists: readonly TrustListReport[]): Promise<PacketCheck> {
    const req = ruleRequest(r, { nonce: nonce(`word-${++seq}`), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({ rule: r, request: req, entries: [{ kind: "own-word", queryId: "what-it-is_word", fields: { listing: listingId, places: "A quiet stone guesthouse." }, signer }], iatUnix: T0 });
    return checkPacket({ rule: r, request: req, vp_token: packet.vp_token, ctx: { trustLists }, asOf: AS_OF });
  }
  const hostsList = (dsts: readonly string[] = [OWN_WORD_VCT], opts: { readonly pinned?: boolean } = {}): Promise<TrustListReport> =>
    trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts }], opts);

  test("the read's reproduction: a guest's own word, under a key made for this door, naming a 'listing' of that key's on a criterion about a place, never resolves", async () => {
    const r = await read("place");
    const fresh = await party();
    const check = await ownWord(r, fresh, `${fresh.did}/listing/${"x".repeat(63)}`, [await hostsList()]);
    expect(check.about.state).toBe("conflict");
    expect(whys(check)).toContain("not listed for its own word");
    expect((await route(r, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("the host's own word (Choice 1): listed for own words on a pinned list, it resolves; on an unpinned list, for another tag, or on no list, it does not", async () => {
    const r = await read("organisation");
    const own = `${hostA.did}/listing/room-a`;
    const listed = await ownWord(r, hostA, own, [await hostsList()]);
    expect(listed.about).toEqual({ state: "resolved", about: { id: own } });
    expect((await route(r, listed, { asOf: AS_OF })).route).toBe("to-a-person");

    const cases: [string, TrustListReport[]][] = [
      ["no list carried", []],
      ["listed on a list the desk did not pin", [await hostsList([OWN_WORD_VCT], { pinned: false })]],
      ["listed for another tag", [await hostsList([PRACTICE_VCT.cpdRecord])]],
    ];
    for (const [label, lists] of cases) {
      const check = await ownWord(r, hostA, own, lists);
      expect([label, check.about.state]).toEqual([label, "conflict"]);
      expect((await route(r, check, { asOf: AS_OF })).route).toBe("not-yet");
    }
  });
});
