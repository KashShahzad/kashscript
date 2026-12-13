/**
 * TM-29h — the founder's rulings on TM-29g's fresh read and on TM-29's design calls, built test-first: each test here
 * failed on `9d68270` before its fix, unless it says it is a guard that already held. The rulings were made at his
 * delegation on 2026-12-12 ("do mine to do with your recommended way"), from TM-29's status note of 2026-12-10 and
 * TM-29g's run log; the closures are ADR-0042's dated note of 2026-12-12 (TM-29h).
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { MANDATE_DST, type MandateBody } from "@kashscript/attest/attestation";
import { signEnvelope } from "@kashscript/attest/dsse";
import { bytesToBase64 } from "@kashscript/attest/ed25519";
import { checkpointHash, InMemoryLogStore, newLogSalt, openTrustLog, saltedRecordHash } from "@kashscript/attest/log";
import { fakeTimeStampResp } from "../../attest/test/witness/fake-tsa";
import type { TrustListReport } from "@kashscript/attest/holder";
import { BOOKING_DELIVERED_PROFILE, bookingReviewAboutRule, registerPracticeTypes, WORK_RECORD_TYPE } from "../src/fixtures";
import { DECISION_VCT, OWN_WORD_VCT } from "../src/constants";
import { decidePerson, decisionFromRoute, issueDecision, readDecision, validateDecision } from "../src/decision";
import { buildPacket, checkPacket, type PacketCheck, type PacketEntry, type RecordWitness } from "../src/packet";
import { route } from "../src/route";
import { readRule, ruleRequest, signRule, type ReadRule } from "../src/rule";
import { AS_OF, DAY, T0, countersigned, iso, party, statusListAt, trustList, type Party } from "./world";

let desk: Party;
let seat: Party;
let hostA: Party;
let guest: Party;
let rule: ReadRule;
let personRule: ReadRule;
/** The hosts this desk recognises: hostA, for its work records, on a list the desk pinned (finding 4). */
let hosts: TrustListReport;

let seq = 0;
const nonce = (tag: string): string => `tm29h-nonce-${tag}`.padEnd(20, "0");
const listing = (owner: Party = hostA): string => `${owner.did}/listing/room-a`;

/** OA-V1's `booking.delivered/1`, signed by `signer`, countersigned by the guest, naming `owner`'s listing (hostA's by default); its window ends at `at`. */
async function booking(signer: Party, at: number, owner: Party = hostA, extra: Readonly<Record<string, unknown>> = {}, accepter: Party = guest): Promise<Record<string, unknown>> {
  const n = (++seq).toString().padStart(4, "0");
  const payload = {
    spec: "oreoasis.work-record/1",
    receiptId: `01JCPRACT1CE0TM29H0K${n}0`,
    org: "practice-host",
    actor: { class: "organisation", id: signer.did },
    shape: "accepted",
    action: { type: "booking.delivered", summary: "Delivered a booking under the agreement this record names." },
    inputs: [],
    outputs: [],
    status: "completed",
    timestamp: iso(at),
    meta: { profile: BOOKING_DELIVERED_PROFILE, reference: `kash-trade:0x${n.repeat(16)}`, door: "sabaat", window: { start: iso(at - 2 * DAY), end: iso(at) }, listing: listing(owner) },
    ...extra,
  };
  return (await countersigned(signer, accepter, payload, at)) as unknown as Record<string, unknown>;
}

const entryOf = (artifact: Record<string, unknown>): PacketEntry => ({ kind: "artifact", queryId: "delivered", artifact, signer: guest });

/** The desk's check of one packet under `r`, with the hosts it recognises. */
async function checked(r: ReadRule, entries: readonly PacketEntry[], ctx: Parameters<typeof checkPacket>[0]["ctx"] = { trustLists: [hosts] }): Promise<PacketCheck> {
  const req = ruleRequest(r, { nonce: nonce(`${++seq}`), responseUri: "https://desk.practice.invalid/in" });
  const packet = await buildPacket({ rule: r, request: req, entries, iatUnix: T0 });
  return checkPacket({ rule: r, request: req, vp_token: packet.vp_token, ctx, asOf: AS_OF });
}

beforeAll(async () => {
  registerPracticeTypes();
  [desk, seat, hostA, guest] = await Promise.all([party(), party(), party(), party()]);
  rule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }), desk));
  const base = bookingReviewAboutRule({ author: desk.did });
  personRule = await readRule(await signRule(bookingReviewAboutRule({ author: desk.did }, { id: `${desk.did}/rule/booking-review-listing-person`, outcome: { ...base.outcome, automaticYes: false } }), desk));
  hosts = await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE] }]);
});

/* ── (7) a refusal names no record ── */

describe("TM-29h (7) · a refusal names no record: only a yes or a partial says which record it is about (rule.md §1.3, d49)", () => {
  test("a booking past its writing window still names its listing, and the automatic not-yet drafted on it names none", async () => {
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 45 * DAY))]);
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("not-yet");
    const d = decisionFromRoute(routed, rule, { decidedAt: AS_OF });
    expect(d.outcome).toBe("not-yet");
    expect(d.about).toBeUndefined();
    const v = await validateDecision(d, rule, undefined, { about: check.about });
    expect(v.refusals).toEqual([]);
    expect(v.ok).toBe(true);
  });

  test("a person's no on a packet that resolved a listing names none, validates against that derivation, and is issued", async () => {
    const check = await checked(personRule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    expect(check.about.state).toBe("resolved");
    const no = await decidePerson({
      rule: personRule,
      outcome: "no",
      reasons: ["not-met"],
      fired: [],
      missing: [],
      reliedOn: [],
      packetAbout: check.about,
      refusal: { unmet: ["delivered"], receiptsRead: true },
      seat: { role: "Reviews desk", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    expect(no.about).toBeUndefined();
    const v = await validateDecision(no, personRule, undefined, { about: check.about });
    expect(v.refusals).toEqual([]);
    const copy = await issueDecision({ body: no, rule: personRule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about });
    const read = await readDecision(copy, { nowSec: T0, rule: personRule });
    expect(read?.ok).toBe(true);
    expect(read?.decision.about).toBeUndefined();
  });

  test("a not-yet that names the record is refused — against the packet's derivation, and structurally without it", async () => {
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 45 * DAY))]);
    const d = decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF });
    const naming = { ...d, about: { id: listing() } };
    const withDerivation = await validateDecision(naming, rule, undefined, { about: check.about });
    expect(withDerivation.ok).toBe(false);
    expect(withDerivation.refusals.map((r) => r.code)).toContain("ABOUT_MISMATCH");
    const structural = await validateDecision(naming, rule);
    expect(structural.ok).toBe(false);
    expect(structural.refusals.map((r) => r.code)).toContain("ABOUT_MISMATCH");
  });

  test("a copy whose head names a record on a not-yet does not read ok, even signed by the deciding organisation", async () => {
    const copy = await issueSdJwt({
      header: { kid: desk.did },
      claims: {
        iss: desk.did,
        iat: T0 - (T0 % DAY),
        exp: T0 - (T0 % DAY) + 30 * DAY,
        vct: DECISION_VCT,
        cnf: { jwk: jwkOf((await party()).publicKey) },
        decision: { rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash }, about: { id: listing() }, outcome: "not-yet", automatic: true, practice: true },
      },
      sdProperties: { reasons: ["no-receipt"] },
      decoys: 7,
      signer: desk,
    });
    const read = await readDecision(copy, { nowSec: T0, rule });
    expect(read?.ok).toBe(false);
    expect(read?.notes.join(" | ")).toContain("names a record on a not-yet");
  });
});

/* ── (6) about only in the asking door's copy ── */

/** Every part of a compact SD-JWT copy — the issuer's JWT and each disclosure — decoded to text. */
const decodedParts = (copy: string): string =>
  copy
    .split("~")
    .flatMap((p) => p.split("."))
    .filter((p) => p.length > 0)
    .map((p) => {
      try {
        return new TextDecoder().decode(Uint8Array.from(atob(p.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)));
      } catch {
        return "";
      }
    })
    .join("\n");

describe("TM-29h (6) · a decision names its record only in the copy made for the door that asked (d91: a door reads one copy, made for it alone; d27: predicates, not data)", () => {
  async function yesOn(): Promise<{ readonly check: PacketCheck; readonly body: Awaited<ReturnType<typeof decisionFromRoute>> }> {
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    const routed = await route(rule, check, { asOf: AS_OF });
    expect(routed.route).toBe("automatic-yes");
    return { check, body: decisionFromRoute(routed, rule, { decidedAt: AS_OF }) };
  }

  test("a copy made for any other door carries no record — not in its head, not in any disclosure", async () => {
    const { check, body } = await yesOn();
    expect(body.about).toEqual({ id: listing() });
    const copy = await issueDecision({ body, rule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about });
    expect(decodedParts(copy)).not.toContain(listing());
    const read = await readDecision(copy, { nowSec: T0, rule });
    expect(read?.ok).toBe(true);
    expect(read?.decision.outcome).toBe("yes");
    expect(read?.decision.about).toBeUndefined();
  });

  test("the copy made for the door that asked names its record in the visible head", async () => {
    const { check, body } = await yesOn();
    const copy = await issueDecision({ body, rule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about, forAskingDoor: true });
    const read = await readDecision(copy, { nowSec: T0, rule });
    expect(read?.ok).toBe(true);
    expect(read?.decision.about).toEqual({ id: listing() });
  });
});

/* ── (5) the copy binds a key the packet did not show ── */

describe("TM-29h (5) · a copy binds a fresh key made for its door, never one the packet showed (d62(d)3: no two verifiers receive the same holder key)", () => {
  async function yesOn(): Promise<{ readonly check: PacketCheck; readonly body: Awaited<ReturnType<typeof decisionFromRoute>> }> {
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    return { check, body: decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF }) };
  }
  const issue = (body: Awaited<ReturnType<typeof decisionFromRoute>>, r: ReadRule, check: PacketCheck, holderPublicKey: Party["publicKey"]) =>
    issueDecision({ body, rule: r, issuer: desk, holderPublicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about, forAskingDoor: true });

  test("the guest's key that countersigned the booking is refused as the copy's holder key; a fresh one is bound", async () => {
    const { check, body } = await yesOn();
    await expect(issue(body, rule, check, guest.publicKey)).rejects.toThrow("the packet showed");
    const fresh = await party();
    const read = await readDecision(await issue(body, rule, check, fresh.publicKey), { nowSec: T0, rule });
    expect(read?.ok).toBe(true);
    expect(read?.holder).toBe(fresh.did);
  });

  test("a derivation made under one rule is refused beside a decision under another — by issueDecision and by decidePerson", async () => {
    const { check } = await yesOn();
    expect(check.about.state).toBe("resolved");
    const personal = (packetAbout: PacketCheck["about"]) =>
      decidePerson({
        rule: personRule,
        outcome: "yes",
        reasons: ["delivered-and-accepted"],
        fired: ["delivered"],
        missing: [],
        reliedOn: [],
        packetAbout,
        seat: { role: "Reviews desk", did: seat.did, signer: seat },
        decidedAt: AS_OF,
      });
    await expect(personal(check.about)).rejects.toThrow("another rule");
    const own = await checked(personRule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    const yes = await personal(own.about);
    expect(yes.about).toEqual({ id: listing() });
    await expect(issue(yes, personRule, check, (await party()).publicKey)).rejects.toThrow("another rule");
    expect((await readDecision(await issue(yes, personRule, own, (await party()).publicKey), { nowSec: T0, rule: personRule }))?.ok).toBe(true);
  });
});

/* ── finding 4: a record names a listing only for a publisher the desk recognises ── */

describe("TM-29h (finding 4) · a record names a listing only when its publisher is listed for that record's type on a trust list the desk pinned (the founder's (8) ruling, for every receipt)", () => {
  test("the read's reproduction: a host minted for the packet signs a booking naming its own listing, and nothing resolves", async () => {
    const minted = await party();
    const check = await checked(rule, [entryOf(await booking(minted, T0 - 3 * DAY, minted))]);
    expect(check.about.state).toBe("conflict");
    expect(check.problems.map((p) => p.why).join(" | ")).toContain("pinned");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("hostA on a list the desk did not pin, or listed for another type only, names nothing", async () => {
    const lists: [string, TrustListReport][] = [
      ["unpinned", await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE] }], { pinned: false })],
      ["own words only", await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [OWN_WORD_VCT] }])],
    ];
    for (const [label, list] of lists) {
      const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))], { trustLists: [list] });
      expect([label, check.about.state]).toEqual([label, "conflict"]);
      expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
    }
  });

  test("guard: hostA listed for its work records on the list the desk pinned resolves, and grants", async () => {
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("automatic-yes");
  });
});

/* ── finding 1: a desk may require a witness ── */

const MANDATE_LIST = "https://host.practice.invalid/status/mandates";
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

/** A trust-log witness for a record (specs/trust-log.md §5), with an RFC 3161 token over its head at `witnessedAt` — or none yet, pending. */
async function witnessOf(contentId: string, witnessedAt: number | null): Promise<RecordWitness> {
  const logKey = await party();
  const log = await openTrustLog({ logId: `${logKey.did}/log/practice`, store: new InMemoryLogStore(), signer: logKey, maxBatchDelaySec: DAY });
  const salt = newLogSalt();
  const at = witnessedAt ?? T0 - 3 * DAY;
  await log.append({ v: 1, kind: "attestation", issuer: hostA.did, salted: await saltedRecordHash(salt, contentId), claimedAtUnix: at - 600 });
  const head = await log.checkpoint(at - 60);
  const witnesses = witnessedAt === null ? [] : [{ kind: "rfc3161" as const, proofBase64: bytesToBase64(fakeTimeStampResp({ digestHex: await checkpointHash(head), genTimeUnix: witnessedAt })) }];
  return { inclusion: await log.inclusionProof(0, 1, witnesses), salt };
}

describe("TM-29h (finding 1) · a desk may require a witness: then a seat's record counts under a mandate only at a witness's time, never the time it states (d91: time comes from a witness, never the signer)", () => {
  async function seatReceipt(withWitness: "none" | "pending" | "attested"): Promise<PacketCheck> {
    const seat = await party();
    const artifact = await booking(seat, T0 - 3 * DAY);
    const mandate = await signEnvelope(mandateOf(seat), MANDATE_DST, hostA, { canonical: true });
    // The record's content id, as the desk reads it, for the witness's salted entry.
    const probe = await checked(rule, [{ kind: "artifact", queryId: "delivered", artifact, signer: guest, mandate }], { trustLists: [hosts], statusLists: [await statusListAt(hostA, MANDATE_LIST)] });
    const contentId = probe.byCriterion["delivered"]!.receipts[0]!.view.contentId;
    const witness = withWitness === "none" ? undefined : await witnessOf(contentId, withWitness === "attested" ? T0 - 3 * DAY + 60 : null);
    const req = ruleRequest(rule, { nonce: nonce(`${++seq}`), responseUri: "https://desk.practice.invalid/in" });
    const packet = await buildPacket({ rule, request: req, entries: [{ kind: "artifact", queryId: "delivered", artifact, signer: guest, mandate, ...(witness !== undefined ? { witness } : {}) }], iatUnix: T0 });
    return checkPacket({
      rule,
      request: req,
      vp_token: packet.vp_token,
      ctx: { trustLists: [hosts], statusLists: [await statusListAt(hostA, MANDATE_LIST)] },
      asOf: AS_OF,
      witness: { verifyRfc3161Signature: async () => true, required: true },
    });
  }

  test("required, and no witness carried: the seat's receipt does not resolve", async () => {
    const check = await seatReceipt("none");
    expect(check.about.state).toBe("conflict");
    expect(check.problems.map((p) => p.why).join(" | ")).toContain("requires a witness");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("required, and the witness carried has no witnessed time yet: it does not resolve on the time the record states", async () => {
    const check = await seatReceipt("pending");
    expect(check.about.state).toBe("conflict");
    expect(check.problems.map((p) => p.why).join(" | ")).toContain("requires a witness");
  });

  test("guard: required, and a witness's time inside the mandate's dates: it resolves and grants", async () => {
    const check = await seatReceipt("attested");
    expect(check.about).toEqual({ state: "resolved", about: { id: listing() } });
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("automatic-yes");
  });
});

/* ── finding 2: a mandate's kinds hold the record's own kind ── */

describe("TM-29h (finding 2) · a mandate's kinds are read against the record's own kind, as attest's scope check reads a kash.attestation's", () => {
  async function underMandate(kinds: NonNullable<MandateBody["scope"]["kinds"]>, extra: Readonly<Record<string, unknown>>): Promise<PacketCheck> {
    const seat = await party();
    const artifact = await booking(seat, T0 - 3 * DAY, hostA, extra);
    const mandate = await signEnvelope(mandateOf(seat, { scope: { kinds } }), MANDATE_DST, hostA, { canonical: true });
    return checked(rule, [{ kind: "artifact", queryId: "delivered", artifact, signer: guest, mandate }], { trustLists: [hosts], statusLists: [await statusListAt(hostA, MANDATE_LIST)] });
  }

  test("a record that states itself a finding is not covered by a mandate for receipts", async () => {
    const check = await underMandate(["receipt"], { kind: "finding" });
    expect(check.about.state).toBe("conflict");
    expect(check.problems.map((p) => p.why).join(" | ")).toContain("states a kind this check cannot hold it to");
  });

  test("guard: a record that states no kind is a receipt — covered by a mandate for receipts, not by one for findings", async () => {
    expect((await underMandate(["receipt"], {})).about.state).toBe("resolved");
    expect((await underMandate(["finding"], {})).about.state).toBe("conflict");
  });

  test("the fresh read's reproduction: a work record that states itself a finding, under a mandate for findings only, is not covered — nothing holds a work record's kind", async () => {
    const check = await underMandate(["finding"], { kind: "finding" });
    expect(check.about.state).toBe("conflict");
    expect((await route(rule, check, { asOf: AS_OF })).route).toBe("not-yet");
  });

  test("a kind that is not a string is not read as a receipt", async () => {
    expect((await underMandate(["receipt"], { kind: ["finding"] })).about.state).toBe("conflict");
  });
});

/* ── the fresh read of these commits, closed test-first ── */

describe("TM-29h (the fresh read) · what the read of (5), (6), finding 2 and finding 4 found", () => {
  test("(6) another door's copy of a person's decision carries no seat signature, which would let that door try listings until one checks", async () => {
    const check = await checked(personRule, [entryOf(await booking(hostA, T0 - 3 * DAY))]);
    const yes = await decidePerson({
      rule: personRule,
      outcome: "yes",
      reasons: ["delivered-and-accepted"],
      fired: ["delivered"],
      missing: [],
      reliedOn: [],
      packetAbout: check.about,
      seat: { role: "Reviews desk", did: seat.did, signer: seat },
      decidedAt: AS_OF,
    });
    const sig = (yes.decidedBy as { readonly signature: string }).signature;
    const other = await issueDecision({ body: yes, rule: personRule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about });
    expect(decodedParts(other)).not.toContain(sig);
    expect((await readDecision(other, { nowSec: T0, rule: personRule }))?.ok).toBe(true);
    const asking = await issueDecision({ body: yes, rule: personRule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about, forAskingDoor: true });
    expect(decodedParts(asking)).toContain(sig);
  });

  test("(5) a key the packet showed on a record that did not count is still one the packet showed", async () => {
    const other = await party();
    // A booking other countersigned, presented with a binding the guest signed: it does not count, but it showed other's key.
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY, hostA, {}, other))]);
    expect(check.about.state).toBe("missing");
    expect(check.problems.map((p) => p.why).join(" | ")).toContain("not signed by the record's holder");
    const body = decisionFromRoute(await route(rule, check, { asOf: AS_OF }), rule, { decidedAt: AS_OF });
    await expect(issueDecision({ body, rule, issuer: desk, holderPublicKey: other.publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about })).rejects.toThrow("the packet showed");
    // A fresh key is bound.
    expect(await issueDecision({ body, rule, issuer: desk, holderPublicKey: (await party()).publicKey, iatUnix: T0, expUnix: T0 + 30 * DAY, packetAbout: check.about })).toBeString();
  });

  test("(finding 4) a host listed only for another rule's door names nothing at this one", async () => {
    const elsewhere = await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE], references: [{ id: `${desk.did}/rule/another-door` }] }]);
    const check = await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))], { trustLists: [elsewhere] });
    expect(check.about.state).toBe("conflict");
    const here = await trustList(desk, "listing-door-hosts", [{ did: hostA.did, label: "Host A (practice)", dsts: [WORK_RECORD_TYPE], references: [{ id: rule.body.id, hash: rule.hash }] }]);
    expect((await checked(rule, [entryOf(await booking(hostA, T0 - 3 * DAY))], { trustLists: [here] })).about.state).toBe("resolved");
  });
});
