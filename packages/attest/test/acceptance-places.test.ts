/**
 * KS-B2, steps 1 and 2: what a reader may take from a countersign report.
 *
 * 1. A bundle used to answer with its first fault alone. So a host could withdraw an acceptance of its own making, put
 *    behind it an acceptance in anybody's name that they never signed, and a holder kept the whole file as *withdrawn*:
 *    a good record with a status. Now the withdrawal is the reason only where nothing else is wrong, and `reasons` lists
 *    every fault.
 * 2. An acceptance that is no acceptance drops out of the report's list, so what a caller read at one place in the
 *    report stood at another in the bundle. Each entry now says its own place in `bundle.acceptances`.
 */

import { beforeAll, describe, expect, it } from "bun:test";
import { verifyCountersignBundle, type CountersignVerifyReport } from "../src/countersign";
import { buildCohortClaim, cohortSubject, verifyCohortRecord } from "../src/profiles";
import { accepted, acceptanceBy, alsoSignedBy, bundleOf, forgedAcceptance, heldAs, party, requestBy, T0, withdrawalBy, type Party } from "./helpers/acceptances";

type World = Awaited<ReturnType<typeof accepted>> & {
  /** A guest whose key the host never saw used: only its name is known. */
  readonly stranger: Party;
  /** The host's own withdrawal, dated before the acceptance. */
  readonly withdrawal: Awaited<ReturnType<typeof withdrawalBy>>;
};
const worlds: Record<"Ed25519" | "ES256", World> = {} as never;

beforeAll(async () => {
  for (const alg of ["Ed25519", "ES256"] as const) {
    const w = await accepted(alg);
    worlds[alg] = { ...w, stranger: await party(alg), withdrawal: await withdrawalBy(w.host, w.request, T0 + 30) };
  }
});

const reasonsOf = (r: CountersignVerifyReport): readonly string[] | undefined => (r as { readonly reasons?: readonly string[] }).reasons;
const placesOf = (r: CountersignVerifyReport): (number | undefined)[] => r.acceptances.map((a) => (a as { readonly index?: number }).index);

for (const alg of ["Ed25519", "ES256"] as const) {
  describe(`1 · a withdrawal hides no other fault (${alg})`, () => {
    it("withdrawn and nothing else: kept as withdrawn, as before", async () => {
      const w = worlds[alg];
      const b = { ...w.bundle, withdrawal: w.withdrawal };
      const r = await verifyCountersignBundle(b);
      expect([r.ok, r.reason, r.twoSignatureProof, r.withdrawnBeforeSigning]).toEqual([false, "WITHDRAWN_BEFORE_SIGNING", true, true]);
      expect(reasonsOf(r)).toEqual(["WITHDRAWN_BEFORE_SIGNING"]);
      const h = await heldAs(b);
      expect([h.ok, h.signatureOk, h.attestation, h.status.state, h.reasons]).toEqual([true, true, "countersigned", "withdrawn", []]);
    });

    it("an acceptance nobody signed, behind a withdrawn one: the forged one is the reason, and no holder keeps the file", async () => {
      const w = worlds[alg];
      const forged = await forgedAcceptance(w.stranger, w.host, w.request);
      const b = bundleOf(w.record, w.request, [w.acceptance, forged], { withdrawal: w.withdrawal });
      const r = await verifyCountersignBundle(b);
      expect(r.acceptances.map((a) => [a.countersignerDid, a.ok, a.reason])).toEqual([
        [w.guest.did, false, "WITHDRAWN_BEFORE_SIGNING"],
        [w.stranger.did, false, "ACCEPTANCE_SIGNATURE_INVALID"],
      ]);
      expect(r.reason).toBe("ACCEPTANCE_SIGNATURE_INVALID");
      expect(reasonsOf(r)).toEqual(["WITHDRAWN_BEFORE_SIGNING", "ACCEPTANCE_SIGNATURE_INVALID"]);
      const h = await heldAs(b);
      expect([h.ok, h.signatureOk, h.attestation, h.reasons[0]]).toEqual([false, false, "issuer-signed", "SIGNATURE_INVALID"]);
    });

    it("each other fault behind a withdrawn acceptance is the reason too: none at all, one that is no acceptance, one out of its window, one over another record, a claim that is none", async () => {
      const w = worlds[alg];
      const withdrawal = w.withdrawal;
      const late = await acceptanceBy(w.guest, w.request, { signedAtUnix: w.request.body.expiresAtUnix + 1 });
      const elsewhere = await acceptanceBy(w.guest, w.request, { subjectDigestSha256: "0".repeat(64) });
      const unsigned = await acceptanceBy(w.stranger, w.request);
      const seen: Record<string, unknown> = {};
      for (const [name, b] of [
        ["no acceptance", bundleOf(w.record, w.request, [w.acceptance, 42], { withdrawal })],
        ["out of its window", bundleOf(w.record, w.request, [w.acceptance, late], { withdrawal })],
        ["over another record", bundleOf(w.record, w.request, [w.acceptance, elsewhere], { withdrawal })],
        ["a key that did not sign the record", bundleOf(w.record, w.request, [w.acceptance, unsigned], { withdrawal })],
        ["a claim that is none", bundleOf(w.record, w.request, [w.acceptance], { withdrawal, keyClaims: [{}] as never })],
      ] as const) {
        const h = await heldAs(b);
        seen[name] = [(await verifyCountersignBundle(b)).reason, h.ok, h.reasons[0]];
      }
      expect(seen).toEqual({
        "no acceptance": ["MALFORMED_BUNDLE", false, "MALFORMED_ARTIFACT"],
        "out of its window": ["SIGNED_OUTSIDE_WINDOW", false, "SIGNATURE_INVALID"],
        "over another record": ["ACCEPTANCE_BINDING_MISMATCH", false, "SIGNATURE_INVALID"],
        "a key that did not sign the record": ["COUNTERSIGNER_NOT_IN_ENVELOPE", false, "SIGNATURE_INVALID"],
        "a claim that is none": ["KEY_CLAIM_INVALID", false, "SIGNATURE_INVALID"],
      });
    });

    it("the host's own acceptance, withdrawn, on a record only the host signed: never kept as countersigned", async () => {
      const w = worlds[alg];
      const own = await acceptanceBy(w.host, w.request);
      const b = bundleOf(w.alone, w.request, [own], { withdrawal: w.withdrawal });
      const r = await verifyCountersignBundle(b);
      expect(r.twoSignatureProof).toBe(false);
      expect(r.reason).toBe("COUNTERSIGNER_IS_REQUESTER");
      const h = await heldAs(b);
      expect([h.signatureOk, h.attestation]).toEqual([false, "issuer-signed"]);
    });

    it("two good acceptances, both withdrawn, or one of the two: still kept as withdrawn", async () => {
      const w = worlds[alg];
      const second = await party(alg);
      const record = await alsoSignedBy(w.record, second);
      const both = bundleOf(record, w.request, [w.acceptance, await acceptanceBy(second, w.request)], { withdrawal: w.withdrawal });
      expect((await heldAs(both)).status.state).toBe("withdrawn");
      const early = bundleOf(record, w.request, [await acceptanceBy(w.guest, w.request, { signedAtUnix: T0 + 10 }), await acceptanceBy(second, w.request)], { withdrawal: w.withdrawal });
      const r = await verifyCountersignBundle(early);
      expect(r.acceptances.map((a) => a.reason)).toEqual([null, "WITHDRAWN_BEFORE_SIGNING"]);
      const h = await heldAs(early);
      expect([h.signatureOk, h.status.state]).toEqual([true, "withdrawn"]);
    });
  });

  describe(`1 · every fault is said once, in the order found (${alg})`, () => {
    it("none for a good bundle; both for two; the reason is the first, as before, where no withdrawal stands", async () => {
      const w = worlds[alg];
      const good = await verifyCountersignBundle(w.bundle);
      expect([good.ok, good.reason, reasonsOf(good)]).toEqual([true, null, []]);
      const forged = await forgedAcceptance(w.stranger, w.host, w.request);
      const two = await verifyCountersignBundle(bundleOf(w.record, w.request, [forged, forged, 42, w.acceptance]));
      expect([two.reason, reasonsOf(two)]).toEqual(["ACCEPTANCE_SIGNATURE_INVALID", ["ACCEPTANCE_SIGNATURE_INVALID", "MALFORMED_BUNDLE"]]);
    });

    it("a file that is no bundle, and one this runtime cannot check, list their one reason too", async () => {
      const r = await verifyCountersignBundle("no bundle" as never);
      expect([r.reason, reasonsOf(r)]).toEqual(["MALFORMED_BUNDLE", ["MALFORMED_BUNDLE"]]);
    });
  });

  describe(`2 · each acceptance says its place in the bundle (${alg})`, () => {
    it("something that is no acceptance before a good one: the good one is at 1, and the bundle holds it there", async () => {
      const w = worlds[alg];
      const b = bundleOf(w.record, w.request, [null, w.acceptance]);
      const r = await verifyCountersignBundle(b);
      // The old list is as it was: one entry, at 0.
      expect(r.acceptances).toHaveLength(1);
      expect(placesOf(r)).toEqual([1]);
      const good = r.acceptances.find((a) => a.ok)!;
      expect(b.acceptances[(good as unknown as { index: number }).index]).toBe(w.acceptance);
    });

    it("a caller that takes the first acceptance that checks reads that one, whatever stands before it", async () => {
      const w = worlds[alg];
      const forged = await forgedAcceptance(w.stranger, w.host, w.request);
      const b = bundleOf(w.record, w.request, [{}, forged, 7, w.acceptance, "x"]);
      const r = await verifyCountersignBundle(b);
      expect(placesOf(r)).toEqual([1, 3]);
      const at = (r.acceptances.find((a) => a.ok) as unknown as { index: number }).index;
      expect(b.acceptances[at]!.body.countersignerDid).toBe(w.guest.did);
      // By its position in the report's own list it would have read the forged one.
      expect(b.acceptances[r.acceptances.findIndex((a) => a.ok)]!.body.countersignerDid).toBe(w.stranger.did);
    });

    it("the places of a bundle with nothing wrong in it are the list's own", async () => {
      const w = worlds[alg];
      const second = await party(alg);
      const record = await alsoSignedBy(w.record, second);
      const r = await verifyCountersignBundle(bundleOf(record, w.request, [w.acceptance, await acceptanceBy(second, w.request)]));
      expect([r.ok, placesOf(r)]).toEqual([true, [0, 1]]);
    });
  });
}

describe("a request that names nobody's record", () => {
  it("is no reason to keep a withdrawn bundle either", async () => {
    const w = worlds.Ed25519;
    const request = await requestBy(w.host, w.alone, { subjectDigestSha256: "1".repeat(64) });
    const b = bundleOf(w.record, request, [await acceptanceBy(w.guest, request)], { withdrawal: await withdrawalBy(w.host, request, T0 + 30) });
    const r = await verifyCountersignBundle(b);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("SUBJECT_DIGEST_MISMATCH");
    expect((await heldAs(b)).signatureOk).toBe(false);
  });
});

describe("2 · a profile that names an acceptance", () => {
  it("names it by its place in the bundle, whatever stands before it", async () => {
    const [holder, teacher, station, third] = [await party(), await party(), await party(), await party()];
    const claim = buildCohortClaim({
      holderDid: holder.did,
      teacherOrgDid: teacher.did,
      stationDid: station.did,
      syllabus: { id: `${teacher.did}/syllabus/web-foundations`, version: "1.0", hash: "5".repeat(64) },
      finishedAt: new Date((T0 - 60) * 1000).toISOString(),
      expiresAt: new Date((T0 + 3 * 365 * 86_400) * 1000).toISOString(),
    });
    const subject = cohortSubject(claim);
    const request = await requestBy(teacher, subject);
    let record = subject;
    for (const by of [teacher, station, third]) record = await alsoSignedBy(record, by);
    const b = bundleOf(record, request, [null, await acceptanceBy(teacher, request), "no acceptance", await acceptanceBy(station, request), await acceptanceBy(third, request)]);
    const r = await verifyCohortRecord(b, { nowSec: T0 + 120 });
    expect(r.violations.map((v) => [v.code, v.path])).toEqual([["UNEXPECTED_SIGNER", "acceptances[4]"], ["UNEXPECTED_SIGNER", "subject.signatures"]]);
  });
});
