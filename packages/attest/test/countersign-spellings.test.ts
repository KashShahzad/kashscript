/**
 * KS-B2, step 3: a party named by `did:key` is read as the same key's `did:kash` is.
 *
 * `did:key` is the name a self-certifying key is given wherever a stranger reads it (ADR-0035; d97(h)), and *two
 * spellings of one key are one party on every path that compares signers* (specs/did-kash.md §2). The countersign check
 * was left out of that change: it read `did:kash` alone, so a host under the standard name was told that its own
 * signature did not hold.
 */

import { describe, expect, it } from "bun:test";
import { toDidKey } from "@kashscript/identity-core";
import { verifyCountersignBundle } from "../src/countersign";
import { buildCohortClaim, cohortSubject, verifyCohortRecord } from "../src/profiles";
import { accepted, acceptanceBy, alsoSignedBy, bundleOf, heldAs, party, recordBy, requestBy, T0, withdrawalBy, type Party } from "./helpers/acceptances";

const under = (p: Party, name: string): Party => ({ ...p, name, dsse: { ...p.dsse, keyid: name } });

for (const alg of ["Ed25519", "ES256"] as const) {
  describe(`a bundle whose parties are named by did:key (${alg})`, () => {
    it("the host alone, the guest alone, or both: the same report as under did:kash, and every party in its canonical name", async () => {
      for (const [ofHost, ofGuest] of [["did:key", "did:kash"], ["did:kash", "did:key"], ["did:key", "did:key"]] as const) {
        const [host, guest] = [await party(alg, ofHost), await party(alg, ofGuest)];
        const alone = await recordBy(host);
        const request = await requestBy(host, alone);
        const b = bundleOf(await alsoSignedBy(alone, guest), request, [await acceptanceBy(guest, request)]);
        expect([b.request.body.requesterDid, b.acceptances[0]!.body.countersignerDid].map((d) => d.slice(0, 8))).toEqual([ofHost, ofGuest].map((s) => `${s}:`.slice(0, 8)));
        const r = await verifyCountersignBundle(b);
        expect([r.ok, r.reason, r.twoSignatureProof, r.requesterSignedSubject]).toEqual([true, null, true, true]);
        expect([r.requesterDid, r.subjectVerifiedKeyids, r.acceptances[0]!.countersignerDid]).toEqual([host.did, [host.did, guest.did], guest.did]);
        // And the holder keeps it, though its manifest names the issuer as the request does.
        const h = await heldAs(b);
        expect([h.ok, h.attestation, h.issuer, h.reasons]).toEqual([true, "countersigned", host.did, []]);
      }
    });

    it("its own withdrawal is read too", async () => {
      const w = await accepted(alg, "did:key");
      const r = await verifyCountersignBundle({ ...w.bundle, withdrawal: await withdrawalBy(w.host, w.request, T0 + 30) });
      expect([r.withdrawalSignatureOk, r.reason]).toEqual([true, "WITHDRAWN_BEFORE_SIGNING"]);
    });

    it("one key under both names is one signer: a host that accepts its own record under the other name countersigns nothing", async () => {
      const host = await party(alg);
      const other = under(host, toDidKey(host.did));
      const alone = await recordBy(host);
      const request = await requestBy(host, alone);
      const r = await verifyCountersignBundle(bundleOf(await alsoSignedBy(alone, other), request, [await acceptanceBy(other, request)]));
      expect([r.ok, r.reason, r.twoSignatureProof, r.independentSignatureCount]).toEqual([false, "COUNTERSIGNER_IS_REQUESTER", false, 1]);
      expect(r.acceptances[0]!.independent).toBe(false);
    });

    it("a did:key that another key signed for is refused as before", async () => {
      const [host, guest, thief] = [await party(alg, "did:key"), await party(alg), await party(alg)];
      const alone = await recordBy(host);
      const record = await alsoSignedBy(alone, guest);
      const stolen = await requestBy(under(thief, host.name), alone);
      expect((await verifyCountersignBundle(bundleOf(record, stolen, [await acceptanceBy(guest, stolen)]))).reason).toBe("REQUEST_SIGNATURE_INVALID");
      const request = await requestBy(host, alone);
      const inTheirName = await acceptanceBy(under(thief, toDidKey(guest.did)), request);
      expect((await verifyCountersignBundle(bundleOf(record, request, [inTheirName]))).reason).toBe("ACCEPTANCE_SIGNATURE_INVALID");
    });
  });
}

describe("a name that is no key", () => {
  it("a did:web, a cut did:key, a did:key of a type nobody reads here: the request is unsigned, as before", async () => {
    const [host, guest] = [await party(), await party()];
    for (const name of ["did:web:host.example", toDidKey(host.did).slice(0, -3), "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"]) {
      const named = under(host, name);
      const alone = await recordBy(host);
      const request = await requestBy(named, alone);
      const r = await verifyCountersignBundle(bundleOf(await alsoSignedBy(alone, guest), request, [await acceptanceBy(guest, request)]));
      expect([r.requestSignatureOk, r.reason]).toEqual([false, "REQUEST_SIGNATURE_INVALID"]);
    }
  });
});

describe("a profile that refuses an extra signer", () => {
  it("sees one that signed under did:key, as it sees one under did:kash", async () => {
    const [holder, teacher, station, third] = [await party(), await party(), await party(), await party("Ed25519", "did:key")];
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
    const record = await alsoSignedBy(await alsoSignedBy(subject, teacher), station);
    const both = [await acceptanceBy(teacher, request), await acceptanceBy(station, request)];
    const good = await verifyCohortRecord(bundleOf(record, request, both), { nowSec: T0 + 120 });
    expect([good.ok, good.violations]).toEqual([true, []]);
    for (const name of [third.name, third.did]) {
      const r = await verifyCohortRecord(bundleOf(await alsoSignedBy(record, under(third, name)), request, both), { nowSec: T0 + 120 });
      expect([r.ok, r.violations.map((v) => [v.code, v.path])]).toEqual([false, [["UNEXPECTED_SIGNER", "subject.signatures"]]]);
    }
  });
});
