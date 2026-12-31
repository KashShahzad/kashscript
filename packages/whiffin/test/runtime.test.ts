/**
 * What this runtime cannot do is said of the runtime (KS-B3). whiffin catches nothing: a grant, a mandate, a report or a
 * vendor's place in a list, checked in a moment without memory or on a runtime that has no Ed25519, ends in the runtime's
 * own error, and never in *not valid*. This holds it to that.
 */

import { describe, expect, it } from "bun:test";
import { join } from "node:path";
import { deriveDid } from "@kashscript/identity-core";

import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { untrueOf } from "../../attest/test/helpers/no-room";
import { toMandateCredential, verifyMandateCredential } from "../src/credential";
import { buildVendorAllowlist, generateGrantAuthorityKeyPair, verifyGrant, verifyVendorInclusion } from "../src/mandate/grant";
import { InMemoryGrantLedger, issueGrant } from "../src/mandate/lifecycle";
import { assembleSignedReport, verifyReportSignature } from "../src/report";
import { EXAMPLE_VENDORS, exampleProgram } from "./fixtures";

/** A good grant, the credential and the report made of it, and a vendor on the list: each check, by its name. */
async function goodOnes() {
  const program = exampleProgram();
  const keys = await generateGrantAuthorityKeyPair();
  const ledger = new InMemoryGrantLedger();
  const issued = { programId: program.programId, beneficiaryDid: "did:kash:ben-1", purposeTag: "MEAL", amountPaisa: 5_000 };
  const { signed } = await issueGrant(issued, program, keys.privateKey, ledger, { nowUnix: 1_800_000_000 });
  const credential = toMandateCredential(signed, { issuer: deriveDid(keys.publicKey) });
  const report = await assembleSignedReport(await ledger.list(), program, keys, { nowUnix: 1_800_000_100 });
  const list = await buildVendorAllowlist(EXAMPLE_VENDORS);
  const place = list.proofByDid.get(EXAMPLE_VENDORS[0])!;
  return {
    "a grant": () => verifyGrant(signed, keys.publicKey),
    "a mandate": () => verifyMandateCredential(credential, keys.publicKey),
    "a report": () => verifyReportSignature(report, keys.publicKey),
    "a vendor's place": () => verifyVendorInclusion(EXAMPLE_VENDORS[0], place, list.rootHex),
  };
}

describe("what the runtime cannot do", () => {
  it("is never an answer about a grant, a mandate, a report or a vendor", async () => {
    const calls = await goodOnes();
    expect([await calls["a grant"](), (await calls["a mandate"]()).ok, await calls["a report"](), await calls["a vendor's place"]()]).toEqual([true, true, true, true]);
    expect(await untrueOf(calls)).toEqual({});
    // A vendor's place is a matter of hashes: it asks for no signature's algorithm.
    const lacked: Record<string, unknown> = {};
    for (const [name, call] of Object.entries(calls)) lacked[name] = await saidLacking("Ed25519", call);
    expect(lacked).toEqual({ "a grant": "ALG_UNAVAILABLE", "a mandate": "ALG_UNAVAILABLE", "a report": "ALG_UNAVAILABLE", "a vendor's place": true });
  });

  it("is caught nowhere in this package's source", () => {
    const src = join(import.meta.dir, "..", "src");
    expect([untoldUnder(src), untoldOfAnAlgorithmUnder(src)]).toEqual([[], []]);
  });
});
