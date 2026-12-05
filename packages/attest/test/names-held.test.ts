/**
 * An audit export's names, as attest reads them (KS-H1). A did:kash or did:key name is itself a key, so such a name is
 * read as that key; any other name (`visa:<hex>`, or a colon name such as `did:kash:oreoasis:kernel:host`, which names no
 * key) is a label, as it always was. Every honest record reports what it reported before, and `reason` is null.
 */

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { toDidKey } from "@kashscript/identity-core";
import { verifyAuditBundle, type AuditBundleVerifyReport } from "../src/bundle";
import type { DsseEnvelope } from "../src/dsse";
import { key, recordAs } from "./helpers/audit-export";

const F = join(import.meta.dir, "fixtures");

/** The report without the scan's clock and the anchor's body, which the real fixture pins elsewhere. */
const shapeOf = (r: AuditBundleVerifyReport) => ({
  ok: r.ok,
  reason: r.reason,
  selfAsserted: r.selfAsserted,
  dsseOk: r.dsseOk,
  dsseVerifiedKeyids: r.dsseVerifiedKeyids,
  requiredSignerVerified: r.requiredSignerVerified,
  rowCount: r.forensic.rowCount,
  chainHashes: r.forensic.chainHashes.length,
  anchorPresent: r.anchorPresent,
  anchorRootMatches: r.anchorRootMatches,
  anchorBindsChain: r.anchorBindsChain,
});

describe("an audit export whose names name no key: as before", () => {
  it("the real Oreoasis export, whose signer and actors are colon names: the reports it always had", async () => {
    const env = JSON.parse(readFileSync(join(F, "oreoasis-audit-bundle.dsse.json"), "utf8")) as DsseEnvelope;
    const [did, hex] = readFileSync(join(F, "oreoasis-host-public-key.txt"), "utf8").trim().split(/\s+/) as [string, string];
    const same = { ok: true, reason: null, dsseOk: true, dsseVerifiedKeyids: [did], requiredSignerVerified: true, rowCount: 3, chainHashes: 3, anchorPresent: true, anchorRootMatches: true, anchorBindsChain: true };
    expect(shapeOf(await verifyAuditBundle(env))).toEqual({ ...same, selfAsserted: true });
    expect(shapeOf(await verifyAuditBundle(env, { requireSignerDid: did }))).toEqual({ ...same, selfAsserted: true });
    expect(shapeOf(await verifyAuditBundle(env, { trustedKeysByDid: new Map([[did, hex]]), requireSignerDid: did }))).toEqual({ ...same, selfAsserted: false });
  });

  it("a name in a did's shape that names no key — one word, colon names, a fragment: labels, as before", async () => {
    const signer = await key();
    for (const name of ["did:kash:alice", "did:kash:operator:shop-owner", "did:kash:oreoasis:kernel:host#k", "did:key:not-a-key"]) {
      const r = await verifyAuditBundle(await recordAs({ name, by: signer }));
      expect(shapeOf(r)).toEqual({ ok: true, reason: null, selfAsserted: true, dsseOk: true, dsseVerifiedKeyids: [name], requiredSignerVerified: true, rowCount: 2, chainHashes: 2, anchorPresent: false, anchorRootMatches: null, anchorBindsChain: null });
    }
  });

  it("a `visa:` name: a label, read beside the key the file gives it", async () => {
    const signer = await key();
    const name = `visa:${signer.hex.slice(0, 16)}`;
    const r = await verifyAuditBundle(await recordAs({ name, by: signer }));
    expect(shapeOf(r)).toEqual({ ok: true, reason: null, selfAsserted: true, dsseOk: true, dsseVerifiedKeyids: [name], requiredSignerVerified: true, rowCount: 2, chainHashes: 2, anchorPresent: false, anchorRootMatches: null, anchorBindsChain: null });
  });
});

describe("an audit export whose names are keys, each beside its own key", () => {
  it("passes under each spelling of the name: integrity only from the file, and not once the signer's key is given", async () => {
    const signer = await key();
    for (const name of [signer.did, `${signer.did}#host`, toDidKey(signer.did)]) {
      const record = await recordAs({ name, by: signer });
      const fromFile = await verifyAuditBundle(record, { requireSignerDid: name });
      expect(shapeOf(fromFile)).toEqual({ ok: true, reason: null, selfAsserted: true, dsseOk: true, dsseVerifiedKeyids: [name], requiredSignerVerified: true, rowCount: 2, chainHashes: 2, anchorPresent: false, anchorRootMatches: null, anchorBindsChain: null });
      const given = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[name, signer.hex]]), requireSignerDid: name });
      expect(shapeOf(given)).toEqual({ ...shapeOf(fromFile), selfAsserted: false });
    }
  });

  it("rows by several actors, each beside its own key, under a host's signature", async () => {
    const [host, clerk, owner] = await Promise.all([key(), key(), key()]);
    const record = await recordAs({ name: host.did, by: host, steps: [{ actor: clerk.did, by: clerk }, { actor: owner.did, by: owner }, { actor: host.did, by: host }] });
    const r = await verifyAuditBundle(record, { trustedKeysByDid: new Map([[host.did, host.hex]]), requireSignerDid: host.did });
    expect(r.ok).toBe(true);
    expect(r.reason).toBeNull();
    expect(r.selfAsserted).toBe(false);
    expect(r.forensic.rowCount).toBe(3);
  });

  it("a key file that is wrong about an honest record: the signature does not match the key given, and the record is not called misnamed", async () => {
    const [maker, stranger] = await Promise.all([key(), key()]);
    const r = await verifyAuditBundle(await recordAs({ name: maker.did, by: maker }), { trustedKeysByDid: new Map([[maker.did, stranger.hex]]), requireSignerDid: maker.did });
    expect(r.ok).toBe(false);
    expect(r.dsseOk).toBe(false);
    expect(r.reason).toBeNull();
    expect(r.dsseVerifiedKeyids).toEqual([]);
  });
});
