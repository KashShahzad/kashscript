/**
 * KS-B3: an audit export is one only under its own envelope type.
 *
 * DSSE signs an envelope's type with its payload, so that bytes signed as one thing are not read as another. The reader
 * of an audit export asked who signed, and not what they signed it as: an export signed under any other type, by a key
 * that signs many things, passed as an export.
 */

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyAuditBundle } from "../src/bundle";
import { DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE, signEnvelope, type DsseEnvelope } from "../src/dsse";
import { base64ToBytes } from "../src/ed25519";
import { key, recordAs, type Key } from "./helpers/audit-export";

const PKG = join(import.meta.dir, "..");
/** What an audit export was never signed as: another record's type, a plain one, none, and two spellings of its own. */
const OTHERS = ["application/vnd.oreoasis.work-record+json", "application/json", "", ` ${DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE}`, DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE.toUpperCase()];

let by: Key;
let good: DsseEnvelope;
let dir = "";
beforeAll(async () => {
  by = await key();
  good = await recordAs({ name: by.did, by });
  dir = mkdtempSync(join(tmpdir(), "attest-bundle-type-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** The same export, signed by the same key as another kind of record. */
const signedAs = (type: string, name = by.did, from = good): Promise<DsseEnvelope> =>
  signEnvelope(JSON.parse(new TextDecoder().decode(base64ToBytes(from.payload))), type, { keyid: name, privateKey: by.kp.privateKey, publicKey: by.kp.publicKey });

describe("an audit export's envelope", () => {
  it("signed under any other type is refused, with its parts reported as they are", async () => {
    const trust = { trustedKeysByDid: new Map([[by.did, by.hex]]), requireSignerDid: by.did };
    for (const type of OTHERS) {
      const r = await verifyAuditBundle(await signedAs(type), trust);
      expect([type, r.ok, r.reason as string | null]).toEqual([type, false, "PAYLOAD_TYPE_MISMATCH"]);
      expect([type, r.dsseOk, r.dsseVerifiedKeyids, r.requiredSignerVerified, r.selfAsserted, r.forensic.ok]).toEqual([type, true, [by.did], true, false, true]);
    }
    const r = await verifyAuditBundle(good, trust);
    expect([r.ok, r.reason, r.selfAsserted]).toEqual([true, null, false]);
  });

  it("a name that is misused is still what is said first", async () => {
    const other = await key();
    const misnamed = await recordAs({ name: other.did, by });
    for (const envelope of [misnamed, await signedAs("application/json", other.did, misnamed)]) {
      const r = await verifyAuditBundle(envelope);
      expect([envelope.payloadType, r.ok, r.reason]).toEqual([envelope.payloadType, false, "SIGNER_MISNAMED"]);
    }
  });

  it("the command line says so, and ends with exit 1", async () => {
    const verify = (envelope: DsseEnvelope) => {
      const file = join(dir, "export.json");
      writeFileSync(file, JSON.stringify(envelope));
      const r = spawnSync(process.execPath, ["src/bin/attest.ts", "verify", file, "--key", by.hex], { cwd: PKG, encoding: "utf8" });
      return [r.status, r.stdout] as const;
    };
    const [status, out] = verify(await signedAs("application/json"));
    expect([status, out.includes("  reason             : PAYLOAD_TYPE_MISMATCH\n"), out.includes("RESULT: FAIL")]).toEqual([1, true, true]);
    expect(out).toContain("; that it was signed as an audit export, since the type its signer signed is another");
    expect(verify(good)[0]).toBe(0);
  });
});
