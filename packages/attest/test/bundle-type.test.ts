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
import { DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE, DSSE_PAYLOAD_TYPES_MODEL_RECEIPT, signEnvelope, type DsseEnvelope } from "../src/dsse";
import { DST_REGISTRY } from "../src/dst";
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

/**
 * KS-B3 (mend, 2027-01-01): the registry holds two more records in an audit export's form, Indorania's receipts of a
 * session in its model. alpha.14 said `RESULT: FAIL` to every honest one. A caller that reads them names them; who names
 * none is as strict as before, and the command line, which reads every registered record, says which kind it read.
 */
describe("a receipt of a session in the model, which carries an audit export's form under a type of its own", () => {
  const trust = () => ({ trustedKeysByDid: new Map([[by.did, by.hex]]), requireSignerDid: by.did });
  const command = (envelope: DsseEnvelope, ...args: string[]) => {
    const file = join(dir, "receipt.json");
    writeFileSync(file, JSON.stringify(envelope));
    const r = spawnSync(process.execPath, ["src/bin/attest.ts", "verify", file, ...args], { cwd: PKG, encoding: "utf8" });
    return [r.status, r.stdout] as const;
  };

  it("the kinds are the registry's own", () => {
    expect([...DSSE_PAYLOAD_TYPES_MODEL_RECEIPT] as string[]).toEqual(DST_REGISTRY.filter((d) => d.family === "dsse-type" && d.kind.includes("a model-session receipt")).map((d) => d.tag));
    expect(DSSE_PAYLOAD_TYPES_MODEL_RECEIPT.length).toBe(2);
  });

  it("is refused by a caller that did not ask for it, and read by one that did", async () => {
    for (const type of DSSE_PAYLOAD_TYPES_MODEL_RECEIPT) {
      const receipt = await signedAs(type);
      const unasked = await verifyAuditBundle(receipt, trust());
      expect([type, unasked.ok, unasked.reason, unasked.payloadType]).toEqual([type, false, "PAYLOAD_TYPE_MISMATCH", type]);
      const asked = await verifyAuditBundle(receipt, { ...trust(), payloadTypes: [type] });
      expect([type, asked.ok, asked.reason, asked.payloadType, asked.selfAsserted]).toEqual([type, true, null, type, false]);
    }
  });

  it("a caller that names its types reads those alone: not an audit export, not another kind, and none when it names none", async () => {
    const [visa, day] = DSSE_PAYLOAD_TYPES_MODEL_RECEIPT;
    const receipt = await signedAs(visa);
    for (const [envelope, payloadTypes] of [[good, [visa]], [receipt, [day]], [receipt, []], [good, []], [receipt, [visa.toUpperCase()]]] as const) {
      const r = await verifyAuditBundle(envelope, { ...trust(), payloadTypes });
      expect([payloadTypes, r.ok, r.reason]).toEqual([payloadTypes, false, "PAYLOAD_TYPE_MISMATCH"]);
    }
  });

  it("a name that is misused, and a changed row, are refused in it as in an audit export", async () => {
    const other = await key();
    const [visa] = DSSE_PAYLOAD_TYPES_MODEL_RECEIPT;
    const misnamed = await signedAs(visa, other.did, await recordAs({ name: other.did, by }));
    const r = await verifyAuditBundle(misnamed, { payloadTypes: [visa] });
    expect([r.ok, r.reason]).toEqual([false, "SIGNER_MISNAMED"]);
    // Its signer named rightly, and one row's actor written beside another's key.
    const row = await signedAs(visa, by.did, await recordAs({ name: by.did, by, steps: [{ actor: other.did, by }] }));
    const s = await verifyAuditBundle(row, { ...trust(), payloadTypes: [visa] });
    expect([s.ok, s.reason, s.dsseOk]).toEqual([false, "SIGNER_MISNAMED", true]);

    const exp = JSON.parse(new TextDecoder().decode(base64ToBytes(good.payload)));
    exp.rows[0].payloadMutation.line = "Changed";
    const changed = await signEnvelope(exp, visa, { keyid: by.did, privateKey: by.kp.privateKey, publicKey: by.kp.publicKey });
    const [status, out] = command(changed, "--key", by.hex);
    expect([status, out.includes("RESULT: FAIL — TAMPER DETECTED")]).toEqual([1, true]);
  });

  it("the command line passes it with a key given, says what it is and what it does not prove, and says no such thing of an audit export", async () => {
    for (const type of DSSE_PAYLOAD_TYPES_MODEL_RECEIPT) {
      const receipt = await signedAs(type);
      const [status, out] = command(receipt, "--key", by.hex);
      expect([type, status, out.includes(`  signed as          : ${type}\n`), out.includes("RESULT: PASS")]).toEqual([type, 0, true, true]);
      expect(out).toContain("; that anything happened outside the model — it is a receipt of a session in Indorania's practice country");
      expect(command(receipt)[0]).toBe(3);
      expect(command(receipt, "--key", (await key()).hex)[0]).toBe(1);
    }
    const [, out] = command(good, "--key", by.hex);
    expect([out.includes(`  signed as          : ${DSSE_PAYLOAD_TYPE_AUDIT_BUNDLE}\n`), out.includes("outside the model")]).toEqual([true, false]);
  });
});
