/**
 * KS-B3 — a runtime whose WebCrypto does not know an algorithm has said nothing of the record either, as one with no
 * room for a moment has not (KS-B2, `no-room.test.ts`). Each reader of this package is asked where the runtime reads no
 * key of one algorithm. One that gives a report says so in it, as `RUNTIME_CANNOT_CHECK`, and says of nothing that it is
 * wrong. One that has no report to say it in throws `ALG_UNAVAILABLE`. *Could not check* is never *does not check*.
 */

import { describe, expect, it } from "bun:test";
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair, generateP256KeyPair } from "@kashscript/identity-core";
import { ATTESTATION_DST, copyClaimsOf, copyClaimsOfCountersigned, openPage, pageOf, shownOnPage, verifyAttestationRecord, type CopyClaims } from "../src/attestation";
import { verifyAuditBundle } from "../src/bundle";
import { findMarkRevocation } from "../src/compat/indus-mark";
import { verifyCountersignBundle } from "../src/countersign";
import { signEnvelope, verifyEnvelope, type DsseEnvelope } from "../src/dsse";
import { verifyPredicatePresentation, verifyRedemption, verifyThankYou } from "../src/exchange";
import { makeKeyResolver, trustListKeyMap, typedKeyOf, verifyHeldRecord, verifyHolderExport, verifyStatusList, verifyTrustList, type HeldRecord, type HolderExport } from "../src/holder";
import { forensicConsistencyScan, InMemoryDidRegistry, verifyLedgerSignature } from "../src/ledger";
import { auditLog, verifyLogConsistency, verifyLogInclusion } from "../src/log";
import { readLogDirectory } from "../src/log/files";
import { issueSdJwt } from "../src/sd-jwt";
import { signBytes, verifyBytes } from "../src/signing";
import { signKeyClaim, type SuccessionSigner } from "../src/succession";
import { acceptanceBy, accepted, alsoSignedBy, bundleOf, manifestFor, party, recordBy, requestBy, T0, type Party } from "./helpers/acceptances";
import { attestWithout } from "./helpers/attest-without";
import { key, recordAs, rowsOf, SESSION } from "./helpers/audit-export";
import { untoldOfAnAlgorithmIn, untoldOfAnAlgorithmUnder } from "./helpers/catches";
import { lacking, saidLacking, type Lacking } from "./helpers/no-algorithm";

const V = join(import.meta.dir, "vectors");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = <T = any>(...at: readonly string[]): T => JSON.parse(readFileSync(join(V, ...at), "utf8")) as T;
const text = (...at: readonly string[]): string => readFileSync(join(V, ...at), "utf8").trim();
const EXAMPLE = join(import.meta.dir, "..", "..", "..", "specs", "attestation", "examples", "receipt-booking");
const UNSAID = "ALG_UNAVAILABLE";
const noKeys = makeKeyResolver(new Map(), new Map());

describe("a signature's bytes", () => {
  it("of either algorithm are not judged where the runtime has it not: never `false`, in either form", async () => {
    const [ed, p256] = [await generateKeyPair(), await generateP256KeyPair()];
    const message = new TextEncoder().encode("the bytes of a record");
    const kinds = [
      ["Ed25519", { type: "Ed25519", publicKey: ed.publicKey }, ed, "P-256"],
      ["P-256", { type: "P-256", publicKey: p256.publicKey }, { alg: "ES256", ...p256 }, "Ed25519"],
    ] as const;
    for (const [alg, publicKey, signer, other] of kinds) {
      for (const form of ["raw", "der"] as const) {
        const sig = await signBytes(signer, message, form);
        const check = () => verifyBytes(sig, message, publicKey, form);
        expect([alg, form, await saidLacking(alg, check), await saidLacking(other, check)]).toEqual([alg, form, UNSAID, true]);
      }
    }
    // What is no key, and what is no signature, is still said of them, here too.
    const sig = await signBytes(kinds[1][2], message, "raw");
    expect(await saidLacking("P-256", () => verifyBytes(sig, message, { type: "P-256", publicKey: new Uint8Array(33) }, "raw"))).toBe(false);
    expect(await saidLacking("P-256", () => verifyBytes(sig.subarray(1), message, kinds[1][1], "raw"))).toBe(false);
  });

  it("so an envelope signed by a phone's key is not one that nobody signed", async () => {
    const { alone } = await accepted("ES256");
    expect((await verifyEnvelope(alone, (kid) => noKeys(kid))).ok).toBe(true);
    expect(await saidLacking("P-256", () => verifyEnvelope(alone, (kid) => noKeys(kid)))).toBe(UNSAID);
  });
});

describe("a ledger", () => {
  it("is not called tampered with by a runtime that cannot check who signed its rows", async () => {
    const host = await key();
    const rows = await rowsOf([{ actor: host.did, by: host }, { actor: host.did, by: host }]);
    const didRegistry = new InMemoryDidRegistry();
    didRegistry.register({ did: host.did, publicKeyBytes: host.kp.publicKey, algorithm: "ed25519" });
    const { signature: signatureWire, stepIndex, actorDid, previousBlockHash, payloadMutation } = rows[0]!;
    const file = await recordAs({ name: host.did, by: host });
    const readers = {
      verifyLedgerSignature: () => verifyLedgerSignature({ signatureWire, payload: { sessionId: SESSION, stepIndex, actorDid, previousBlockHash, payloadMutation }, didRegistry }),
      forensicConsistencyScan: async () => (await forensicConsistencyScan(SESSION, rows, didRegistry)).ok,
      verifyAuditBundle: async () => (await verifyAuditBundle(file)).ok,
    };
    for (const [name, call] of Object.entries(readers)) expect([name, await call(), await saidLacking("Ed25519", call)]).toEqual([name, true, UNSAID]);
    // A row's hash is asked before its signature, and every runtime has the hash: the first row, changed since it was signed, is still seen to be.
    const changed = [{ ...rows[0]!, payloadMutation: { line: "Another step" } }, rows[1]!];
    expect(String(await saidLacking("Ed25519", () => forensicConsistencyScan(SESSION, changed, didRegistry)))).toContain("PAYLOAD_HASH_VARIANCE");
  });
});

const exported = json<HolderExport>("holder", "holder-export.v1.json");

async function contextOf(e: HolderExport) {
  const nowSec = e.exportedAtUnix + 60;
  const trustLists = await Promise.all(e.trustLists.map((l) => verifyTrustList(l, { pinnedPublishers: [], nowSec })));
  const resolveKey = makeKeyResolver(trustListKeyMap(trustLists), new Map(e.heldKeys.map((k) => [k.keyid, typedKeyOf(k)!])));
  const statusLists = await Promise.all(e.statusLists.map((l) => verifyStatusList(l, { resolveKey, nowSec, source: "carried" })));
  return { resolveKey, trustLists, statusLists, revocations: e.revocations, nowSec, exportedAtUnix: e.exportedAtUnix };
}
/** An export that holds these records and nothing else. */
const holding = (...records: readonly HeldRecord[]) => ({
  formatVersion: exported.formatVersion, exportedAtUnix: T0 + 100, records, keySuccession: [], trustLists: [], statusLists: [], revocations: [], heldKeys: [], encryptedKeyBackup: null,
});

describe("a held record", () => {
  it("kept with both signatures is not judged there, as one with a single signature is not", async () => {
    const { alone, bundle } = await accepted();
    const ctx = { ...(await contextOf(exported)), nowSec: T0 + 120, exportedAtUnix: null };
    const one = { manifest: exported.records[0]!.manifest, artifact: { kind: "dsse", value: alone } } as unknown as HeldRecord;
    const both: HeldRecord = { manifest: await manifestFor(bundle), artifact: { kind: "countersign-bundle", value: bundle } };
    expect(await saidLacking("Ed25519", () => verifyHeldRecord(one, ctx))).toBe(UNSAID);
    expect(await saidLacking("Ed25519", () => verifyHeldRecord(both, ctx))).toBe(UNSAID);
    const file = holding(both);
    expect(await lacking("Ed25519", async () => (await verifyHolderExport(file, { nowSec: T0 + 120 })).reasons)).toEqual(["RUNTIME_CANNOT_CHECK"]);
    expect((await verifyHolderExport(file, { nowSec: T0 + 120 })).reasons).toEqual([]);
  });

  it("nor is a credential, by either algorithm: it is not one whose signature is bad", async () => {
    for (const [alg, credential] of [["Ed25519", text("exchange", "predicate-held-a.v1.txt")], ["P-256", text("es256", "predicate-held-es256.v1.txt")]] as const) {
      const ctx = { ...(await contextOf(exported)), resolveKey: noKeys };
      const kept = { manifest: exported.records[0]!.manifest, artifact: { kind: "sd-jwt", value: credential } } as unknown as HeldRecord;
      expect([alg, (await verifyHeldRecord(kept, ctx)).signatureOk]).toEqual([alg, true]);
      expect([alg, await saidLacking(alg, () => verifyHeldRecord(kept, ctx))]).toEqual([alg, UNSAID]);
      expect(await lacking(alg, async () => (await verifyHolderExport(holding(kept), { nowSec: T0 + 120 })).reasons)).toEqual(["RUNTIME_CANNOT_CHECK"]);
    }
  });

  it("nor is a session's receipt, which its two parties signed line by line", async () => {
    const kept = { manifest: exported.records[0]!.manifest, artifact: { kind: "session-receipt", value: json("exchange", "session-receipt-complete.v1.json") } } as unknown as HeldRecord;
    const ctx = { ...(await contextOf(exported)), resolveKey: noKeys };
    expect((await verifyHeldRecord(kept, ctx)).signatureOk).toBe(true);
    expect(await saidLacking("Ed25519", () => verifyHeldRecord(kept, ctx))).toBe(UNSAID);
    expect(await lacking("Ed25519", async () => (await verifyHolderExport(holding(kept), { nowSec: T0 + 120 })).reasons)).toEqual(["RUNTIME_CANNOT_CHECK"]);
  });

  it("a record of truth is not called malformed or unsigned there, nor a mark its issuer revoked one nobody revoked", async () => {
    const record = JSON.parse(readFileSync(join(EXAMPLE, "record.dsse.json"), "utf8")) as DsseEnvelope;
    const mark = exported.records.find((r) => r.artifact.kind === "kash-event")!.artifact.value as never;
    expect((await verifyAttestationRecord(record)).ok).toBe(true);
    expect(await saidLacking("Ed25519", () => verifyAttestationRecord(record))).toBe(UNSAID);
    expect((await findMarkRevocation(mark, exported.revocations))?.revokedAt).toBe("2026-06-15T10:00:00.000Z");
    expect(await saidLacking("Ed25519", () => findMarkRevocation(mark, exported.revocations))).toBe(UNSAID);
  });
});

describe("a bundle that carries a key claim", () => {
  it("does not call the claim invalid where its algorithm is not there: the acceptance beside it checks, and only the claim was not judged", async () => {
    const { bundle } = await accepted("ES256");
    const by = async (alg: "Ed25519" | "ES256"): Promise<SuccessionSigner> => {
      const { did, event } = await party(alg);
      return { ...event, did } as SuccessionSigner;
    };
    const moved = await signKeyClaim({ prior: await by("Ed25519"), successor: await by("ES256"), claimedAtUnix: T0 + 90 });
    const good = await signKeyClaim({ prior: await by("ES256"), successor: await by("ES256"), claimedAtUnix: T0 + 90 });
    const bad = { ...good, signatures: { ...good.signatures, prior: good.signatures.successor } };
    const reasonsOf = async (...keyClaims: readonly (typeof good)[]) => (await verifyCountersignBundle({ ...bundle, keyClaims })).reasons;
    expect(await reasonsOf(moved, good)).toEqual([]);
    expect(await lacking("Ed25519", () => reasonsOf(moved, good))).toEqual(["RUNTIME_CANNOT_CHECK"]);
    expect((await lacking("Ed25519", () => verifyCountersignBundle({ ...bundle, keyClaims: [moved] }))).acceptances.map((a) => a.ok)).toEqual([true]);
    // One that was judged, and does not hold, is still said to be invalid beside it.
    expect(await lacking("Ed25519", () => reasonsOf(moved, bad))).toEqual(["RUNTIME_CANNOT_CHECK", "KEY_CLAIM_INVALID"]);
  });
});

describe("an answer, a thank-you and its redemption", () => {
  it("give the runtime as their reason, never the credential", async () => {
    const at = json("exchange", "context.v1.json");
    const readers: Readonly<Record<string, () => Promise<{ readonly ok: boolean; readonly reason: string | null; readonly sdJwt: { readonly reason: string | null } }>>> = {
      verifyPredicatePresentation: () => verifyPredicatePresentation(text("exchange", "predicate-presentation-a.v1.txt"), { resolveKey: noKeys, audience: at.verifiers.a.did, nonce: at.verifiers.a.nonce, nowSec: at.nowUnix, maxKbAgeSec: 86_400 }),
      verifyThankYou: () => verifyThankYou(text("exchange", "thank-you.v1.txt"), { resolveKey: noKeys, nowSec: at.nowUnix }),
      verifyRedemption: () => verifyRedemption(text("exchange", "thank-you-redemption.v1.txt"), { resolveKey: noKeys, audience: at.cafe, nonce: at.redemptionNonce, nowSec: at.redemptionNowUnix }),
    };
    for (const [name, call] of Object.entries(readers)) {
      expect([name, (await call()).reason]).toEqual([name, null]);
      const there = await lacking("Ed25519", call);
      expect([name, there.ok, there.reason, there.sdJwt.reason]).toEqual([name, false, "RUNTIME_CANNOT_CHECK", "RUNTIME_CANNOT_CHECK"]);
    }
  });
});

describe("a page, and the copy made for it", () => {
  const ISSUED = Date.parse("2026-11-23T00:00:00Z") / 1000;
  /** A page's copy, by the record's issuer. */
  const copyBy = (issuer: Party, { claims, sdProperties, decoys }: CopyClaims): Promise<string> => issueSdJwt({ header: { kid: issuer.did }, claims, sdProperties, decoys, signer: issuer.dsse });

  it("say that this runtime cannot check it, and not that the copy or the record does not check", async () => {
    const { host, bundle } = await accepted();
    const copied = () => copyClaimsOfCountersigned(bundle, { issuer: host.did, iatUnix: ISSUED });
    const page = await pageOf(await copyBy(host, await copied()), bundle);
    expect((await openPage(page, { nowSec: ISSUED })).shown?.artefact).toEqual(bundle);
    const there = await lacking("Ed25519", () => openPage(page, { nowSec: ISSUED }));
    expect(there).toEqual({ ok: false, reason: "RUNTIME_CANNOT_CHECK", view: null, shown: null, why: "this runtime cannot check the copy, so nothing was judged of it (RUNTIME_CANNOT_CHECK)" });
    // Made there, a copy is refused for the runtime's sake, and not for the record's.
    expect(await saidLacking("Ed25519", copied)).toBe(UNSAID);
  });

  it("say the same of a record that cannot be checked behind a copy that can: one countersigned, and a record of truth", async () => {
    // The host's key is Ed25519 and the guest's is its phone's, so the copy checks where the record does not.
    const [host, guest] = [await party("Ed25519"), await party("ES256")];
    const alone = await recordBy(host);
    const request = await requestBy(host, alone);
    const bundle = bundleOf(await alsoSignedBy(alone, guest), request, [await acceptanceBy(guest, request)]);
    const body = { ...JSON.parse(readFileSync(join(EXAMPLE, "body.json"), "utf8")), issuer: host.did, counterparty: guest.did };
    const truth = await alsoSignedBy(await signEnvelope(body, ATTESTATION_DST, host.dsse, { canonical: true }), guest);
    const made: Readonly<Record<string, readonly [unknown, CopyClaims]>> = {
      "a countersigned record": [bundle, await copyClaimsOfCountersigned(bundle, { issuer: host.did, iatUnix: ISSUED })],
      "a record of truth": [truth, await copyClaimsOf(truth, { iatUnix: ISSUED })],
    };
    for (const [name, [artefact, claims]] of Object.entries(made)) {
      const copy = await copyBy(host, claims);
      const page = () => shownOnPage(copy, [artefact], { nowSec: ISSUED });
      expect([name, (await page()).shown?.index]).toEqual([name, 0]);
      const there = await lacking("P-256", page);
      const why = "the disclosed record names this artefact, and this runtime cannot check it, so nothing was judged of it (RUNTIME_CANNOT_CHECK)";
      expect([name, there.ok, there.reason, there.shown, there.why]).toEqual([name, true, null, null, why]);
    }
  });
});

describe("the trust log", () => {
  const files = readLogDirectory(join(V, "log", "original"));
  const mirror = readLogDirectory(join(V, "log", "mirror"));
  const why = "this runtime cannot run the log key's algorithm — nothing was judged";

  it("a proof of inclusion or of consistency names the runtime, never a checkpoint that does not verify", async () => {
    const logId = json("log", "context.json").logId as string;
    const calls: Readonly<Record<string, () => Promise<{ readonly ok: boolean; readonly reason: string | null; readonly notes: readonly string[] }>>> = {
      verifyLogInclusion: () => verifyLogInclusion(json("log", "inclusion-attestation-ok.json"), { logId }),
      verifyLogConsistency: () => verifyLogConsistency(json("log", "consistency-4-7.json"), { logId }),
    };
    for (const [name, call] of Object.entries(calls)) {
      expect([name, (await call()).reason]).toEqual([name, null]);
      const there = await lacking("Ed25519", call);
      expect([name, there.ok, there.reason, there.notes]).toEqual([name, false, "RUNTIME_CANNOT_CHECK", [why]]);
    }
  });

  it("an audit says that no checkpoint was judged, and finds no fault in one: the log's or its mirror's", async () => {
    expect((await auditLog(files, { mirror })).faults).toEqual([]);
    const there = await lacking("Ed25519", () => auditLog(files, { mirror }));
    expect(there.ok).toBe(false);
    expect(there.faults.map(({ code, at, detail }): readonly unknown[] => [code, at, detail])).toEqual([["RUNTIME_CANNOT_CHECK", null, why]]);
    expect(there.notes.join("\n")).not.toContain("nothing has been signed");
    expect(there.notes.join("\n")).toContain("no checkpoint was judged");
    // What needs no key is still found: an entry that is none, or a head at the mirror's that names another key.
    const found = async (log: Parameters<typeof auditLog>[0], beside?: typeof mirror) => {
      const { faults, notes } = await lacking("Ed25519", () => auditLog(log, beside === undefined ? {} : { mirror: beside }));
      return { codes: [...new Set<string>(faults.map((f) => f.code))], mirror: notes.filter((n) => /mirror('s tree)? was/.test(n)) };
    };
    const compared = "the mirror's tree was not compared with the log's: that goes through a head the log's key signed, and none was judged";
    expect(await found({ ...files, entries: [...files.entries, { v: 9 }] })).toEqual({ codes: ["ENTRY_REFUSED", "RUNTIME_CANNOT_CHECK"], mirror: [] });
    expect(await found(files, readLogDirectory(join(V, "log", "tampered", "stranger")))).toEqual({ codes: ["MIRROR_CHECKPOINT_INVALID", "RUNTIME_CANNOT_CHECK"], mirror: [compared] });
    // Another tree at the mirror's is not, and the report does not say that anyone looked (KS-B3's fresh read).
    const altered = readLogDirectory(join(V, "log", "tampered", "altered"));
    expect((await auditLog(files, { mirror: altered })).faults.map((f) => f.code)).toContain("MIRROR_ROOT_MISMATCH");
    expect(await found(files, altered)).toEqual({ codes: ["RUNTIME_CANNOT_CHECK"], mirror: [compared] });
    // And a log that holds none has signed nothing, wherever it is read.
    expect((await lacking("Ed25519", () => auditLog({ ...files, checkpoints: [] }))).notes.join("\n")).toContain("no checkpoint held — nothing has been signed");
  });
});

describe("the command line", () => {
  /** Nothing was judged: no line against the file, and the exit it has where a file could not be read. */
  const UNJUDGED = { status: 2, against: false, stdout: "" };

  it("ends as it does where a file cannot be read, and prints nothing against the file, whatever kind it is", () => {
    const at = json("exchange", "context.v1.json");
    const presented = ["--at", String(at.nowUnix), "--audience", at.verifiers.a.did, "--nonce", at.verifiers.a.nonce];
    const kinds: Readonly<Record<string, readonly string[]>> = {
      "a countersign bundle": ["verify", "test/fixtures/countersign-bundle.json"],
      "a holder's export": ["verify", "test/vectors/holder/holder-export.v1.json"],
      "a trust list": ["verify", "test/vectors/holder/trust-list.v1.json"],
      "a status list": ["verify", "test/vectors/holder/status-list.v1.json"],
      "a credential held": ["verify", "test/vectors/exchange/predicate-held-a.v1.txt", "--at", String(at.nowUnix)],
      "a predicate presented": ["verify", "test/vectors/exchange/predicate-presentation-a.v1.txt", ...presented, "--max-age", "86400"],
      "a thank-you": ["verify", "test/vectors/exchange/thank-you.v1.txt", "--at", String(at.nowUnix)],
      "its redemption": ["verify", "test/vectors/exchange/thank-you-redemption.v1.txt", "--at", String(at.redemptionNowUnix), "--audience", at.cafe, "--nonce", at.redemptionNonce],
      "a session's receipt": ["verify", "test/vectors/exchange/session-receipt-complete.v1.json"],
      "a record of truth": ["verify", "../../specs/attestation/examples/receipt-booking/record.dsse.json"],
      "an audit's record": ["verify", "test/fixtures/oreoasis-audit-bundle.dsse.json"],
      "a checkpoint": ["verify", "test/vectors/log/original/checkpoint.json"],
      "a proof of inclusion": ["verify", "test/vectors/log/inclusion-attestation-ok.json"],
      "a proof of consistency": ["verify", "test/vectors/log/consistency-4-7.json"],
      "a whole log and its mirror": ["log", "verify", "test/vectors/log/original", "--mirror", "test/vectors/log/mirror"],
    };
    const said = Object.fromEntries(
      Object.entries(kinds).map(([kind, args]) => {
        const { status, against, stdout, stderr } = attestWithout("Ed25519", args);
        return [kind, { status, against, stdout, runtime: /this runtime/i.test(stderr) }];
      }),
    );
    expect(said).toEqual(Object.fromEntries(Object.keys(kinds).map((kind) => [kind, { ...UNJUDGED, runtime: true }])));
  }, 30_000);

  // By KS-B3's fresh read: with `some` in the place of `every` this ended as *not checked*, and the fault was told to nobody.
  it("but a fault found beside what could not be judged is printed, and the exit is a failed check's", () => {
    const dir = mkdtempSync(join(tmpdir(), "attest-without-"));
    try {
      cpSync(join(V, "log", "original"), dir, { recursive: true });
      appendFileSync(join(dir, "entries", "000000.jsonl"), '{"v":9}\n');
      const { status, against, stdout } = attestWithout("Ed25519", ["log", "verify", dir]);
      const codes = ["ENTRY_REFUSED", "RUNTIME_CANNOT_CHECK", "CHECKPOINT_INVALID"].filter((code) => stdout.includes(code));
      expect({ status, against, codes }).toEqual({ status: 1, against: true, codes: ["ENTRY_REFUSED", "RUNTIME_CANNOT_CHECK"] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("nor against the record behind a copy, where the copy checks and the record cannot be", async () => {
    const [host, guest] = [await party("Ed25519"), await party("ES256")];
    const alone = await recordBy(host);
    const request = await requestBy(host, alone);
    const bundle = bundleOf(await alsoSignedBy(alone, guest), request, [await acceptanceBy(guest, request)]);
    const iatUnix = Date.parse("2026-11-23T00:00:00Z") / 1000;
    const { claims, sdProperties, decoys } = await copyClaimsOfCountersigned(bundle, { issuer: host.did, iatUnix });
    const dir = mkdtempSync(join(tmpdir(), "attest-without-"));
    try {
      const [copy, record] = [join(dir, "copy.txt"), join(dir, "record.json")];
      writeFileSync(copy, await issueSdJwt({ header: { kid: host.did }, claims, sdProperties, decoys, signer: host.dsse }));
      writeFileSync(record, JSON.stringify(bundle));
      const { status, against, stdout, stderr } = attestWithout("P-256", ["verify", copy, "--artifact", record, "--at", String(iatUnix)]);
      expect({ status, against, stdout, runtime: /this runtime/i.test(stderr) }).toEqual({ ...UNJUDGED, runtime: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the source", () => {
  /** Each `catch` round an `await` that does not ask of an algorithm, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "attestation/copies.ts: nothing ×2": "hashes a record: SHA-256, which every WebCrypto has",
    "attestation/declared.ts: contentId = null;": "hashes a record",
    'attestation/declared.ts: problems.push({ code: "RECEIPT_NOT_A_RECEIPT", message: (typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("what was presented as the receipt has a payload that does not read") : "" });': "hashes a record",
    "attestation/page.ts: return null;": "opens what was sealed: AES-GCM and SHA-256, which every WebCrypto has",
    "batch/beacon.ts: problems.push(`block ${stampHeight + k}: ${plain(e)}`);": "hashes a block's header",
    "batch/beacon.ts: problems.push(`the stamp cannot be read: ${plain(e)}`);": "reads and hashes a stamp",
    "batch/beacon.ts: return `the coinbase cannot be checked: ${plain(e)}`;": "hashes a transaction",
    "batch/beacon.ts: return `the draw block's first transaction cannot be read: ${plain(e)}`;": "hashes a transaction",
    "batch/items.ts: return false;": "hashes an item's leaf",
    "batch/verify.ts: problems.push(e instanceof Error ? e.message : String(e));": "hashes the draw's seed",
    "exchange/predicate.ts: return \"\";": "hashes a record",
    "exchange/session.ts: .catch return prev;": "hashes a line that is held already",
    "exchange/session.ts: included = false;": "hashes a path",
    "exchange/session.ts: return false;": "hashes a line's commitment",
    "holder/gzip.ts: .catch nothing": "a stream being let go",
    "holder/record-id.ts: nothing ×2": "hashes a record",
    'holder/status-list.ts: const why = err instanceof AttestError ? `: ${err.message.replace(/^\\[[A-Z_]+\\]\\s*/, "")}` : "";': "unpacks a list whose signature has been judged",
    "holder/status-list.ts: out.push({ url, envelope: null, error: e instanceof Error ? e.message : String(e) });": "fetches a list and judges nothing",
    "log/audit.ts: consistentWithPrevious = false;": "hashes a path",
    "log/proofs.ts: included = false;": "hashes a path",
    "witness/index.ts: errors.push(`${base}: ${errMsg(e)}`);": "asks a public log and judges nothing",
    'witness/index.ts: return noneWitness("witness-unreachable", payload.merkleRootHex);': "asks a public log and judges nothing",
    "witness/index.ts: try {": "asks a public log and judges nothing",
    "witness/ots.ts: notes.push(`${name}: ${wordsOf(e)}`);": "asks a calendar and judges nothing",
    "witness/ots.ts: problems.push(`block ${a.height}: ${e instanceof Error ? e.message : String(e)}`);": "hashes a block's header",
    'witness/ots.ts: return verdict("invalid", false, "nobody", `cannot read the proof: ${e instanceof Error ? e.message : String(e)}`);': "reads and hashes a proof",
    "witness/ots.ts: return { base, error: wordsOf(e) };": "asks a calendar and judges nothing",
    'witness/rfc3161.ts: return { kind: "rfc3161", state: "invalid", timeUnix: null, digestOk: false, by: "nobody", detail: e instanceof Error ? e.message : String(e) };': "reads a token and hashes it: its signature is openssl's to check",
  };
  /** What starts `openssl`, a program and no WebCrypto; and the command line, which prints what it caught in the error's own words and ends with exit 2. */
  const NO_WEBCRYPTO = /^(?:bin\/openssl\.ts: |witness\/verdict\.ts: signatureVerified = |bin\/attest\.ts: (?:\.catch die\(2, |if \(e instanceof TamperError\) \{$))/;

  it("no `catch` takes a missing algorithm for a fault of what it reads, but the ones named here with their reason", () => {
    const untold = untoldOfAnAlgorithmUnder(join(import.meta.dir, "..", "src"));
    expect(untold.filter((place) => !NO_WEBCRYPTO.test(place))).toEqual(Object.keys(LEFT).sort());
  });

  it("the guard bites", () => {
    const told = "async function f() {\n  try {\n    await x();\n  } catch (err) {\n    rethrowIfOutOfRoom(err);\n    if (isAlgorithmUnsupported(err)) throw err;\n    return false;\n  }\n}";
    expect(untoldOfAnAlgorithmIn(told)).toEqual([]);
    expect(untoldOfAnAlgorithmIn(told.replace("isAlgorithmUnsupported(err)", "false"))).toEqual(["if (false) throw err;"]);
    expect(untoldOfAnAlgorithmIn("async function f() {\n  try {\n    return await x();\n  } catch {\n    return false;\n  }\n}")).toEqual(["return false;"]);
    // Nothing awaited, nothing a missing algorithm can throw from: a promise left for another to await is not caught here.
    expect(untoldOfAnAlgorithmIn("function f() {\n  try {\n    return JSON.parse(x);\n  } catch {\n    return null;\n  }\n}")).toEqual([]);
    expect(untoldOfAnAlgorithmIn("function f() {\n  try {\n    return list.map(async (a) => await x(a));\n  } catch {\n    return null;\n  }\n}")).toEqual([]);
    expect(untoldOfAnAlgorithmIn("await y().catch(() => null);")).toEqual([".catch null"]);
    expect(untoldOfAnAlgorithmIn('await y().catch((e: unknown) => rethrowIfUnavailable(e, "P-256"));')).toEqual([]);
  });

  it("the seam itself: one algorithm is not there, the other is, and the real reader comes back", async () => {
    const real = crypto.subtle.importKey;
    const asks: readonly Lacking[] = ["Ed25519", "P-256"];
    const made = async (alg: Lacking) => {
      const raw = alg === "Ed25519" ? (await generateKeyPair()).publicKey : new Uint8Array(await crypto.subtle.exportKey("raw", ((await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair).publicKey));
      return () => crypto.subtle.importKey("raw", raw as unknown as BufferSource, alg === "Ed25519" ? { name: "Ed25519" } : { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]).then(() => "read", (e: DOMException) => e.name);
    };
    const said: string[] = [];
    for (const gone of asks) for (const asked of asks) said.push(`${gone} gone, ${asked}: ${await lacking(gone, await made(asked))}`);
    expect(said).toEqual(["Ed25519 gone, Ed25519: NotSupportedError", "Ed25519 gone, P-256: read", "P-256 gone, Ed25519: read", "P-256 gone, P-256: NotSupportedError"]);
    expect(crypto.subtle.importKey === real).toBe(true);
  });
});
