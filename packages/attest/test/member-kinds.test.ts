/**
 * KS-A1d (ADR-0050's note *KS-A1d* of 2026-12-24): a member that is not the kind its reader expects never ends a check.
 *
 * JSON holds values JavaScript cannot write as text: `{"toString":1}` has a `toString` that is no function, so
 * `String(value)`, a template and `value in table` each throw for it. A reader that promises a report gives one, by the
 * code it already had for what it cannot read.
 *
 * Every token and record here is signed, by keys made for the test: a stranger can sign with a key of their own.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { ATTESTATION_VCT, openPage, openRecordCommitment, shownOnPage, type CommitmentInput, type PageParts } from "../src/attestation";
import { bytesToHex } from "../src/chain";
import { parseIndusToken, publicKeyFromJwks, verifyIndusToken, verifyIndusTokenWithJwks, type Jwks } from "../src/compat/indus-token";
import { verifyCountersignBundle, type CountersignBundle } from "../src/countersign";
import { signEnvelope } from "../src/dsse";
import { bytesToBase64Url, signRaw } from "../src/ed25519";
import { AttestError } from "../src/errors";
import { PREDICATE_VCT, THANK_YOU_VCT, acceptPresentationOnce, createNonceRegistry, validateAsk, verifyPredicatePresentation, verifyRedemption, verifySessionReceipt, verifyThankYou, type VerifyPredicateOptions } from "../src/exchange";
import {
  DST_STATUS_LIST,
  STATUS_LIST_FORMAT,
  checkStatus,
  createStatusBitstring,
  encodeStatusList,
  makeKeyResolver,
  recordIdOf,
  verifyHeldRecord,
  verifyHolderExport,
  verifyStatusList,
  type HeldRecord,
  type HolderExport,
  type HolderExportReport,
} from "../src/holder";
import { DST_LOG_CHECKPOINT, auditLog, describeLog, isLogEntry, logEntryFaults, logLeafHash, rebuildFromEntries, verifyCheckpoint, verifyLogInclusion, type LogEntry, type LogFiles } from "../src/log";
import { jwkOf, linkabilityBetween, verifySdJwt, type SdJwtReport } from "../src/sd-jwt";
import { draftHelperClaim, signHelperSet, verifyKeyClaim, verifySuccessionSet, type KeyClaim, type SuccessionSigner } from "../src/succession";

const T = 1_790_294_400;
const DAY = 86_400;
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1d-kinds-000001";
const resolveKey = makeKeyResolver(new Map(), new Map());
const enc = new TextEncoder();
const b64 = (text: string): string => bytesToBase64Url(enc.encode(text));
const digestOf = async (s: string): Promise<string> => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
const vector = (...at: readonly string[]): unknown => JSON.parse(readFileSync(join(import.meta.dir, "vectors", ...at), "utf8"));

/** JSON values that are no string, by what each is. The first three cannot be written as text at all. */
const NO_STRING: Readonly<Record<string, string>> = {
  "an object whose toString is no function": '{"toString":1}',
  "an object with neither way to a text": '{"toString":1,"valueOf":1}',
  "a list of such objects": '[{"toString":1},{"toString":1}]',
  "an object": "{}",
  "a list": '["EdDSA"]',
  "a number": "1",
  "a number past every double": "1e999",
  "a boolean": "true",
  "null": "null",
};
/** Names every object has without being given them: a table asked for one of these must say it holds none. */
const INHERITED = ["toString", "constructor", "valueOf", "hasOwnProperty", "isPrototypeOf", "__proto__"] as const;

let issuer: KashKeyPair;
let holder: KashKeyPair;
beforeAll(async () => {
  [issuer, holder] = await Promise.all([generateKeyPair(), generateKeyPair()]);
});

/* ── a token ───────────────────────────────────────────────────────────── */

/** The members of a JSON object, each its own JSON text; null leaves one out. */
type Members = Readonly<Record<string, string | null>>;
const jsonOf = (members: Members): string => `{${Object.entries(members).flatMap(([name, text]) => (text === null ? [] : [`${JSON.stringify(name)}:${text}`])).join(",")}}`;
/** A compact JWS over two JSON texts, as they are written. */
async function jws(header: string, payload: string, k: KashKeyPair): Promise<string> {
  const head = `${b64(header)}.${b64(payload)}`;
  return `${head}.${bytesToBase64Url(await signRaw(enc.encode(head), k.privateKey, k.publicKey))}`;
}
async function credential(over: { readonly header?: Members; readonly payload?: Members } = {}): Promise<string> {
  const header = { alg: '"EdDSA"', typ: '"dc+sd-jwt"', ...over.header };
  const payload = { iss: `"${deriveDid(issuer.publicKey)}"`, iat: `${T}`, exp: `${T + DAY}`, vct: '"https://practice.invalid/vct/kinds/1"', cnf: JSON.stringify({ jwk: jwkOf(holder.publicKey) }), ...over.payload };
  return `${await jws(jsonOf(header), jsonOf(payload), issuer)}~`;
}
/** The credential presented: bound to its holder's key, this audience and this nonce. */
async function presented(token: string, header: Members = {}): Promise<string> {
  const payload = { iat: `${T}`, aud: `"${AUD}"`, nonce: `"${NONCE}"`, sd_hash: `"${await digestOf(token)}"` };
  return token + (await jws(jsonOf({ alg: '"EdDSA"', typ: '"kb+jwt"', ...header }), jsonOf(payload), holder));
}
const read = (token: string): Promise<SdJwtReport> =>
  token.endsWith("~") ? verifySdJwt(token, { resolveKey, requireKeyBinding: false, nowSec: T }) : verifySdJwt(token, { resolveKey, requireKeyBinding: true, audience: AUD, nonce: NONCE, nowSec: T });
const verdict = (r: SdJwtReport) => ({ ok: r.ok, reason: r.reason, nothingRead: r.claims === null && r.issuer === null });

describe("a token whose header's alg or kid is no string", () => {
  test("is MALFORMED_SD_JWT, held or presented, signed or not: a report, with nothing read", async () => {
    for (const member of ["alg", "kid"]) {
      for (const [kind, json] of Object.entries(NO_STRING)) {
        const held = await credential({ header: { [member]: json } });
        for (const token of [held, await presented(held), held.replace(/[^.~]+~$/, "AAAA~")]) {
          expect({ member, kind, ...verdict(await read(token)) }).toEqual({ member, kind, ok: false, reason: "MALFORMED_SD_JWT", nothingRead: true });
        }
      }
    }
  });

  test("a header with none of either, and one with a string that will not do, keep the answers they had", async () => {
    const reasonOf = async (header: Members) => (await read(await credential({ header }))).reason;
    expect(await reasonOf({ kid: null })).toBe(null);
    expect(await reasonOf({ alg: null })).toBe("ALG_UNSUPPORTED");
    for (const name of ["none", "eddsa", "", ...INHERITED]) {
      expect({ name, alg: await reasonOf({ alg: `"${name}"` }), kid: await reasonOf({ kid: `"${name}"` }) }).toEqual({ name, alg: "ALG_UNSUPPORTED", kid: "KID_NOT_ISSUER" });
    }
  });

  test("every reader that rests on that one answers too", async () => {
    const at = { resolveKey, nowSec: T };
    const to = { ...at, audience: AUD, nonce: NONCE };
    for (const member of ["alg", "kid"]) {
      const held = await credential({ header: { [member]: '{"toString":1}' } });
      const shown = await presented(held);
      const answers = {
        thankYou: (await verifyThankYou(held, at)).sdJwt.reason,
        redemption: (await verifyRedemption(shown, to)).sdJwt.reason,
        predicate: (await verifyPredicatePresentation(shown, to)).sdJwt.reason,
        once: (await acceptPresentationOnce(shown, createNonceRegistry(), { ...to, requireKeyBinding: true })).reason,
      };
      expect({ member, ...answers }).toEqual({ member, thankYou: "MALFORMED_SD_JWT", redemption: "MALFORMED_SD_JWT", predicate: "MALFORMED_SD_JWT", once: "MALFORMED_SD_JWT" });
    }
  });
});

describe("a key binding whose header's alg is no string", () => {
  test("is KEY_BINDING_INVALID, as any other alg that will not do", async () => {
    const held = await credential();
    expect((await read(await presented(held))).reason).toBe(null);
    for (const alg of [...Object.values(NO_STRING), null, '"none"', '"toString"']) {
      const r = await read(await presented(held, { alg }));
      expect({ alg, ok: r.ok, reason: r.reason, bound: r.keyBinding.signatureOk }).toEqual({ alg, ok: false, reason: "KEY_BINDING_INVALID", bound: false });
    }
  });
});

describe("what two presentations share", () => {
  test("a status entry is compared as it is written: the same list and place, whatever each holds, and nothing else", async () => {
    const withStatus = (list: string, index: string) => credential({ payload: { credentialStatus: jsonOf({ statusListCredential: list, statusListIndex: index }) } });
    const same = async (a: readonly [string, string], b: readonly [string, string]) => (await linkabilityBetween(await withStatus(...a), await withStatus(...b))).some((c) => c.kind === "status-index");
    const list = '"https://practice.invalid/status/1"';
    expect(await same([list, '"7"'], [list, '"7"'])).toBe(true);
    expect(await same([list, '"7"'], [list, '"8"'])).toBe(false);
    for (const json of Object.values(NO_STRING)) {
      expect({ json, same: await same([json, '"7"'], [json, '"7"']), other: await same([json, '"7"'], [list, '"7"']), place: await same([list, json], [list, '"7"']) }).toEqual({ json, same: true, other: false, place: false });
    }
    // Two entries that only run together the same way are two.
    expect(await same(['"https://practice.invalid/a#1"', '"2"'], ['"https://practice.invalid/a"', '"1#2"'])).toBe(false);
  });
});

/* ── a session receipt, an ask, a key claim ────────────────────────────── */

describe("a session receipt's profile", () => {
  const session = vector("exchange", "session-receipt-complete.v1.json") as object;
  const faultsOf = async (profile: unknown) => {
    const r = await verifySessionReceipt({ ...session, profile }, { nowSec: T });
    return { ok: r.ok, faults: r.faults.map((f) => f.fault) };
  };
  test("no string, or not there at all: MALFORMED_RECEIPT", async () => {
    for (const [kind, json] of [...Object.entries(NO_STRING), ["not there", null] as const]) {
      expect({ kind, ...(await faultsOf(json === null ? undefined : (JSON.parse(json) as unknown))) }).toEqual({ kind, ok: false, faults: ["MALFORMED_RECEIPT"] });
    }
  });
  test("a string that names no profile, one of every object's own names too: PROFILE_VIOLATION", async () => {
    for (const profile of ["a coffee", "", ...INHERITED]) expect({ profile, ...(await faultsOf(profile)) }).toEqual({ profile, ok: false, faults: ["PROFILE_VIOLATION"] });
  });
});

describe("an ask's title", () => {
  test("no string: a SHAPE violation there, and nothing else is said of the ask", () => {
    const ask = vector("exchange", "asks", "valid.json") as object;
    expect(validateAsk(ask).violations).toEqual([]);
    for (const [kind, json] of Object.entries(NO_STRING)) {
      expect({ kind, said: validateAsk({ ...ask, title: JSON.parse(json) as unknown }).violations.map((v) => [v.rule, v.path]) }).toEqual({ kind, said: [["SHAPE", "$.title"]] });
    }
  });
});

describe("a key claim", () => {
  const exported = vector("holder", "holder-export.v1.json") as HolderExport;
  const readExport = (e: unknown): Promise<HolderExportReport> => verifyHolderExport(e, { pinnedPublishers: [], nowSec: T });
  /** One claim on each path, each good. */
  async function claims(): Promise<readonly KeyClaim[]> {
    const signer = (k: KashKeyPair): SuccessionSigner => ({ alg: "ed25519", did: deriveDid(k.publicKey), privateKey: k.privateKey });
    const [prior, successor, ...helpers] = await Promise.all(Array.from({ length: 5 }, () => generateKeyPair()));
    const helperSet = await signHelperSet({ subject: signer(prior!), helpers: helpers.map((h) => deriveDid(h.publicKey)), need: 2, sequence: 1, issuedAtUnix: T });
    return [exported.keySuccession[0]!, await draftHelperClaim({ helperSet, successor: signer(successor!), claimedAtUnix: T + 1 })];
  }

  test("whose priorDid or successorDid is no string is MALFORMED_CLAIM, on either path, and the report says that name as empty", async () => {
    for (const claim of await claims()) {
      for (const member of ["priorDid", "successorDid"] as const) {
        for (const [kind, json] of Object.entries(NO_STRING)) {
          const r = await verifyKeyClaim({ ...claim, body: { ...claim.body, [member]: JSON.parse(json) as unknown } } as unknown as KeyClaim);
          expect({ kind, member, ok: r.ok, reason: r.reason, said: r[member] }).toEqual({ kind, member, ok: false, reason: "MALFORMED_CLAIM", said: "" });
        }
      }
    }
  });

  test("that is no object at all is one bad claim: the others are judged as they were, and so is the rest of a wallet", async () => {
    const [good] = await claims();
    const alone = await verifySuccessionSet([good!]);
    const plain = await readExport(exported);
    for (const json of [...Object.values(NO_STRING), '"a claim"']) {
      const bad = JSON.parse(json) as KeyClaim;
      const r = await verifySuccessionSet([bad, good!]);
      expect({ json, ok: r.ok, reasons: r.claims.map((c) => c.reason), good: r.claims[1] }).toEqual({ json, ok: false, reasons: ["MALFORMED_CLAIM", null], good: alone.claims[0] });
      const w = await readExport({ ...exported, keySuccession: [bad, ...exported.keySuccession] });
      expect({ json, reasons: w.reasons, records: w.records }).toEqual({ json, reasons: ["KEY_CLAIM_INVALID"], records: plain.records });
    }
  });

  test("carried in a countersigned bundle, a claim that does not read is the claim's fault and not the bundle's", async () => {
    const bundle = vector("held-honest", "client-sign-off.bundle.json") as CountersignBundle;
    const [good] = await claims();
    const plain = await verifyCountersignBundle(bundle);
    for (const [kind, json] of Object.entries(NO_STRING)) {
      const bad = { ...good!, body: { ...good!.body, priorDid: JSON.parse(json) as unknown } } as unknown as KeyClaim;
      const r = await verifyCountersignBundle({ ...bundle, keyClaims: [bad] });
      expect({ kind, ok: r.ok, reason: r.reason, claims: r.keyClaims.map((c) => c.reason), acceptances: r.acceptances }).toEqual({ kind, ok: false, reason: "KEY_CLAIM_INVALID", claims: ["MALFORMED_CLAIM"], acceptances: plain.acceptances });
    }
  });
});

/* ── a held record ─────────────────────────────────────────────────────── */

describe("a held record that does not read", () => {
  const exported = vector("holder", "holder-export.v1.json") as HolderExport;
  const readExport = (e: unknown): Promise<HolderExportReport> => verifyHolderExport(e, { pinnedPublishers: [], nowSec: T });
  const ofKind = (kind: string) => exported.records.find((r) => r.artifact.kind === kind)!;
  const KINDS = ["dsse", "countersign-bundle", "kash-event", "indus-token", "sd-jwt", "session-receipt", "a kind of its own"];
  const { manifest, artifact } = ofKind("kash-event");
  /** A number JSON may hold and no double can: read as Infinity, which has no canonical form, so nothing that holds it can be named. */
  const tooBig = JSON.parse("1e999") as unknown;
  const BROKEN: Readonly<Record<string, unknown>> = {
    ...Object.fromEntries(KINDS.map((kind) => [`an artifact with no value, of the kind ${kind}`, { manifest, artifact: { kind } }])),
    "an artifact with nothing in it": { manifest, artifact: {} },
    "an artifact that is no object": { manifest, artifact: 5 },
    "an artifact that is a text": { manifest, artifact: "x" },
    "an artifact that is a list": { manifest, artifact: [artifact] },
    "an artifact that is null": { manifest, artifact: null },
    "a record with no artifact": { manifest },
    "a record with nothing in it": {},
    "a record that is a number": 5,
    "a record that is a text": "x",
    "a record that is a list": [ofKind("kash-event")],
    "a record that is null": null,
    // Signed, and its signature checks: the number stands beside what was signed.
    "a value that holds a number no double can": { manifest, artifact: { ...artifact, value: { ...(artifact.value as object), more: tooBig } } },
  };

  test("is one bad record, by the code it had, and never stops the rest of a wallet from being judged (AU-3, A7-04)", async () => {
    const plain = await readExport(exported);
    expect(plain.reasons).toEqual([]);
    for (const [what, bad] of Object.entries(BROKEN)) {
      const r = await readExport({ ...exported, records: [bad, ...exported.records] });
      const [first, ...rest] = r.records;
      expect({ what, reasons: r.reasons, first: first!.reasons.filter((x) => x === "MALFORMED_ARTIFACT"), at: first!.reasons[0], id: first!.recordId, signed: first!.signatureOk }).toEqual({
        what,
        reasons: ["RECORD_INVALID"],
        first: ["MALFORMED_ARTIFACT"],
        at: "MALFORMED_ARTIFACT",
        id: "",
        signed: false,
      });
      expect(rest).toEqual([...plain.records]);
    }
  });

  test("at a wallet's handoff, where one record is judged alone, it is the same", async () => {
    const ctx = { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: T, exportedAtUnix: null };
    for (const [what, bad] of Object.entries(BROKEN)) {
      const r = await verifyHeldRecord(bad as HeldRecord, ctx);
      expect({ what, ok: r.ok, at: r.reasons[0], id: r.recordId }).toEqual({ what, ok: false, at: "MALFORMED_ARTIFACT", id: "" });
    }
  });

  test("two of them are two bad records, and not one record twice; one record twice is still said", async () => {
    const [one, other] = [BROKEN["an artifact with no value, of the kind dsse"], BROKEN["a record that is null"]];
    expect((await readExport({ ...exported, records: [one, other, one, ...exported.records] })).reasons).toEqual(["RECORD_INVALID"]);
    expect((await readExport({ ...exported, records: [...exported.records, exported.records[0]] })).reasons).toEqual(["DUPLICATE_RECORD"]);
  });

  test("a manifest whose status holds such a number is MALFORMED_MANIFEST: it is not compared, and its artifact is read", async () => {
    const good = ofKind("dsse");
    const plain = await readExport({ ...exported, records: [good] });
    const r = await readExport({ ...exported, records: [{ ...good, manifest: { ...good.manifest, status: { statusListIndex: tooBig } } }] });
    expect({ reasons: r.reasons, record: r.records[0]!.reasons, signed: r.records[0]!.signatureOk, id: r.records[0]!.recordId }).toEqual({ reasons: ["RECORD_INVALID"], record: ["MALFORMED_MANIFEST"], signed: true, id: plain.records[0]!.recordId });
  });
});

/* ── a time no date can hold ───────────────────────────────────────────── */

/** The last whole second a Date holds, and times JSON holds and no Date does: written as a date, each throws. */
const LAST_SECOND = 8_640_000_000_000;
const NO_DATE = [LAST_SECOND + 1, Number.MAX_SAFE_INTEGER, 1e300];
const signer = (k: KashKeyPair) => ({ keyid: deriveDid(k.publicKey), privateKey: k.privateKey, publicKey: k.publicKey });
const signed = (payload: unknown, type: string) => signEnvelope(payload, type, signer(issuer), { canonical: true });

test("the times these tests use are what they are said to be", () => {
  expect(new Date(LAST_SECOND * 1000).toISOString()).toBe("+275760-09-13T00:00:00.000Z");
  for (const t of [...NO_DATE, ...NO_DATE.map((x) => -x)]) expect(() => new Date(t * 1000).toISOString()).toThrow(RangeError);
});

describe("a status list whose issuedAtUnix no date can hold", () => {
  const LIST = "https://practice.invalid/status/1";
  const list = async (issuedAtUnix: number) =>
    signed({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: LIST, issuer: deriveDid(issuer.publicKey), statusPurpose: "revocation", encodedList: await encodeStatusList(createStatusBitstring()), issuedAtUnix, validUntilUnix: null }, DST_STATUS_LIST);

  test("is MALFORMED_STATUS_LIST; the last second one can is read, and said", async () => {
    for (const at of [...NO_DATE, ...NO_DATE.map((x) => -x)]) {
      const r = await verifyStatusList(await list(at), { resolveKey, nowSec: T });
      expect({ at, ok: r.ok, reason: r.reason }).toEqual({ at, ok: false, reason: "MALFORMED_STATUS_LIST" });
    }
    const entry = { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListCredential: LIST, statusListIndex: "7" } as const;
    for (const at of [LAST_SECOND, -LAST_SECOND]) {
      const r = await verifyStatusList(await list(at), { resolveKey, nowSec: T });
      expect({ ok: r.ok, text: checkStatus(entry, [r], { nowSec: T }).text }).toEqual({ ok: true, text: expect.stringContaining(new Date(at * 1000).toISOString().slice(0, 13)) });
    }
  });

  test("in a wallet, it is that list's fault: the record that names it has no verdict from it, and every other is judged", async () => {
    const exported = vector("holder", "holder-export.v1.json") as HolderExport;
    const listed = exported.records.findIndex((r) => r.manifest.status !== null);
    const named = exported.records[listed]!.manifest.status!.statusListCredential;
    const bad = await signed({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: named, issuer: deriveDid(issuer.publicKey), statusPurpose: "revocation", encodedList: await encodeStatusList(createStatusBitstring()), issuedAtUnix: 1e300, validUntilUnix: null }, DST_STATUS_LIST);
    const r = await verifyHolderExport({ ...exported, statusLists: [bad] }, { pinnedPublishers: [], nowSec: T });
    expect({ reasons: r.reasons, records: r.records.map((x) => x.ok), state: r.records[listed]!.status.state }).toEqual({ reasons: ["STATUS_LIST_INVALID"], records: exported.records.map(() => true), state: "unknown" });
  });

  test("a record's own expiry that no date can hold is still an expiry, said as the number it is", () => {
    for (const at of NO_DATE) {
      const v = checkStatus(null, [], { nowSec: T, recordExpiresAtUnix: -at });
      expect({ at, state: v.state, asOf: v.asOfUnix, says: v.text.includes(String(-at)) }).toEqual({ at, state: "expired", asOf: -at, says: true });
    }
  });
});

/* ── the trust log ─────────────────────────────────────────────────────── */

describe("the trust log", () => {
  const HASH = "ab".repeat(32);
  const logId = (): string => `${deriveDid(issuer.publicKey)}/log/kinds`;
  const attested = (more: object = {}): LogEntry => ({ v: 1, kind: "attestation", issuer: deriveDid(issuer.publicKey), salted: HASH, claimedAtUnix: T - 100, ...more }) as LogEntry;
  const headOf = async (entry: LogEntry, timestampUnix: number) =>
    signed({ format: "kashscript-log-checkpoint/1", logId: logId(), treeSize: 1, rootHash: bytesToHex(await logLeafHash(entry)), timestampUnix, previous: null }, DST_LOG_CHECKPOINT);
  const proofOf = (entry: unknown, checkpoint: unknown) => ({ format: "kashscript-log-inclusion/1", logId: logId(), entry, leafIndex: 0, treeSize: 1, path: [], checkpoint, witnesses: [] });

  test("a checkpoint whose time no date can hold is MALFORMED_CHECKPOINT, and a proof that rests on one says so", async () => {
    const plain = await headOf(attested(), LAST_SECOND);
    expect([(await verifyCheckpoint(plain)).reason, (await verifyLogInclusion(proofOf(attested(), plain))).reason]).toEqual([null, null]);
    for (const at of NO_DATE) {
      const head = await headOf(attested(), at);
      const [c, p] = [await verifyCheckpoint(head), await verifyLogInclusion(proofOf(attested(), head))];
      expect({ at, head: c.reason, proof: p.reason, why: p.checkpoint?.reason }).toEqual({ at, head: "MALFORMED_CHECKPOINT", proof: "CHECKPOINT_INVALID", why: "MALFORMED_CHECKPOINT" });
    }
  });

  test("an entry holds no member that every object has a name for: each is refused by its name, whatever it carries, in all four kinds", async () => {
    const iss = deriveDid(issuer.publicKey);
    const entries: readonly LogEntry[] = [
      attested(),
      { v: 1, kind: "trust-list", listId: `${iss}/trust/1`, publisher: iss, version: 1, issuedAtUnix: T, sha256: HASH },
      { v: 1, kind: "status-list", id: "https://practice.invalid/status/1", issuer: iss, statusPurpose: "revocation", issuedAtUnix: T, sha256: HASH },
      { v: 1, kind: "issuer-key", issuerId: iss, keyid: iss, alg: "Ed25519", action: "added", atUnix: T, listId: `${iss}/trust/1`, listVersion: 1 },
    ];
    for (const entry of entries) {
      expect(logEntryFaults(entry)).toEqual([]);
      for (const name of INHERITED) {
        for (const json of ['"a person\'s name"', "1", "null", "1e999", '{"record":"whole"}']) {
          // Parsed, as a file is: assigned, a member named __proto__ would become the entry's prototype instead.
          const more = JSON.parse(`${JSON.stringify(entry).slice(0, -1)},"${name}":${json}}`) as unknown;
          expect({ kind: entry.kind, name, json, faults: logEntryFaults(more).map((f) => [f.code, f.path]), admitted: isLogEntry(more) }).toEqual({ kind: entry.kind, name, json, faults: [["EXTRA_FIELD", name]], admitted: false });
        }
      }
    }
    const more = JSON.parse(`${JSON.stringify(attested()).slice(0, -1)},"toString":1e999}`) as unknown;
    const proof = await verifyLogInclusion(proofOf(more, await headOf(attested(), T)));
    const rebuilt = await rebuildFromEntries([more]);
    expect([proof.reason, rebuilt.ok, rebuilt.refused.length]).toEqual(["ENTRY_REFUSED", false, 1]);
  });

  test("an audit is a report whatever the log's descriptor claims it started, and whatever stands where a witness should", async () => {
    const entry = attested({ backfilled: true });
    const files = async (startedAtUnix: number, witnesses: unknown = []) => {
      const descriptor = { ...describeLog({ logId: logId(), startedAtUnix: T }), startedAtUnix };
      return { descriptor, entries: [entry], checkpoints: [await headOf(entry, T)], witnesses } as LogFiles;
    };
    expect((await auditLog(await files(T))).faults).toEqual([]);
    for (const at of [-LAST_SECOND - 1, -Number.MAX_SAFE_INTEGER]) {
      expect({ at, faults: (await auditLog(await files(at))).faults.map((f) => f.code) }).toEqual({ at, faults: ["DESCRIPTOR_MALFORMED"] });
    }
    expect((await auditLog(await files(T, [null, 5]))).faults).toEqual([]);
  });
});

/* ── a thank-you, and a predicate ──────────────────────────────────────── */

describe("a thank-you", () => {
  test("whose act does not read is ANSWER_CARRIED, and the report names no act; one that says more than its act still names it", async () => {
    const verify = async (what: string) => verifyThankYou(await credential({ payload: { vct: `"${THANK_YOU_VCT}"`, for: what, value: '"one cup"', redeemAt: '"the front desk"' } }), { resolveKey, nowSec: T });
    const good = await verify('{"act":"answered-ask","ask":"an ask"}');
    expect({ ok: good.ok, for: good.for }).toEqual({ ok: true, for: { act: "answered-ask", ask: "an ask" } });
    for (const [kind, json] of Object.entries(NO_STRING)) {
      for (const what of [`{"act":${json},"ask":"an ask"}`, `{"act":"answered-ask","ask":${json}}`, `{"act":"confirmed-session","session":${json}}`, json]) {
        const r = await verify(what);
        expect({ kind, what, reason: r.reason, for: r.for }).toEqual({ kind, what, reason: "ANSWER_CARRIED", for: null });
      }
    }
    const more = await verify('{"act":"confirmed-session","session":"a session","reply":{"toString":1}}');
    expect({ reason: more.reason, session: (more.for as { session?: unknown } | null)?.session }).toEqual({ reason: "ANSWER_CARRIED", session: "a session" });
  });
});

describe("a predicate", () => {
  const RULE = '"id":"a rule","hash":"00"';
  const shown = async (rule: string, more: Members = {}, opts: Partial<VerifyPredicateOptions> = {}) => {
    const predicate = `{"kind":"stay.completed/1","answer":true,"rule":{${rule}},"window":{"from":"2026-01-01T00:00:00Z","to":"2026-09-01T00:00:00Z"}}`;
    return verifyPredicatePresentation(await presented(await credential({ payload: { vct: `"${PREDICATE_VCT}"`, predicate, ...more } })), { resolveKey, audience: AUD, nonce: NONCE, nowSec: T, ...opts });
  };

  test("whose rule's version is there and no string is PREDICATE_MALFORMED, and none is read; not there, or empty, stays RULE_VERSION_MISSING", async () => {
    const good = await shown(`${RULE},"version":"1"`);
    expect({ ok: good.ok, version: good.predicate?.rule.version }).toEqual({ ok: true, version: "1" });
    for (const [kind, json] of Object.entries(NO_STRING)) {
      const r = await shown(`${RULE},"version":${json}`);
      expect({ kind, reason: r.reason, predicate: r.predicate }).toEqual({ kind, reason: "PREDICATE_MALFORMED", predicate: null });
    }
    expect([(await shown(RULE)).reason, (await shown(`${RULE},"version":""`)).reason]).toEqual(["RULE_VERSION_MISSING", "RULE_VERSION_MISSING"]);
  });

  test("a record handed over beside it that is none, or that no hash can name, is ATTACHMENT_NOT_BOUND: not even to a hash the holder disclosed as empty", async () => {
    const real = { kind: "dsse", value: { any: "record" } };
    const id = await recordIdOf(real);
    const attach = async (records: readonly unknown[], restsOn = JSON.stringify([id, ""])) =>
      shown(`${RULE},"version":"1"`, { restsOn }, { attachedRecords: records as NonNullable<VerifyPredicateOptions["attachedRecords"]> });
    expect([(await attach([real])).ok, (await attach([real])).attachments]).toEqual([true, [{ recordId: id, bound: true }]]);
    let deep: unknown = 1;
    for (let i = 0; i < 100; i++) deep = { n: deep };
    for (const odd of [undefined, null, 1, true, "x", [], {}, { kind: "dsse" }, { kind: "dsse", value: Number.POSITIVE_INFINITY }, { kind: "dsse", value: { n: Number.POSITIVE_INFINITY } }, { kind: "dsse", value: deep }]) {
      const r = await attach([odd, real]);
      expect({ odd, reason: r.reason, attachments: r.attachments }).toEqual({ odd, reason: "ATTACHMENT_NOT_BOUND", attachments: [{ recordId: "", bound: false }, { recordId: id, bound: true }] });
    }
  });
});

/* ── an attestation copy, and its page ─────────────────────────────────── */

describe("an attestation copy", () => {
  const COPY: Members = { vct: `"${ATTESTATION_VCT}"`, attestation: '{"kind":"receipt","outcome":"accepted"}' };
  const copy = (over: Members) => credential({ payload: { ...COPY, ...over } });
  const page = (parts: unknown) => openPage(parts as PageParts, { nowSec: T });

  test("that says no end, or one no date can hold, is none: no view is given of it, on its own or on a page", async () => {
    for (const exp of [null, ...NO_DATE.map(String)]) {
      const held = await copy({ exp });
      for (const r of [await shownOnPage(held, [], { nowSec: T }), await page({ copy: held, fragment: "", artefact: "" })]) {
        expect({ exp, ok: r.ok, reason: r.reason, view: r.view, shown: r.shown }).toEqual({ exp, ok: false, reason: "NOT_AN_ATTESTATION_COPY", view: null, shown: null });
        expect(r.why).toStartWith("not an attestation copy");
      }
    }
    expect((await shownOnPage(await copy({ exp: String(LAST_SECOND) }), [], { nowSec: T })).view?.expiresAt).toBe("+275760-09-13T00:00:00Z");
  });

  test("whose members are not what a view says they are is none: a class or a claim that is no text is shown by nobody", async () => {
    const WHOLE: Members = {
      attestation: '{"kind":"receipt","outcome":"accepted","profile":"booking.delivered/1","grade":1,"practice":true}',
      reference: '{"kind":"agreement","sha256":"00"}', statement: '"words"', claimedAt: '"2026-09-25T00:00:00Z"', mandate: '{"id":"a mandate"}', supersedes: '"00"', contests: '"00"',
      reasons: '["one"]', record: `"${"ab".repeat(32)}"`, credentialStatus: '{"statusListIndex":"1"}',
    };
    const view = (await shownOnPage(await copy(WHOLE), [], { nowSec: T })).view;
    expect(view as unknown).toEqual({ issuer: deriveDid(issuer.publicKey), expiresAt: "2026-09-26T00:00:00Z", ...(JSON.parse(WHOLE.attestation!) as object), ...Object.fromEntries(Object.entries(WHOLE).filter(([name]) => name !== "attestation").map(([name, text]) => [name, JSON.parse(text!) as unknown])) });
    const head = (over: Members) => jsonOf({ kind: '"receipt"', outcome: '"accepted"', ...over });
    const NONE = '{"toString":1}';
    const cases: readonly Members[] = [
      ...[null, "null", "[]", "1", '"receipt"', "{}", head({ kind: null }), head({ outcome: null }), ...["kind", "outcome", "profile", "grade", "practice"].map((name) => head({ [name]: NONE })), head({ profile: "null" }), head({ grade: '"1"' }), head({ practice: '"true"' })].map((attestation) => ({ attestation })),
      ...["reference", "statement", "claimedAt", "mandate", "supersedes", "contests", "reasons", "record", "credentialStatus"].flatMap((name) => ["1", "null", `[${NONE}]`, ...(name === "reference" || name === "mandate" || name === "credentialStatus" ? ['"x"'] : [NONE])].map((json) => ({ [name]: json }))),
      { reasons: '"one"' },
    ];
    for (const over of cases) {
      const r = await shownOnPage(await copy({ ...WHOLE, ...over }), [], { nowSec: T });
      expect({ over, ok: r.ok, reason: r.reason, view: r.view, why: r.why.startsWith("not an attestation copy (") }).toEqual({ over, ok: false, reason: "NOT_AN_ATTESTATION_COPY", view: null, why: true });
    }
  });

  test("whose day of issue no date can hold is shown without one, as a copy that names none is", async () => {
    expect((await shownOnPage(await copy({}), [], { nowSec: T })).view?.issuedAt).toBe(new Date(T * 1000).toISOString().replace(".000Z", "Z"));
    for (const iat of [null, '"x"', ...NO_DATE.map(String), ...NO_DATE.map((t) => String(-t))]) {
      const r = await shownOnPage(await copy({ iat }), [], { nowSec: T });
      expect({ iat, ok: r.ok, kind: r.view?.kind, issuedAt: r.view?.issuedAt }).toEqual({ iat, ok: true, kind: "receipt", issuedAt: undefined });
    }
  });

  test("a page whose copy or fragment is no text is MALFORMED_SD_JWT; whose artefact is none stays sealed", async () => {
    const held = await copy({});
    expect((await page({ copy: held, fragment: "", artefact: "" })).ok).toBe(true);
    for (const [kind, json] of [...Object.entries(NO_STRING), ["not there", null] as const]) {
      const odd = json === null ? undefined : (JSON.parse(json) as unknown);
      const [asCopy, asFragment, asPage, asArtefact] = [await page({ copy: odd, fragment: "", artefact: "" }), await page({ copy: held, fragment: odd, artefact: "" }), await page(odd), await page({ copy: held, fragment: "", artefact: odd })];
      expect({ kind, asCopy: asCopy.reason, asFragment: asFragment.reason, asPage: asPage.reason, asArtefact: [asArtefact.ok, asArtefact.shown] }).toEqual({ kind, asCopy: "MALFORMED_SD_JWT", asFragment: "MALFORMED_SD_JWT", asPage: "MALFORMED_SD_JWT", asArtefact: [true, null] });
    }
  });

  test("a commitment is opened against a list of digests, and nothing else is one: not a text that holds the digest", async () => {
    const disclosure = b64(JSON.stringify(["salt", "record", "ab".repeat(32)]));
    const digest = await digestOf(disclosure);
    const open = (sd: unknown, disclosures: unknown) => openRecordCommitment({ sd, disclosures } as CommitmentInput);
    expect(await open([digest], [disclosure])).toEqual({ committed: ["record"], uncommitted: [], record: "ab".repeat(32), opens: null });
    for (const sd of [digest, `x${digest}x`, ...Object.values(NO_STRING).filter((j) => !j.startsWith("[")).map((j) => JSON.parse(j) as unknown), undefined]) {
      expect({ sd, ...(await open(sd, [disclosure])) }).toEqual({ sd, committed: [], uncommitted: ["record"], record: null, opens: null });
      expect({ sd, ...(await open([digest], sd)) }).toEqual({ sd, committed: [], uncommitted: [], record: null, opens: null });
    }
  });
});

/* ── an Indus token ────────────────────────────────────────────────────── */

describe("an Indus token", () => {
  const token = (prefix: string, header: string, body: string): string => `${prefix}.${b64(header)}.${b64(body)}.AAAA`;
  const codeOf = async (ask: () => unknown): Promise<unknown> => {
    try {
      await ask();
      return null;
    } catch (err) {
      return err instanceof AttestError ? err.code : err;
    }
  };

  test("whose prefix is a name every object has, or whose header or body is no object, is MALFORMED_TOKEN, as any other that does not parse", async () => {
    expect(await codeOf(() => parseIndusToken(token("IVFC1", "{}", "{}")))).toBe(null);
    for (const prefix of ["IVFC9", ...INHERITED]) expect({ prefix, code: await codeOf(() => parseIndusToken(token(prefix, "{}", "{}"))) }).toEqual({ prefix, code: "MALFORMED_TOKEN" });
    for (const json of ["null", "1", "true", '"x"', "[]"]) {
      for (const t of [token("IVFC1", json, "{}"), token("IVFC1", "{}", json)]) {
        expect({ json, code: await codeOf(() => verifyIndusToken(t, issuer.publicKey, { nowSec: T })) }).toEqual({ json, code: "MALFORMED_TOKEN" });
      }
    }
  });

  test("checked against a key set that is none, or whose entries are none, is UNKNOWN_ACTOR; an entry that is none hides no key asked for by its name", async () => {
    const x = bytesToBase64Url(issuer.publicKey);
    const [bare, named] = [token("IVFC1", "{}", "{}"), token("IVFC1", '{"kid":"k"}', "{}")];
    for (const jwks of [undefined, null, 1, "x", [], {}, { keys: null }, { keys: 1 }, { keys: "k" }, { keys: {} }, { keys: [] }, { keys: [null] }, { keys: ["k"] }, { keys: [{ kid: "k", x: 1 }] }, { keys: [{ kid: "k", x: "no key at all" }] }]) {
      for (const t of [bare, named]) expect({ jwks, code: await codeOf(() => verifyIndusTokenWithJwks(t, jwks as Jwks, { nowSec: T })) }).toEqual({ jwks, code: "UNKNOWN_ACTOR" });
    }
    const keys = [null, "k", { kid: "k", x }] as unknown as Jwks["keys"];
    expect([publicKeyFromJwks({ keys }, "k"), publicKeyFromJwks({ keys }, "other")]).toEqual([issuer.publicKey, null]);
    // Asked for by no name, it is the first key, and an entry that is none is no key.
    expect([publicKeyFromJwks({ keys }), publicKeyFromJwks({ keys: keys.slice(2) })]).toEqual([null, issuer.publicKey]);
  });
});
