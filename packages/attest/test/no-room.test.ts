/**
 * KS-B2 — a runtime that has no room for a moment has said nothing of the record. Each reader of a key's name, of a
 * bundle and of a held record is asked with one of its asks for memory refused, each in turn: it answers exactly as it
 * does with room, or the runtime's own error comes through as itself. *Could not read* is never *no*. The same of an
 * algorithm the runtime does not have is asked in `no-algorithm.test.ts` (KS-B3).
 */

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decodeBase58, deriveDidForKey, generateP256KeyPair, parseDidKey, toDidKey } from "@kashscript/identity-core";
import { namedKey } from "../src/check-keys";
import { findMarkRevocation } from "../src/compat/indus-mark";
import { verifyIndusTokenWithJwks } from "../src/compat/indus-token";
import { verifyCountersignBundle } from "../src/countersign";
import { verifyEnvelope, type DsseEnvelope } from "../src/dsse";
import { base64ToBytes } from "../src/ed25519";
import { decodeEnvelopePayload } from "../src/envelope-payload";
import { verifySessionReceipt } from "../src/exchange";
import {
  contentIdOf,
  makeKeyResolver,
  selfCertifyingKey,
  selfCertifyingTypedKey,
  trustListKeyMap,
  typedKeyOf,
  verifyHeldRecord,
  verifyHolderExport,
  verifyStatusList,
  verifyTrustList,
  type HeldRecord,
  type HolderExport,
} from "../src/holder";
import { publicKeyOfJwk, verifySdJwt } from "../src/sd-jwt";
import { resolveDidKey, resolveVerificationKey } from "../src/signing";
import { verifyHelperSet, verifyKeyClaim, type KeyClaim } from "../src/succession";
import { accepted, alsoSignedBy, bundleOf, forgedAcceptance, party, recordBy, T0, withdrawalBy } from "./helpers/acceptances";
import { untoldIn, untoldUnder } from "./helpers/catches";
import { refusedInTurn, refusing } from "./helpers/no-room";

const vector = <T>(...at: readonly string[]): T => JSON.parse(readFileSync(join(import.meta.dir, "vectors", ...at), "utf8")) as T;
const text = (...at: readonly string[]): string => readFileSync(join(import.meta.dir, "vectors", ...at), "utf8").trim();

/** What a report says of its record, in few words. */
const verdict = (said: string): string => {
  if (said.startsWith("threw ")) return said;
  const r = JSON.parse(said) as { ok?: unknown; reason?: unknown; reasons?: unknown; status?: { state?: unknown }; faults?: unknown };
  if (typeof r !== "object" || r === null) return said;
  return JSON.stringify({ ok: r.ok, reason: r.reason, reasons: r.reasons, faults: r.faults, status: r.status?.state });
};

/** Each call, with one ask refused in turn: what it answered that is not so. Nothing, for each. */
async function untrue(calls: Readonly<Record<string, () => unknown>>, refusal?: () => unknown): Promise<Record<string, readonly string[]>> {
  const out: Record<string, readonly string[]> = {};
  for (const [name, call] of Object.entries(calls)) {
    const walk = await refusedInTurn(call, verdict, refusal);
    if (walk.asks === 0) out[name] = ["it asked for no room at all, so this test shows nothing"];
    else if (walk.untrue.length > 0) out[name] = walk.untrue;
    else if (walk.through === 0 && refusal === undefined) out[name] = ["the refusal never came through"];
  }
  return out;
}

const ED = "did:kash:3FhD2fRLkkMYVkeEZve3mXwWrQREs6wSLTNjsUTrUR6m";
const P256 = "did:kash:Dnaep5pwy6by9mdJWGtn4L5pmqBZENLHc2DJwZLcF44XwCpY";
const names = { "Ed25519, did:kash": ED, "P-256, did:kash": P256, "Ed25519, did:key": toDidKey(ED), "P-256, did:key": toDidKey(P256) };

const exported = vector<HolderExport>("holder", "holder-export.v1.json");
const exportedP256 = vector<HolderExport>("es256", "holder-export-es256.v1.json");
const NOW = exported.exportedAtUnix + 60;

async function contextOf(e: HolderExport) {
  const trustLists = await Promise.all(e.trustLists.map((l) => verifyTrustList(l, { pinnedPublishers: [], nowSec: NOW })));
  const resolveKey = makeKeyResolver(trustListKeyMap(trustLists), new Map(e.heldKeys.map((k) => [k.keyid, typedKeyOf(k)!])));
  const statusLists = await Promise.all(e.statusLists.map((l) => verifyStatusList(l, { resolveKey, nowSec: NOW, source: "carried" })));
  return { resolveKey, trustLists, statusLists, revocations: e.revocations, nowSec: NOW, exportedAtUnix: e.exportedAtUnix };
}

/** One record of each kind and tag the pinned exports hold, good, and with its signature changed. */
async function heldRecords(): Promise<Record<string, () => unknown>> {
  const out: Record<string, () => unknown> = {};
  for (const [from, e] of [["", exported], [", P-256", exportedP256]] as const) {
    const ctx = await contextOf(e);
    for (const r of e.records) {
      const name = `${r.artifact.kind}, ${r.manifest.type.tag.trim()}${from}`;
      out[name] ??= () => verifyHeldRecord(r, ctx);
    }
    const dsse = e.records.find((r) => r.artifact.kind === "dsse");
    if (dsse !== undefined) {
      const env = dsse.artifact.value as DsseEnvelope;
      const other = { ...env, signatures: env.signatures.map((s) => ({ ...s, sig: s.sig.replace(/^../, "AA") })) };
      out[`dsse, its signature changed${from}`] = () => verifyHeldRecord({ ...dsse, artifact: { ...dsse.artifact, value: other } } as HeldRecord, ctx);
    }
  }
  const ctx = await contextOf(exported);
  const kept = (kind: string, value: unknown): HeldRecord => ({ manifest: exported.records[0]!.manifest, artifact: { kind, value } }) as unknown as HeldRecord;
  out["session-receipt"] = () => verifyHeldRecord(kept("session-receipt", vector("exchange", "session-receipt-complete.v1.json")), ctx);
  out["sd-jwt"] = () => verifyHeldRecord(kept("sd-jwt", text("exchange", "predicate-held-a.v1.txt")), ctx);
  out["sd-jwt that is none"] = () => verifyHeldRecord(kept("sd-jwt", "a.b.c~"), ctx);
  return out;
}

describe("the readers of a key's name", () => {
  it("give the key, or let the refusal through: never *no key*", async () => {
    const calls: Record<string, () => unknown> = {};
    for (const [name, did] of Object.entries(names)) {
      calls[`resolveVerificationKey (${name})`] = () => resolveVerificationKey(did);
      calls[`resolveVerificationKey (${name}, with a fragment)`] = () => resolveVerificationKey(`${did}#key-1`);
      calls[`selfCertifyingTypedKey (${name})`] = () => selfCertifyingTypedKey(did);
    }
    calls["resolveDidKey (Ed25519)"] = () => resolveDidKey(ED);
    calls["resolveDidKey (P-256)"] = () => resolveDidKey(P256);
    calls["selfCertifyingKey"] = () => selfCertifyingKey(ED);
    calls["namedKey (Ed25519)"] = () => namedKey(parseDidKey(ED));
    calls["namedKey (P-256)"] = () => namedKey(parseDidKey(P256));
    calls["typedKeyOf (ES256)"] = () => typedKeyOf({ keyid: P256, alg: "ES256", publicKeyHex: Buffer.from(decodeBase58(P256.slice(9)).subarray(2)).toString("hex") });
    expect(await untrue(calls)).toEqual({});
  });

  it("a name that is no key is still no key, with room or without", async () => {
    for (const name of ["", "a label", "did:web:host.example", "did:kash:oreoasis:kernel:host", `${ED.slice(0, -1)}!`, "did:kash:1111", toDidKey(ED).slice(0, -3)]) {
      for (const read of [resolveVerificationKey, resolveDidKey, selfCertifyingKey, selfCertifyingTypedKey]) {
        const { asks, untrue: other } = await refusedInTurn(() => read(name));
        expect([name, read.name, read(name), asks >= 0, other]).toEqual([name, read.name, null, true, []]);
      }
    }
    expect(namedKey({ type: "P-256", publicKey: new Uint8Array(33) })).toBeNull();
  });
});

describe("the readers of bytes", () => {
  it("base64ToBytes, and what stands inside an envelope: the bytes, or the refusal", async () => {
    const [record] = exported.records.filter((r) => r.artifact.kind === "dsse");
    const env = record!.artifact.value as DsseEnvelope;
    const { resolveKey } = await contextOf(exported);
    const jwk = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
    expect(
      await untrue({
        base64ToBytes: () => base64ToBytes(env.payload),
        decodeEnvelopePayload: () => decodeEnvelopePayload(env),
        verifyEnvelope: () => verifyEnvelope(env, (kid) => resolveKey(kid)),
        publicKeyOfJwk: () => publicKeyOfJwk(jwk),
        "contentIdOf (an envelope)": () => contentIdOf({ kind: "dsse", value: env }),
        "contentIdOf (an event)": () => contentIdOf(exported.records.find((r) => r.artifact.kind === "kash-event")!.artifact),
      }),
    ).toEqual({});
  });

  it("what is not base64 is still MALFORMED_PAYLOAD", async () => {
    const walk = await refusing(0, () => base64ToBytes("%%%"));
    expect(walk.said).toStartWith("threw AttestError MALFORMED_PAYLOAD");
  });
});

describe("a countersign bundle", () => {
  for (const alg of ["Ed25519", "ES256"] as const) {
    it(`good, forged, withdrawn or cut (${alg}): the same report, or the refusal, and never a fault of the bundle's`, async () => {
      const { host, guest, record, request, acceptance, bundle } = await accepted(alg);
      const stranger = await party(alg);
      // Each is made before it is read: only the reading is refused room.
      const bundles = {
        good: bundle,
        "a forged acceptance": bundleOf(record, request, [acceptance, await forgedAcceptance(guest, stranger, request)]),
        "withdrawn before it was accepted": bundleOf(record, request, [acceptance], { withdrawal: await withdrawalBy(host, request, T0 + 30) }),
        "one more signer": bundleOf(await alsoSignedBy(record, stranger), request, [acceptance]),
        "accepted by nobody": bundleOf(record, request, []),
        "no bundle": { ...bundle, subject: { ...record, payload: "%%%" } },
      };
      expect(await untrue(Object.fromEntries(Object.entries(bundles).map(([name, b]) => [name, () => verifyCountersignBundle(b)])))).toEqual({});
    }, 120_000); // it asks again for each buffer; where it runs out of time its refusals stay on, and every test after it fails
  }
});

describe("a held record", () => {
  it("of each kind, good or not: the same report, or the refusal", async () => {
    expect(await untrue(await heldRecords())).toEqual({});
  }, 120_000);

  it("and the lists, claims and tokens beside it", async () => {
    const ctx = await contextOf(exported);
    const { claim } = vector<{ readonly claim: KeyClaim & { readonly helperSet: unknown } }>("es256", "succession-helpers.v1.json");
    const mark = exported.records.find((r) => r.artifact.kind === "kash-event")!.artifact.value;
    const token = exported.records.find((r) => r.artifact.kind === "indus-token")!.artifact.value as string;
    const jwks = JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "indus-keys.json"), "utf8")) as never;
    const presentation = text("exchange", "predicate-presentation-a.v1.txt");
    const at = vector<{ readonly nowUnix: number; readonly verifiers: { readonly a: { readonly did: string; readonly nonce: string } } }>("exchange", "context.v1.json");
    expect(
      await untrue({
        "a trust list": () => verifyTrustList(exported.trustLists[0]!, { pinnedPublishers: [], nowSec: NOW }),
        "a status list": () => verifyStatusList(exported.statusLists[0]!, { resolveKey: ctx.resolveKey, nowSec: NOW, source: "carried" }),
        "a key claim": () => verifyKeyClaim(exported.keySuccession[0] as KeyClaim),
        "a claim by helpers": () => verifyKeyClaim(claim),
        "a helper set": () => verifyHelperSet(claim.helperSet),
        "a presentation": () => verifySdJwt(presentation, { resolveKey: ctx.resolveKey, requireKeyBinding: true, audience: at.verifiers.a.did, nonce: at.verifiers.a.nonce, nowSec: at.nowUnix }),
        "a session receipt": () => verifySessionReceipt(vector("exchange", "session-receipt-complete.v1.json")),
        "an anchored session receipt": () => verifySessionReceipt(vector("anchor", "session-anchored-1.v2.json")),
        "a mark's revocation": () => findMarkRevocation(mark as never, exported.revocations),
        "a token by its issuer's keys": () => verifyIndusTokenWithJwks(token, jwks, { nowSec: NOW }),
      }),
    ).toEqual({});
  }, 120_000);

  it("a whole export: the same report, or the refusal", async () => {
    const small: HolderExport = { ...exported, records: exported.records.filter((r) => r.manifest.status !== null).slice(0, 1) };
    expect(await untrue({ "an export of one record": () => verifyHolderExport(small, { nowSec: NOW, rawText: "" }) })).toEqual({});
  }, 120_000);
});

describe("which errors are the runtime's own", () => {
  /** What each runtime says when it has no room. SpiderMonkey throws the words alone, with no error round them. */
  const OWN: Readonly<Record<string, () => unknown>> = {
    "JavaScriptCore": () => new RangeError("Out of memory"),
    "V8, a buffer": () => new RangeError("Array buffer allocation failed"),
    "V8, WebAssembly": () => new RangeError("WebAssembly.Memory(): could not allocate memory"),
    "Hermes": () => new RangeError("Cannot allocate a data block for the ArrayBuffer"),
    "SpiderMonkey, a size": () => Object.assign(new Error("allocation size overflow"), { name: "InternalError" }),
    "SpiderMonkey, the words alone": () => "out of memory",
    "Node": () => Object.assign(new Error("Failed to allocate memory"), { code: "ERR_MEMORY_ALLOCATION_FAILED" }),
  };
  it("comes through in each runtime's own words", async () => {
    const { bundle } = await accepted();
    for (const [runtime, refusal] of Object.entries(OWN)) {
      const walk = await refusedInTurn(() => verifyCountersignBundle(bundle), verdict, refusal);
      expect([runtime, walk.untrue, walk.through > 0]).toEqual([runtime, [], true]);
    }
  });

  it("a fault of the input's own stays the input's, whatever class of error it raises: no hostile record makes a reader throw", async () => {
    // A token whose time no date can hold: `toISOString` raises a RangeError for it.
    const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString("base64url");
    const token = `IVFC1.${b64({ alg: "Ed25519", typ: "IVFC1", kid: "k" })}.${b64({ iat: 8.64e15, exp: 8.64e15 })}.AAAA`;
    const ctx = await contextOf(exported);
    const r = await verifyHeldRecord({ manifest: exported.records[0]!.manifest, artifact: { kind: "indus-token", value: token } } as unknown as HeldRecord, ctx);
    expect([r.ok, r.reasons.includes("MALFORMED_ARTIFACT")]).toEqual([false, true]);
    // Errors that say something else than *no room*, thrown where room was asked for: today's answers stand.
    const { bundle } = await accepted();
    for (const refusal of [() => new RangeError("Maximum call stack size exceeded"), () => new RangeError("Invalid time value"), () => new SyntaxError("Unexpected token, \"out of memory\" is not valid JSON"), () => new TypeError("out of memory")]) {
      const walk = await refusedInTurn(() => verifyCountersignBundle(bundle), verdict, refusal);
      expect([String(refusal()), walk.through]).toEqual([String(refusal()), 0]);
    }
  });

  it("the seam itself: a refusal reaches the call as the one error it was given, and nothing is left wrapped", async () => {
    const [bytes, parse] = [globalThis.Uint8Array, JSON.parse];
    const r = await refusing(1, () => new Uint8Array(4));
    expect([r.itself, r.asked]).toEqual([true, 1]);
    expect([globalThis.Uint8Array === bytes, JSON.parse === parse]).toEqual([true, true]);
    expect((await refusing(0, async () => deriveDidForKey({ type: "P-256", publicKey: (await generateP256KeyPair()).publicKey }))).said).toContain("did:kash:Dn");
    expect(((await refusing(0, async () => recordBy(await party()))).said)).toContain("payloadType");
  });
});

describe("the source", () => {
  /** Each `catch` that does not ask `rethrowIfOutOfRoom` first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "attestation/copies.ts: if (!isAlgorithmUnsupported(err)) throw err;": "takes one kind of error and throws every other",
    'ed25519.ts: rethrowIfUnavailable(err, "Ed25519"); ×2': "throws what it caught, or says the algorithm is not there",
    "exchange/session.ts: if (!isAlgorithmUnsupported(err)) throw err;": "takes one kind of error and throws every other",
    "holder/export.ts: if (!isAlgorithmUnsupported(err)) throw err;": "takes one kind of error and throws every other",
    "sd-jwt/sd-jwt.ts: if (err instanceof ClaimsRefused) return report({ ...base, reason: err.reason }, err.notes);": "takes one kind of error and throws every other",
    "sd-jwt/sd-jwt.ts: if (isAlgorithmUnsupported(err)) {": "takes one kind of error and throws every other",
    "succession.ts: if (!isAlgorithmUnsupported(err)) throw err;": "takes one kind of error and throws every other",
    "succession.ts: if (isAlgorithmUnsupported(err)) {": "takes one kind of error and throws every other",
    "holder/gzip.ts: .catch });": "a stream being let go, after the refusal it follows is made",
    'holder/gzip.ts: throw (err as { code?: unknown } | null)?.code === "ERR_BUFFER_TOO_LARGE" ? tooLong() : err;': "throws what it caught, or that the list is too long",
    "holder/status-list.ts: out.push({ url, envelope: null, error: e instanceof Error ? e.message : String(e) });": "says of a list that it was not fetched, in the error's own words",
    "witness/index.ts: errors.push(`${base}: ${errMsg(e)}`);": "says of a public log that it did not answer, in the error's own words",
    'witness/index.ts: return noneWitness("witness-unreachable", payload.merkleRootHex);': "says that no log was reached, which is no verdict on a record",
    "witness/index.ts: try {": "a public log that did not answer gives way to the next",
    "witness/ots.ts: at.attestations.splice(0, at.attestations.length, ...before);": "puts back what it added and throws what it caught",
    "witness/ots.ts: for (const list of added.reverse()) list.pop();": "puts back what it added and throws what it caught",
    "witness/ots.ts: notes.push(`${name}: ${wordsOf(e)}`);": "says of a calendar that it did not answer, in the error's own words",
    "witness/ots.ts: problems.push(`${r.base}: ${wordsOf(e)}`);": "says of a calendar that it did not answer, in the error's own words",
    "witness/ots.ts: return { base, error: wordsOf(e) };": "says of a calendar that it did not answer, in the error's own words",
  };
  /** The command line prints what it caught, in the error's own words, and ends with exit 2: it says nothing of the record. */
  const PRINTED = /^bin\/attest\.ts: (?:(?:\.catch )?die\(2, |return stop\(|if \(e instanceof TamperError\) \{$)/;

  it("no `catch` takes any error for a fault of what it reads, but the ones named here with their reason", () => {
    const untold = untoldUnder(join(import.meta.dir, "..", "src"));
    expect(untold.filter((place) => !PRINTED.test(place))).toEqual(Object.keys(LEFT).sort());
  });

  it("the guard bites", () => {
    expect(untoldIn("try { x(); } catch (err) {\n  rethrowIfOutOfRoom(err);\n  return null;\n}\nawait y().catch((e: unknown) => {\n  rethrowIfOutOfRoom(e);\n  return null;\n});")).toEqual([]);
    expect(untoldIn("try { x(); } catch {\n  return null;\n}")).toEqual(["return null;"]);
    expect(untoldIn("try { x(); } catch (err) {\n  // rethrowIfOutOfRoom(err);\n  return null;\n}")).toEqual(["return null;"]);
    expect(untoldIn("try { x(); } catch (err) {\n  rethrowIfOutOfRoom(other);\n}")).toEqual(["rethrowIfOutOfRoom(other);"]);
    expect(untoldIn("await y().catch(() => null);")).toEqual([".catch null);"]);
    expect(untoldIn("await y().catch(answerNo);")).toEqual(["1 written and 0 read"]);
    // The sign that begins a comment begins none in a pattern, in a text or in a comment of one line, and hides nothing after it (KS-B3).
    const hidden = "try { x(); } catch { return null; }\n/* a comment, whole */\n";
    for (const before of ["const m = /\\/\\*$/.exec(g);", 'const glob = "src/*";', "// each folder under `src/*`"]) expect([before, untoldIn(`${before}\n${hidden}`)]).toEqual([before, ["return null; }"]]);
  });
});
