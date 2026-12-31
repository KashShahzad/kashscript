/**
 * One check a process, asked by `../text-end.test.ts`: a reader given a text that ends in half a character. It prints
 * what the reader says, as JSON. The test file says why each has a process of its own.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { openArtefact, sealArtefact } from "../../src/attestation";
import { chainBlockHash } from "../../src/chain";
import { verifyDuedaleReport, type SignedReport } from "../../src/compat/duedale-report";
import { verifyIndusToken } from "../../src/compat/indus-token";
import { verifyEnvelope } from "../../src/dsse";
import { bytesToBase64Url } from "../../src/ed25519";
import { sessionGenesisSha256, verifySessionReceipt, type SessionReceipt } from "../../src/exchange";
import { contentIdOf, makeKeyResolver, recordIdOf, verifyHeldRecord, type HeldRecord, type HolderExport } from "../../src/holder";
import { sha256HexOf } from "../../src/ids";
import { verifyJws, type DecodedJws } from "../../src/sd-jwt";
import { mergeOtsTimestamps, serializeOts, type OtsTimestamp } from "../../src/witness/ots";

const HALF = "\ud800";
/** RFC 8032's first test key: any point a check would go on with. */
const ANY_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const vector = (...at: readonly string[]): unknown => JSON.parse(readFileSync(join(import.meta.dir, "..", "vectors", ...at), "utf8"));
const b64 = (text: string): string => bytesToBase64Url(new TextEncoder().encode(text));
const resolveKey = makeKeyResolver(new Map(), new Map());
const held = async (record: HeldRecord): Promise<unknown> => {
  const r = await verifyHeldRecord(record, { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: 1_790_294_400, exportedAtUnix: null });
  return { ok: r.ok, reasons: r.reasons };
};

const report = async (genesisLabel: string, dst: string): Promise<unknown> => {
  const signed = { report: { meta: { reportId: "r" }, chain: { genesisLabel, headHashHex: null, links: [] } }, signature: { alg: "ed25519", encoding: "hex", dst, sig: "01".repeat(64) }, operatorPublicKeyHex: ANY_KEY };
  const r = await verifyDuedaleReport(signed as unknown as SignedReport);
  return { ok: r.ok, chain: r.chain.ok };
};

/** A proof's end: calendars that said they would answer, each by its address. */
const pending = (...uris: readonly string[]): OtsTimestamp => ({ msg: new Uint8Array(32), attestations: uris.map((uri) => ({ kind: "pending", uri })), ops: [] });
/** Such proofs, written and merged, with a calendar whose address ends so. */
export const calendars = (address: string): readonly string[] => {
  const written = (timestamp: OtsTimestamp): string => Buffer.from(serializeOts({ hashOp: "sha256", digest: new Uint8Array(32), timestamp })).toString("hex");
  const into = pending("https://a.example/", address);
  mergeOtsTimestamps(into, pending(address, "https://b.example/"));
  return [written(pending(address)), written(into)];
};

export const ASKED: Readonly<Record<string, () => Promise<unknown>>> = {
  "an envelope's payloadType": async () => (await verifyEnvelope({ payloadType: `abc${HALF}`, payload: "e30=", signatures: [] }, () => null)).ok,
  "the name of a held text": () => recordIdOf({ kind: "indus-token", value: `abc${HALF}` }),
  "the content of a held envelope": () => contentIdOf({ kind: "dsse", value: { payloadType: `abc${HALF}`, payload: "e30=", signatures: [] } }),
  "the content of a held token": () => contentIdOf({ kind: "sd-jwt", value: `abc${HALF}~` }),
  "a held text of each kind": async () => {
    const all: unknown[] = [];
    for (const kind of ["sd-jwt", "indus-token"] as const) for (const value of [`abc${HALF}`, `abc${HALF}~`, `~abc${HALF}`]) all.push(await held({ manifest: { attestation: "issuer-signed", expiresAtUnix: null, retentionSource: null }, artifact: { kind, value } } as unknown as HeldRecord));
    return all;
  },
  "a held event's tag": async () => {
    const file = vector("holder", "holder-export.v1.json") as HolderExport;
    const record = file.records.find((r) => r.artifact.kind === "kash-event")!;
    const event = record.artifact.value as { readonly signature: Record<string, unknown> };
    return held({ ...record, artifact: { ...record.artifact, value: { ...event, signature: { ...event.signature, dst: `abc${HALF}` } } } } as unknown as HeldRecord);
  },
  "a session's id": () => sessionGenesisSha256(`a session${HALF}`),
  "a session receipt's id": async () => (await verifySessionReceipt({ ...(vector("exchange", "session-receipt-complete.v1.json") as SessionReceipt), sessionId: `a session${HALF}` })).ok,
  "an Indus token's label": async () => (await verifyIndusToken(`IVFC1.${b64("{}")}.${b64(JSON.stringify({ org: "o", certId: "c", period: { label: `label${HALF}` } }))}.AAAA`, new Uint8Array(32), { nowSec: 1 })).certIdOk,
  "a report's genesis label": () => report(`label${HALF}`, "a.tag"),
  "a report's tag": () => report("label", `a.tag${HALF}`),
  "a chain's previous hash": () => chainBlockHash({}, `${"0".repeat(63)}${HALF}`).then(() => "an answer", () => "an exception"),
  "any text's hash": () => sha256HexOf(`abc${HALF}`),
  "a page's disclosure": async () => openArtefact(`abc${HALF}`, await sealArtefact("another disclosure", { any: "artefact" })),
  // Two that no reader of attest's makes of a stranger's bytes: a caller can hand them in (KS-B2).
  "a token taken apart by hand": () => verifyJws({ header: { alg: "EdDSA" }, payload: {}, headerB64u: "e30", payloadB64u: `abc${HALF}`, signatureB64u: "A".repeat(86) } as DecodedJws, new Uint8Array(32)),
  "a calendar's address": async () => calendars(`https://c.example/${HALF}`),
};

if (import.meta.main) {
  console.log(JSON.stringify(await ASKED[process.argv[2]!]!()));
}
