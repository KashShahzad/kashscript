/**
 * KS-A1b, step 4: a member DSSE does not define (ADR-0050's note of 2026-12-24).
 *
 * DSSE's envelope.md 1.0.2: *"Producers, or future versions of the spec, MAY add additional fields. Consumers MUST
 * ignore unrecognized fields."* So an envelope with extra members checks as it would without them, and nothing of
 * them is shown, kept, exported or hashed. Wherever attest writes, keeps, names or shows an envelope, it is the bare
 * form: `payloadType`, `payload`, and `signatures`, each `{keyid, sig}`. Bytes nobody signed neither ride along with
 * a record nor change which record it is.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ATTESTATION_DST,
  copyClaimsOfCountersigned,
  openArtefact,
  openPage,
  pageKeyOf,
  pageOf,
  recordDisclosureOf,
  shownOnPage,
  verifyAttestationRecord,
  type AttestationBody,
} from "../src/attestation";
import { verifyAuditBundle } from "../src/bundle";
import { verifyCountersignBundle, type CountersignBundle } from "../src/countersign";
import { signEnvelope, type DsseEnvelope } from "../src/dsse";
import { SESSION_EVENT_SPEC, cosignSessionEvent, sessionGenesisSha256, signSessionEvent, verifySessionReceipt, type SessionEventPayload, type SessionReceipt } from "../src/exchange";
import {
  contentIdOf,
  fetchStatusLists,
  recordIdOf,
  serializeHolderExport,
  verifyHolderExport,
  verifyTrustList,
  type HeldArtifact,
  type HolderExport,
} from "../src/holder";
import { InMemoryLogStore, describeLog, openTrustLog, verifyCheckpoint, type LogEntry } from "../src/log";
import { FileLogStore, initLogDirectory } from "../src/log/files";
import { issueSdJwt } from "../src/sd-jwt";
import { DAY, bookingDelivered, party, type Party } from "./helpers/countersigned";

const VECTORS = join(import.meta.dir, "vectors");
const json = <T,>(...p: string[]): T => JSON.parse(readFileSync(join(VECTORS, ...p), "utf8")) as T;
const T0 = Date.parse("2026-11-16T10:00:00Z") / 1000;
const ISSUED = Date.parse("2026-11-23T00:00:00Z") / 1000;
const PUBLISHER = "did:kash:CJyXiKAaH3EeBHm4ympbXJPBNE4JoTuA4QYVvRS5u3CT";

/** The same envelope with members DSSE does not define, on it and on each signature: words nobody signed. */
const carry = (e: DsseEnvelope): DsseEnvelope =>
  ({ note: "Alice Smith", ...e, more: { of: ["alice@example.com"] }, signatures: e.signatures.map((s) => ({ who: "alice@example.com", ...s })) }) as unknown as DsseEnvelope;
const carryBundle = (b: CountersignBundle): CountersignBundle => ({ ...b, subject: carry(b.subject) });
const carrySession = (r: SessionReceipt): SessionReceipt => ({ ...r, events: r.events.map(carry) });
/** Nothing of what {@link carry} added, neither its words nor its members' names. */
const saysNothingOfThem = (v: unknown): boolean => !/alice|"note"|"more"|"who"/i.test(typeof v === "string" ? v : JSON.stringify(v));

let host: Party;
let guest: Party;
let booking: CountersignBundle;
beforeAll(async () => {
  [host, guest] = await Promise.all([party(), party()]);
  booking = await bookingDelivered(host, guest, { start: T0 - 2 * DAY, end: T0 });
});

describe("an envelope with members DSSE does not define checks as it would without them", () => {
  test("every reader of one gives the same report: a record of truth, a countersigned record, a session, a trust list, a checkpoint, an audit bundle", async () => {
    const body: AttestationBody = {
      issuer: host.did,
      kind: "assurance",
      outcome: "accepted",
      reference: { kind: "attestation", sha256: "a".repeat(64) },
      statement: "An assurance (sample).",
      claimedAt: "2026-11-20T09:00:00Z",
      expiresAt: "2027-11-20T09:00:00Z",
      practice: true,
    };
    const record = await signEnvelope(body, ATTESTATION_DST, host, { canonical: true });
    const session = json<SessionReceipt>("exchange", "session-receipt-complete.v1.json");
    const list = json<DsseEnvelope>("holder", "trust-list.v1.json");
    const log = json<{ logId: string }>("log", "context.json");
    const head = json<DsseEnvelope>("log", "original", "checkpoint.json");
    const audit = JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "oreoasis-audit-bundle.dsse.json"), "utf8")) as DsseEnvelope;
    /** The audit bundle's report says when it was read, by the clock: left out, since the two reads are a moment apart. */
    const audited = async (e: DsseEnvelope) => {
      const r = await verifyAuditBundle(e);
      return { ...r, forensic: { ...r.forensic, verifiedAt: null } };
    };
    const readers: readonly [string, unknown, unknown][] = [
      ["a record of truth", await verifyAttestationRecord(record), await verifyAttestationRecord(carry(record))],
      ["a countersigned record", await verifyCountersignBundle(booking), await verifyCountersignBundle(carryBundle(booking))],
      ["a session", await verifySessionReceipt(session, { nowSec: ISSUED }), await verifySessionReceipt(carrySession(session), { nowSec: ISSUED })],
      ["a trust list", await verifyTrustList(list, { pinnedPublishers: [PUBLISHER], nowSec: T0 }), await verifyTrustList(carry(list), { pinnedPublishers: [PUBLISHER], nowSec: T0 })],
      ["a checkpoint", await verifyCheckpoint(head, { logId: log.logId }), await verifyCheckpoint(carry(head), { logId: log.logId })],
      ["an audit bundle", await audited(audit), await audited(carry(audit))],
    ];
    for (const [name, plain, carried] of readers) {
      expect({ name, ok: (plain as { ok: boolean }).ok }).toEqual({ name, ok: true });
      expect({ name, report: carried }).toEqual({ name, report: plain });
      expect({ name, clean: saysNothingOfThem(carried) }).toEqual({ name, clean: true });
    }
  });
});

describe("nothing of them is hashed: a record is the same record", () => {
  test("the record id of an envelope, of a countersigned record and of a session is the one it has without them", async () => {
    const session = json<SessionReceipt>("exchange", "session-receipt-complete.v1.json");
    const pairs: readonly [HeldArtifact, unknown][] = [
      [{ kind: "dsse", value: booking.subject }, carry(booking.subject)],
      [{ kind: "countersign-bundle", value: booking }, carryBundle(booking)],
      [{ kind: "session-receipt", value: session }, carrySession(session)],
    ];
    for (const [plain, carried] of pairs) {
      expect({ kind: plain.kind, id: await recordIdOf({ kind: plain.kind, value: carried }) }).toEqual({ kind: plain.kind, id: await recordIdOf(plain) });
      expect({ kind: plain.kind, id: await contentIdOf({ kind: plain.kind, value: carried }) }).toEqual({ kind: plain.kind, id: await contentIdOf(plain) });
    }
  });

  test("a keyid left unset is a keyid left empty (DSSE), and an entry that is no signature is not part of the record", async () => {
    const e = booking.subject;
    const id = (value: unknown) => recordIdOf({ kind: "dsse", value });
    const [first] = e.signatures;
    expect(await id({ ...e, signatures: [{ sig: first!.sig }] })).toBe(await id({ ...e, signatures: [{ keyid: "", sig: first!.sig }] }));
    const junk = ["Alice Smith", null, 7, ["Alice Smith"], { keyid: "did:kash:x" }, { keyid: 7, sig: "AAAA" }, { keyid: "did:kash:x", sig: { words: "Alice Smith" } }];
    expect(await id({ ...e, signatures: [...e.signatures, ...junk] })).toBe(await id(e));
    // A signature that has both, whether or not it checks, is part of what is held, as before (AU-3, A7-03).
    expect(await id({ ...e, signatures: [...e.signatures, { keyid: "did:kash:x", sig: "AAAA" }] })).not.toBe(await id(e));
  });

  test("a held record whose one keyid is not a string is refused, and its report names no signer, never the value it holds", async () => {
    const plain = json<HolderExport>("holder", "holder-export.v1.json");
    const at = plain.records.findIndex((r) => r.artifact.kind === "dsse");
    const held = plain.records[at]!;
    const [first] = (held.artifact.value as DsseEnvelope).signatures;
    const artifact = { ...held.artifact, value: { ...(held.artifact.value as object), signatures: [{ keyid: { words: "Alice Smith" }, sig: first!.sig }] } };
    const read = await verifyHolderExport({ ...plain, records: plain.records.map((r, i) => (i === at ? { ...r, artifact } : r)) }, { pinnedPublishers: [PUBLISHER], nowSec: T0 });
    expect(read.records[at]).toMatchObject({ ok: false, signatureOk: false, issuer: null });
    expect(saysNothingOfThem(read)).toBe(true);
  });
});

describe("nothing of them is kept or exported", () => {
  test("the holder's export writes the same bytes, and a file that carries them reads as the same holdings", async () => {
    const text = readFileSync(join(VECTORS, "holder", "holder-export.v1.json"), "utf8");
    const plain = JSON.parse(text) as HolderExport;
    const carried = {
      ...plain,
      trustLists: plain.trustLists.map(carry),
      statusLists: plain.statusLists.map(carry),
      records: plain.records.map((r) => {
        const { kind, value } = r.artifact;
        const v = kind === "dsse" ? carry(value as DsseEnvelope) : kind === "countersign-bundle" ? carryBundle(value as CountersignBundle) : value;
        return { ...r, artifact: { kind, value: v } };
      }),
    } as HolderExport;
    expect(carried.records.filter((r) => !saysNothingOfThem(r)).length).toBeGreaterThan(5);
    expect(serializeHolderExport(carried)).toBe(text);

    const opts = { pinnedPublishers: [PUBLISHER], nowSec: T0 };
    const read = await verifyHolderExport(carried, { ...opts, rawText: JSON.stringify(carried) });
    const { canonical, notes, ...rest } = await verifyHolderExport(plain, { ...opts, rawText: text });
    expect(canonical).toBe(true);
    expect({ ...read, canonical, notes }).toEqual({ ...rest, canonical, notes });
    expect(read.ok).toBe(true);
    // The file is not the one a writer would write, and that is all it says of them.
    expect(read.canonical).toBe(false);
    expect(saysNothingOfThem(read)).toBe(true);
  });

  test("a private key in the clear is still found inside one, and the note says which envelope, never what the member is called", async () => {
    const plain = json<HolderExport>("holder", "holder-export.v1.json");
    const at = plain.records.findIndex((r) => r.artifact.kind === "dsse");
    const hidden = (extra: object): HolderExport =>
      ({ ...plain, records: plain.records.map((r, i) => (i === at ? { ...r, artifact: { ...r.artifact, value: { ...(r.artifact.value as object), ...extra } } } : r)) }) as HolderExport;
    const signed = plain.records[at]!.artifact.value as DsseEnvelope;
    for (const extra of [{ "Alice Smith": { privateKey: "a sample, no key" } }, { privateSeed: "a sample, no key" }, { signatures: signed.signatures.map((s) => ({ ...s, "Alice Smith": { seed: "a sample, no key" } })) }]) {
      const r = await verifyHolderExport(hidden(extra), { pinnedPublishers: [PUBLISHER], nowSec: T0 });
      expect(r.reasons).toEqual(["PLAINTEXT_PRIVATE_KEY"]);
      const said = r.notes.filter((n) => n.includes("private key material"));
      expect(said).toHaveLength(1);
      expect(said[0]).toContain(`$.records[${at}].artifact.value`);
      expect(said[0]).not.toMatch(/alice|seed|privateKey/i);
    }
  });

  test("a session line the other party signs is the line and two signatures", async () => {
    const [est, per] = await Promise.all([party(), party()]);
    const payload: SessionEventPayload = {
      spec: SESSION_EVENT_SPEC, sessionId: "ses_extras", seq: 0, prevSha256: await sessionGenesisSha256("ses_extras"), kind: "open", atUnix: T0, by: "establishment",
      body: { profile: "presence+flow", parties: { establishment: est.did, person: per.did }, consent: { records: [], asks: [] }, place: null },
    };
    const line = await signSessionEvent(payload, est);
    const both = await cosignSessionEvent(carry(line), per);
    expect(both).toEqual(await cosignSessionEvent(line, per));
    expect(saysNothingOfThem(both)).toBe(true);
  });

  test("a page seals, opens and shows the artefact without them", async () => {
    const { claims, sdProperties, decoys } = await copyClaimsOfCountersigned(booking, { issuer: host.did, iatUnix: ISSUED });
    const copy = await issueSdJwt({ header: { kid: host.did }, claims, sdProperties, decoys, signer: host });
    const disclosure = (await recordDisclosureOf(copy))!;
    const page = await pageOf(copy, carryBundle(booking));
    expect(await openArtefact(disclosure, page.artefact)).toEqual(booking);
    // What the seal itself holds, opened here with WebCrypto alone (RFC 7516's compact form: header..iv.ciphertext.tag).
    const [header, , iv, ciphertext, tag] = page.artefact.split(".") as [string, string, string, string, string];
    const from = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url"));
    const key = await pageKeyOf(disclosure);
    const gcm = (nonce: Uint8Array<ArrayBuffer>) => ({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(header), tagLength: 128 });
    const plain = await crypto.subtle.decrypt(gcm(from(iv)), key, new Uint8Array([...from(ciphertext), ...from(tag)]));
    expect(JSON.parse(new TextDecoder().decode(plain))).toEqual(booking);
    expect((await openPage(page, { nowSec: ISSUED })).shown?.artefact).toEqual(booking);
    // A page that is given one with them shows it without.
    expect((await shownOnPage(copy, [carryBundle(booking)], { nowSec: ISSUED })).shown).toEqual({ index: 0, artefact: booking });

    // One sealed elsewhere, or by an earlier version, that holds them: it opens without them.
    const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
    const nonce = new Uint8Array(12).fill(7);
    const sealed = new Uint8Array(await crypto.subtle.encrypt(gcm(nonce), key, new TextEncoder().encode(JSON.stringify(carryBundle(booking)))));
    const theirs = `${header}..${b64u(nonce)}.${b64u(sealed.slice(0, -16))}.${b64u(sealed.slice(-16))}`;
    expect(await openArtefact(disclosure, theirs)).toEqual(booking);
  });

  test("a status list a caller fetches is handed on without them", async () => {
    const list = json<DsseEnvelope>("holder", "status-list.v1.json");
    const url = "https://issuer.example/status/1";
    const got = await fetchStatusLists([url], async () => ({ ok: true, status: 200, json: async () => carry(list) }));
    expect(got).toEqual([{ url, envelope: list, error: null }]);
  });

  test("the trust log's stores keep, write and hand on a checkpoint without them, one read from a file included", async () => {
    const key = await party();
    const logId = `${key.did}/log/practice`;
    const entry = (n: number): LogEntry => ({ v: 1, kind: "attestation", issuer: "did:web:issuer-a.sample.example", salted: String(n).repeat(64), claimedAtUnix: T0 + n });
    /** The same two heads, made elsewhere by the same key over the same entries. */
    const elsewhere = await openTrustLog({ logId, store: new InMemoryLogStore(), signer: key });
    const heads: DsseEnvelope[] = [];
    for (const n of [1, 2]) {
      await elsewhere.append(entry(n));
      heads.push(await elsewhere.checkpoint(T0 + 10 * n));
    }
    const [first, second] = heads as [DsseEnvelope, DsseEnvelope];
    /** Somebody else's store, which hands a head on as it got it. */
    class Theirs extends InMemoryLogStore {
      override async checkpoints(): Promise<readonly DsseEnvelope[]> {
        return heads.map(carry);
      }
    }
    const dir = mkdtempSync(join(tmpdir(), "attest-extras-"));
    try {
      initLogDirectory(dir, describeLog({ logId, startedAtUnix: T0 }));
      for (const store of [new InMemoryLogStore(), new FileLogStore(dir), new Theirs()]) {
        const log = await openTrustLog({ logId, store, signer: key });
        for (const n of [1, 2]) await log.append(entry(n));
        for (const h of heads) await store.putCheckpoint(carry(h));
        if (!(store instanceof Theirs)) expect(await store.checkpoints()).toEqual([first, second]);
        expect(await log.latestCheckpoint()).toEqual(second);
        expect((await log.inclusionProof(0)).checkpoint).toEqual(second);
        expect((await log.consistencyProof(1, 2)).checkpoints).toEqual({ first, second });
      }
      for (const file of [["checkpoint.json"], ["checkpoints", "1.json"], ["checkpoints", "2.json"]]) expect(saysNothingOfThem(readFileSync(join(dir, ...file), "utf8"))).toBe(true);
      // A file somebody else wrote, read back.
      writeFileSync(join(dir, "checkpoints", "2.json"), JSON.stringify(carry(second)));
      expect(await new FileLogStore(dir).checkpoints()).toEqual([first, second]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
