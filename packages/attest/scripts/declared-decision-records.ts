#!/usr/bin/env bun
/**
 * Writes the signed conformance cases of a declared decision into `specs/attestation/tck/decision.declared@1/records.json`
 * (KS-A1b; ADR-0050's note of 2026-12-24; `specs/attestation/README.md` §2.8).
 *
 * `cases.json`, beside it, holds bodies and nothing signed. These are records: what only a signature, a receipt beside
 * it, or the text itself can show. Each case carries the public keys a checker is given and what the reader must say.
 *
 * **Run once; never regenerated.** The keys are made fresh here and thrown away: only public keys, DIDs and signed
 * bytes are written. Every party is SAMPLE. The test (`test/declared.test.ts`) checks what was written, and never re-runs this.
 *
 *   bun scripts/declared-decision-records.ts        # refuses to overwrite the file
 */

import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deriveDid, generateKeyPair, toDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64 } from "../src/ed25519";
import { bytesToHex, hexToBytes } from "../src/chain";
import { pae, parseEnvelope, signEnvelope, type DsseEnvelope, type DsseSigner } from "../src/dsse";
import { signBytes } from "../src/signing";
import { TRUST_LIST_FORMAT, recordIdOf, signTrustList, verifyTrustList } from "../src/holder";
import {
  ATTESTATION_DST,
  DECLARED_DECISION_PROFILE,
  DECLARED_DECISION_STATEMENT,
  payloadSha256,
  verifyDeclaredDecision,
  type AttestationBody,
} from "../src/attestation";

const OUT = join(import.meta.dir, "..", "..", "..", "specs", "attestation", "tck", "decision.declared@1", "records.json");
const FUND = "did:web:fund.example";
const AGENCY = "did:web:agency.example";
/** The time every case is read at: 2026-12-24T00:00:00Z. */
const AT = 1_798_070_400;
const DAY = 86_400;
const ABOUT =
  "Conformance cases for a declared decision's record (specs/attestation/README.md §2.6a; ADR-0050's note of 2026-12-24), signed: what only a signature, a receipt beside it, or the text itself can show. " +
  "Each case gives `record`, the declaration's envelope, or a string where the case is about its text; `receipt`, the one presented beside it, in the same two forms, where one is; " +
  "`keys`, the Ed25519 public keys the checker is given, in hex, each for that exact keyid and no other (a did:kash is its own key); `trustLists` and the `pinnedPublishers` they are read with; and `at`, the unix time a listing is read at. " +
  "A reader must reach `valid` with exactly the listed problem codes, and give back `declarer` and `receiptIssuer`, null where it gives none. " +
  "`recordId`, where given, is the record's id under the holder contract: the SHA-256 of the RFC 8785 form of the envelope's DSSE members alone. " +
  "Every party is SAMPLE, and the keys were made for this file and thrown away. Some records carry no practice mark because the rule under test reads it: none of them is a real record. " +
  "Reference implementation: @kashscript/attest/attestation's verifyDeclaredDecision.";

type Party = KashKeyPair & { readonly did: string; readonly keyid: string };
async function party(): Promise<Party> {
  const kp = await generateKeyPair();
  const did = deriveDid(kp.publicKey);
  return { ...kp, did, keyid: did };
}
const as = (k: KashKeyPair, keyid: string): DsseSigner => ({ keyid, privateKey: k.privateKey, publicKey: k.publicKey });
async function withSignature(e: DsseEnvelope, signer: DsseSigner): Promise<DsseEnvelope> {
  const sig = await signBytes(signer, pae(e.payloadType, base64ToBytes(e.payload)), "der");
  return { ...e, signatures: [...e.signatures, { keyid: signer.keyid, sig: bytesToBase64(sig) }] };
}

interface Case {
  readonly name: string;
  readonly record: DsseEnvelope | string;
  readonly receipt?: DsseEnvelope | string;
  readonly keys: Readonly<Record<string, string>>;
  readonly trustLists?: readonly DsseEnvelope[];
  readonly pinnedPublishers?: readonly string[];
  readonly at: number;
  readonly valid: boolean;
  readonly problems: readonly string[];
  readonly declarer: string | null;
  readonly receiptIssuer: string | null;
  readonly recordId?: string;
}

async function main(): Promise<void> {
  if (existsSync(OUT)) throw new Error(`${OUT} exists — the cases are written once and never regenerated`);
  const [fund, webAgency, agency, client, listed, publisher] = await Promise.all([generateKeyPair(), generateKeyPair(), party(), party(), party(), party()]);

  const receiptBy = async (issuer: string, signer: DsseSigner, practice: boolean): Promise<DsseEnvelope> => {
    const body: AttestationBody = {
      issuer,
      kind: "receipt",
      outcome: "accepted",
      reference: { kind: "artefact", sha256: "5d2f8b1c7e4a9063f1d8c5b2a7e6943c0b8f5d1e2a7c4963d0e8b5f1a2c7d493" },
      statement: "Milestone 1 of a sample site, delivered and accepted.",
      profile: "client-signoff/1",
      counterparty: client.did,
      grade: 1,
      claimedAt: "2026-12-18T15:20:00Z",
      expiresAt: "2031-12-18T15:20:00Z",
      ...(practice ? { practice: true } : {}),
    };
    return withSignature(await signEnvelope(body, ATTESTATION_DST, client, { canonical: true }), signer);
  };
  const declare = async (issuer: string, receipt: DsseEnvelope, signer: DsseSigner, practice = true): Promise<DsseEnvelope> => {
    const body: AttestationBody = {
      issuer,
      kind: "assurance",
      outcome: "accepted",
      reference: { kind: "attestation", sha256: await payloadSha256(receipt) },
      statement: DECLARED_DECISION_STATEMENT,
      profile: DECLARED_DECISION_PROFILE,
      claimedAt: "2026-12-21T10:05:00Z",
      expiresAt: "2028-12-21T10:05:00Z",
      ...(practice ? { practice: true } : {}),
    };
    return signEnvelope(body, ATTESTATION_DST, signer, { canonical: true });
  };

  const practice = await receiptBy(agency.did, agency, true);
  const real = await receiptBy(agency.did, agency, false);
  const byWeb = await receiptBy(AGENCY, as(webAgency, `${AGENCY}#key-1`), true);
  const plain = await declare(FUND, practice, as(fund, FUND));
  const plainId = await recordIdOf({ kind: "dsse", value: plain });
  const list = await signTrustList(
    {
      format: TRUST_LIST_FORMAT,
      listId: "sample-declarers",
      version: 1,
      publisher: publisher.did,
      issuedAtUnix: AT - DAY,
      validFromUnix: AT - DAY,
      validUntilUnix: AT + DAY,
      floor: { version: "VISION §4 draft, 2026-10-18" },
      issuers: [{ issuerId: listed.did, label: "A fund (sample)", keys: [], dsts: [ATTESTATION_DST], validFromUnix: AT - DAY, validUntilUnix: AT + DAY }],
    },
    publisher,
  );
  const fundKey = { [FUND]: bytesToHex(fund.publicKey) };
  const pinned = { trustLists: [list], pinnedPublishers: [publisher.did], keys: {}, at: AT };
  const web = { keys: fundKey, at: AT };
  const good = { valid: true, problems: [] as string[] };
  const refused = (...problems: string[]) => ({ valid: false, problems, declarer: null });
  // A text, for what a parsed object cannot say. `first` goes in front of the envelope's own members.
  const text = (e: DsseEnvelope, first: string): string => JSON.stringify(e).replace("{", `{${first}`);
  const other = await declare(FUND, real, as(fund, FUND));

  const cases: Case[] = [
    { name: "a practice declaration on a practice receipt", record: plain, receipt: practice, ...web, ...good, declarer: FUND, receiptIssuer: agency.did, recordId: plainId },
    { name: "a practice declaration on a receipt that is not marked practice: it checks, and reads as practice", record: await declare(FUND, real, as(fund, FUND)), receipt: real, ...web, ...good, declarer: FUND, receiptIssuer: agency.did },
    { name: "a declaration not marked practice, on a receipt not marked practice", record: await declare(FUND, real, as(fund, FUND), false), receipt: real, ...web, ...good, declarer: FUND, receiptIssuer: agency.did },
    { name: "a declaration not marked practice, on a practice receipt: a real declaration never stands on one", record: await declare(FUND, practice, as(fund, FUND), false), receipt: practice, ...web, ...refused("DECLARED_ON_PRACTICE"), receiptIssuer: agency.did },
    { name: "the same with no receipt beside it: nothing here can tell, so it checks, and the reader says what it did not read", record: await declare(FUND, practice, as(fund, FUND), false), ...web, ...good, declarer: FUND, receiptIssuer: null },
    { name: "a receipt whose issuer is a did:web, under a fragment the checker has a key for", record: await declare(FUND, byWeb, as(fund, FUND)), receipt: byWeb, keys: { ...fundKey, [`${AGENCY}#key-1`]: bytesToHex(webAgency.publicKey) }, at: AT, ...good, declarer: FUND, receiptIssuer: AGENCY },
    { name: "a did:web declarer under a fragment its DID document lists: the checker has a key for that exact keyid", record: await declare(FUND, practice, as(fund, `${FUND}#key-2`)), receipt: practice, keys: { ...fundKey, [`${FUND}#key-2`]: bytesToHex(fund.publicKey) }, at: AT, ...good, declarer: FUND, receiptIssuer: agency.did },
    { name: "a did:web declarer under a fragment the checker has no key for, though it has the bare name's", record: await declare(FUND, practice, as(fund, `${FUND}#any-words-at-all`)), receipt: practice, ...web, ...refused("DECLARED_SIGNERS", "ISSUER_SIGNATURE"), receiptIssuer: agency.did },
    { name: "the declarer's signature under its bare name, and one more under such a fragment", record: await withSignature(plain, as(fund, `${FUND}#any-words-at-all`)), receipt: practice, ...web, ...refused("DECLARED_SIGNERS"), receiptIssuer: agency.did },
    { name: "a did:kash declarer that a pinned list lists, under its bare name", record: await declare(listed.did, practice, listed), receipt: practice, ...pinned, ...good, declarer: listed.did, receiptIssuer: agency.did },
    { name: "the same declarer under a fragment: its key names itself, so nothing lists one", record: await declare(listed.did, practice, as(listed, `${listed.did}#any-words-at-all`)), receipt: practice, ...pinned, ...refused("DECLARED_SIGNERS"), receiptIssuer: agency.did },
    { name: "the same declarer under the did:key of the same key", record: await declare(listed.did, practice, as(listed, toDidKey(listed.did))), receipt: practice, ...pinned, ...refused("DECLARED_SIGNERS"), receiptIssuer: agency.did },
    {
      name: "members DSSE does not define, on the envelope and on its signature: ignored, and the record's id is the first case's",
      record: { ...plain, note: "a member DSSE does not define", signatures: plain.signatures.map((s) => ({ ...s, note: "another" })) } as unknown as DsseEnvelope,
      receipt: practice, ...web, ...good, declarer: FUND, receiptIssuer: agency.did, recordId: plainId,
    },
    { name: "a member DSSE does not define, named twice in the text: ignored whole", record: text(plain, `"note":1,"note":{"payload":1,"payload":2},`), receipt: practice, ...web, ...good, declarer: FUND, receiptIssuer: agency.did, recordId: plainId },
    { name: "the payload named twice in the text: two readers could take two records from it", record: text(plain, `"payload":${JSON.stringify(other.payload)},`), receipt: practice, ...web, ...refused("MALFORMED"), receiptIssuer: null },
    { name: "the payload named twice, once with an escape", record: text(plain, `"p\\u0061yload":${JSON.stringify(other.payload)},`), receipt: practice, ...web, ...refused("MALFORMED"), receiptIssuer: null },
    { name: "a signature's keyid named twice in the text", record: JSON.stringify(plain).replace(`{"keyid":`, `{"keyid":"any words at all","keyid":`), receipt: practice, ...web, ...refused("MALFORMED"), receiptIssuer: null },
    { name: "a receipt whose text names its payload twice", record: plain, receipt: text(practice, `"payload":${JSON.stringify(real.payload)},`), ...web, ...refused("RECEIPT_NOT_A_RECEIPT"), receiptIssuer: null },
  ];

  // What is written is what the reader says today, or nothing is written.
  for (const c of cases) {
    const trustLists = await Promise.all((c.trustLists ?? []).map((l) => verifyTrustList(l, { pinnedPublishers: [...(c.pinnedPublishers ?? [])], nowSec: c.at })));
    const r = await verifyDeclaredDecision(c.record, {
      resolveKey: (keyid) => (Object.hasOwn(c.keys, keyid) ? hexToBytes(c.keys[keyid]!) : null),
      trustLists,
      nowSec: c.at,
      ...(c.receipt !== undefined ? { receipt: { record: c.receipt } } : {}),
    });
    const said = { valid: r.ok, problems: [...new Set(r.problems.map((p): string => p.code))].sort(), declarer: r.declarer, receiptIssuer: r.receiptIssuer };
    const wanted = { valid: c.valid, problems: [...c.problems].sort(), declarer: c.declarer, receiptIssuer: c.receiptIssuer };
    if (JSON.stringify(said) !== JSON.stringify(wanted)) throw new Error(`${c.name}: the reader says ${JSON.stringify(said)}`);
    if (c.recordId !== undefined && (await recordIdOf({ kind: "dsse", value: typeof c.record === "string" ? parseEnvelope(c.record) : c.record })) !== c.recordId) throw new Error(`${c.name}: another record id`);
  }

  writeFileSync(OUT, `${JSON.stringify({ profile: DECLARED_DECISION_PROFILE, about: ABOUT, cases }, null, 2)}\n`);
  process.stdout.write(`wrote ${cases.length} cases to ${OUT}\n`);
}

await main();
