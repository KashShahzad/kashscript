#!/usr/bin/env bun
/**
 * Writes the worked example of a declared decision into `specs/attestation/examples/decision-declared/` (KS-A1;
 * ADR-0050 §2.7; `specs/attestation/README.md` §2.6a).
 *
 * **Run once; never regenerated.** The keys are made fresh here and thrown away: only public keys, DIDs and
 * signed bytes are written, so the example carries no key material. Every party is SAMPLE and every record
 * `practice: true`. The test (`test/declared.test.ts`) checks what was written, and never re-runs this.
 *
 *   bun scripts/declared-decision-example.ts        # refuses to overwrite the example
 *
 * The receipt is made in the spec's ceremony order (§2.3): the client signs the final bytes first, then the agency.
 * The declaration is the fund's alone, signed as `did:web:fund.example`; its key is the one the fund's DID
 * document would publish, which a checker fetches itself, so `context.json` writes it beside the identifiers.
 */

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64 } from "../src/ed25519";
import { bytesToHex } from "../src/chain";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "../src/dsse";
import { signBytes } from "../src/signing";
import {
  ATTESTATION_DST,
  DECLARED_DECISION_PROFILE,
  DECLARED_DECISION_STATEMENT,
  checkAttestation,
  checkDeclaredDecision,
  payloadSha256,
  verifyAttestationRecord,
  verifyDeclaredDecision,
  type AttestationBody,
} from "../src/attestation";

const OUT = join(import.meta.dir, "..", "..", "..", "specs", "attestation", "examples", "decision-declared");
const FUND = "did:web:fund.example";
const NOTE = "SAMPLE parties, practice only. Public identifiers and the fund's public key; no key material.";
const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`;

type Party = KashKeyPair & { readonly did: string; readonly keyid: string };
async function party(): Promise<Party> {
  const kp = await generateKeyPair();
  const did = deriveDid(kp.publicKey);
  return { ...kp, did, keyid: did };
}

async function main(): Promise<void> {
  if (existsSync(OUT)) throw new Error(`${OUT} exists — the example is generated once and never regenerated`);
  const [agency, client, fundKey] = await Promise.all([party(), party(), generateKeyPair()]);
  const fund: DsseSigner = { keyid: FUND, privateKey: fundKey.privateKey, publicKey: fundKey.publicKey };

  // The receipt: a SAMPLE agency's milestone, accepted by its client's key at grade 1 — the client signs, then the agency.
  const receiptBody: AttestationBody = {
    issuer: agency.did,
    kind: "receipt",
    outcome: "accepted",
    reference: { kind: "artefact", sha256: "c4e1a7f3b9d5c2e8a6f0b4d7e3a9c5f1b8d2e6a4c0f7b3d9e5a1c8f2b6d4e0a7" },
    statement: "Milestone 2 of the booking app, delivered and accepted.",
    profile: "client-signoff/1",
    counterparty: client.did,
    grade: 1,
    claimedAt: "2026-12-18T15:20:00Z",
    expiresAt: "2031-12-18T15:20:00Z",
    practice: true,
  };
  const base = checkAttestation(receiptBody);
  if (!base.ok) throw new Error(`the receipt does not check: ${base.faults.map((f) => f.code).join(", ")}`);
  const asked = await signEnvelope(receiptBody, ATTESTATION_DST, client, { canonical: true });
  const agencySig = await signBytes(agency, pae(asked.payloadType, base64ToBytes(asked.payload)), "der");
  const receipt: DsseEnvelope = { ...asked, signatures: [...asked.signatures, { keyid: agency.keyid, sig: bytesToBase64(agencySig) }] };
  const receiptCheck = await verifyAttestationRecord(receipt);
  if (!receiptCheck.ok) throw new Error(`the receipt's record does not check: ${receiptCheck.problems.map((p) => p.code).join(", ")}`);
  const receiptSha = await payloadSha256(receipt);

  // The declaration: a SAMPLE fund that pays on the agency's receipt says it decided on it, under no published rule.
  const body: AttestationBody = {
    issuer: FUND,
    kind: "assurance",
    outcome: "accepted",
    reference: { kind: "attestation", sha256: receiptSha },
    statement: DECLARED_DECISION_STATEMENT,
    profile: DECLARED_DECISION_PROFILE,
    claimedAt: "2026-12-21T10:05:00Z",
    expiresAt: "2028-12-21T10:05:00Z",
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "4096", statusListCredential: "https://fund.example/status/declarations/1" },
    practice: true,
  };
  const profile = checkDeclaredDecision(body);
  if (!profile.ok) throw new Error(`the declaration does not check: ${profile.faults.map((f) => f.code).join(", ")}`);
  const record = await signEnvelope(body, ATTESTATION_DST, fund, { canonical: true });
  const resolveKey = (keyid: string) => (keyid.split("#")[0] === FUND ? fundKey.publicKey : null);
  const check = await verifyDeclaredDecision(record, { resolveKey, receipt: { record: receipt } });
  if (!check.ok || check.declarer !== FUND || check.receiptIssuer !== agency.did) {
    throw new Error(`the declaration's record does not check: ${check.problems.map((p) => `${p.code} ${p.message}`).join("; ")}`);
  }

  mkdirSync(OUT, { recursive: true });
  const files: Record<string, string> = {
    "receipt.body.json": json(receiptBody),
    "receipt.dsse.json": json(receipt),
    "body.json": json(body),
    "record.dsse.json": json(record),
    "context.json": json({
      note: NOTE,
      declarer: FUND,
      declarerPublicKeyHex: bytesToHex(fundKey.publicKey),
      receipt: receiptSha,
      receiptIssuer: agency.did,
      receiptSigners: { issuer: agency.did, counterparty: client.did },
      record: check.contentId,
    }),
  };
  for (const [name, text] of Object.entries(files)) writeFileSync(join(OUT, name), text);
  process.stdout.write(`wrote ${Object.keys(files).length} files to ${OUT}\n`);
}

await main();
