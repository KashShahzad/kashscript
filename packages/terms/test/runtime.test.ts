/**
 * runtime.test.ts — what this runtime cannot do is said of the runtime (KS-B3). A receipt or a draft read in a moment
 * without memory, or on a runtime that has no Ed25519, was not judged: a good receipt is never told that its signature
 * is malformed, nor a good signer that it is no DID. One ask for memory is refused in turn, and the answer is the one
 * given with room, or the runtime's own error as itself.
 */

import { expect, test } from "bun:test";
import { join } from "node:path";

import { deriveDid, deriveDidP256, generateKeyPair, generateP256KeyPair, toDidKey } from "@kashscript/identity-core";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex } from "@noble/hashes/utils";

import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { untrueOf } from "../../attest/test/helpers/no-room";
import { buildCompletionReceipt, signCompletionReceipt, verifyCompletionReceipt } from "../src/completion-receipt";
import { compileManifest, type ManifestDraft } from "../src/manifest";
import type { PartyRef } from "../src/types";

const commitmentOf = (did: string): `0x${string}` => `0x${bytesToHex(keccak_256(new TextEncoder().encode(did)))}`;
const refOf = (did: string): PartyRef => ({ did, didCommitment: commitmentOf(did), kid: `${did}#sig-1` }) as PartyRef;

const [issuer, buyer, seller, attestor] = await Promise.all([generateKeyPair(), generateKeyPair(), generateKeyPair(), generateKeyPair()]);
const passkey = deriveDidP256((await generateP256KeyPair()).publicKey);
const parties = { buyer: refOf(deriveDid(buyer.publicKey)), seller: refOf(deriveDid(seller.publicKey)) };

const receipt = await signCompletionReceipt(
  buildCompletionReceipt({
    issuer: deriveDid(issuer.publicKey),
    manifestId: `kash-trade:0x${"ab".repeat(32)}`,
    blueprint: "OTDC",
    state: "Resolved",
    concludedAt: 1_760_000_000,
    buyer: { did: deriveDid(buyer.publicKey), didCommitment: parties.buyer.didCommitment },
    seller: { did: deriveDid(seller.publicKey), didCommitment: parties.seller.didCommitment },
  }),
  issuer.privateKey,
);

/** A draft whose attestor and whose witness are named by a key, in each of the two spellings a key has. */
const DRAFT: ManifestDraft = {
  v: 3,
  blueprint: "otdc",
  parties: { ...parties, attestors: [refOf(deriveDid(attestor.publicKey))] },
  price: { amount: "250000", currency: "PKR" },
  splits: [{ did: deriveDid(seller.publicKey), bps: 10_000, sweepFinal: true }],
  validation: { classThresholds: { 1: 1, 2: 0, 3: 0 }, priorityClasses: [1], threshold: 1 },
  softTimeoutAt: 1_760_086_400,
  hardTimeoutAt: 1_760_090_000,
  disputeTimeoutAt: 1_761_000_000,
  witnesses: { set: [refOf(toDidKey(passkey))], threshold: 1 },
  payload: { kind: "otdc", otdc: { deliveryClaim: "0x00", description: "a booking", buyerExpectation: "arrive on the day" } },
  metadata: {},
};

test("a moment without memory says nothing of a receipt or a draft", async () => {
  expect((await verifyCompletionReceipt(receipt)).valid).toBe(true);
  expect((await compileManifest(DRAFT)).manifestId).toMatch(/^kash-trade:0x[0-9a-f]{64}$/);
  expect(await untrueOf({ verifyCompletionReceipt: () => verifyCompletionReceipt(receipt), compileManifest: () => compileManifest(DRAFT) })).toEqual({});
}, 60_000);

test("an algorithm the runtime does not have says nothing of a receipt", async () => {
  const valid = (given: typeof receipt) => async () => (await verifyCompletionReceipt(given)).valid;
  expect(await saidLacking("Ed25519", valid(receipt))).toBe("ALG_UNAVAILABLE");
  expect(await saidLacking("P-256", valid(receipt))).toBe(true);
  // What a receipt shows before any key is asked is told as it was: here a signature made for something else.
  expect(await saidLacking("Ed25519", valid({ ...receipt, signature: { ...receipt.signature, dst: "kash-record-v1\n" } }))).toBe(false);
});

test("no `catch` takes what the runtime cannot do for a fault of what it reads", () => {
  const src = join(import.meta.dir, "..", "src");
  expect(untoldUnder(src)).toEqual([]);
  expect(untoldOfAnAlgorithmUnder(src)).toEqual([]);
});
