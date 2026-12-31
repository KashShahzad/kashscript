/**
 * KS-H1's review, kept out of the public repository until terms 0.1.1 was on npm (2026-12-05; KS-B2, step 8): one
 * attestor is one signal. A key listed twice, however it is
 * written, a kid under another did, or a commitment that is not keccak-256 of its did is refused at compile. Red on
 * terms 0.1.0 (59f6364); the honest drafts, two keys, stay in the public `manifest.test.ts`.
 */

import { expect, test } from "bun:test";

import { deriveDid, generateKeyPair, toDidKey } from "@kashscript/identity-core";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex } from "@noble/hashes/utils";

import { compileManifest, type ManifestDraft } from "../../src/manifest";
import type { PartyRef } from "../../src/types";

const commitmentOf = (did: string): `0x${string}` => `0x${bytesToHex(keccak_256(new TextEncoder().encode(did)))}`;
const mkParty = async (): Promise<PartyRef> => {
  const did = deriveDid((await generateKeyPair()).publicKey);
  return { did, didCommitment: commitmentOf(did), kid: `${did}#sig-1` };
};
const [buyer, seller, x, y] = [await mkParty(), await mkParty(), await mkParty(), await mkParty()];

const of2 = (attestors: PartyRef[]): ManifestDraft => ({
  v: 3,
  blueprint: "otdc",
  parties: { buyer, seller, attestors },
  price: { amount: "250000", currency: "PKR" },
  splits: [{ did: seller.did, bps: 9_000 }, { did: buyer.did, bps: 1_000, sweepFinal: true }],
  validation: { classThresholds: { 1: 2, 2: 0, 3: 0 }, priorityClasses: attestors.map(() => 1 as const), threshold: 2 },
  softTimeoutAt: 1_760_086_400,
  hardTimeoutAt: 1_760_090_000,
  disputeTimeoutAt: 1_761_000_000,
  witnesses: { set: [x], threshold: 1 },
  payload: { kind: "otdc", otdc: { deliveryClaim: "0x00", description: "a booking", buyerExpectation: "arrive on the day" } },
  metadata: {},
});
const code = (draft: unknown) => compileManifest(draft as ManifestDraft);
const didKey = (did: string): `did:kash:${string}` => toDidKey(did) as string as `did:kash:${string}`;

test("one attestor is one signal: a key listed twice, a kid under another did, or a commitment not its did's is refused", async () => {
  await expect(compileManifest(of2([x, y]))).resolves.toBeDefined();
  // One did listed twice, under a second commitment: one attestor, whose word would be counted twice.
  await expect(code(of2([x, { did: x.did, didCommitment: commitmentOf(`${x.did}#second`), kid: `${x.did}#b` }]))).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  await expect(code(of2([x, x]))).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  // One key under two spellings.
  await expect(code(of2([x, { did: didKey(x.did), didCommitment: commitmentOf(didKey(x.did)), kid: `${didKey(x.did)}#b` as `did:kash:${string}#${string}` }]))).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  // A kid under another did: the second attestor's pinned key is the first's.
  await expect(code(of2([x, { ...y, kid: `${x.did}#b` }]))).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  // A commitment that is not keccak-256 of its did.
  await expect(code(of2([x, { ...y, didCommitment: x.didCommitment }]))).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  // The same for the dispute arbitrators and the witnesses.
  await expect(code({ ...of2([x, y]), validation: { ...of2([x, y]).validation, disputeArbitrators: [x, x], disputeThreshold: 2 } })).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
  await expect(code({ ...of2([x, y]), witnesses: { set: [x, x], threshold: 2 } })).rejects.toMatchObject({ code: "INVALID_MANIFEST" });
});

/* ── the second review ── */

const ref = (did: string, kid = `${did}#k`): PartyRef => ({ did, didCommitment: commitmentOf(did), kid } as unknown as PartyRef);
const z = await mkParty();
const withValidation = (attestors: PartyRef[], validation: Record<string, unknown>): unknown => ({ ...of2(attestors), validation });
/** How compile answers each draft: the TermsError's code, or what else happened. */
async function outcomes(cases: Record<string, unknown>): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const [name, draft] of Object.entries(cases)) {
    try {
      await code(draft);
      out[name] = "compiles";
    } catch (e) {
      out[name] = (e as { name?: string }).name === "TermsError" ? (e as { code: string }).code : `${(e as Error).name}: ${(e as Error).message}`;
    }
  }
  return out;
}

test("each class is a quorum of its own: a strict majority of the attestors assigned to it, and `threshold` their sum", async () => {
  expect(
    await outcomes({
      // "2 of 3" declared, while class 1 resolves on one signal.
      "2 of 3 declared, class 1 at 1": withValidation([x, y, z], { classThresholds: { 1: 1, 2: 0, 3: 0 }, priorityClasses: [1, 1, 1], threshold: 2 }),
      // One of class 2's two attestors resolves it alone.
      "class 2 at 1 of its 2": withValidation([x, y, z], { classThresholds: { 1: 1, 2: 1, 3: 0 }, priorityClasses: [1, 2, 2], threshold: 2 }),
      // "3 of 3" declared, while class 1 resolves on two.
      "3 of 3 declared, class 1 at 2": withValidation([x, y, z], { classThresholds: { 1: 2, 2: 0, 3: 0 }, priorityClasses: [1, 1, 1], threshold: 3 }),
      // A class the state machine never counts.
      "an attestor in class 4": withValidation([x, y, z], { classThresholds: { 1: 2, 2: 0, 3: 0 }, priorityClasses: [1, 1, 4], threshold: 2 }),
      // A class that can never reach its threshold.
      "class 2 at 2 of its 1": withValidation([x, y, z], { classThresholds: { 1: 2, 2: 2, 3: 0 }, priorityClasses: [1, 1, 2], threshold: 4 }),
    }),
  ).toEqual({
    "2 of 3 declared, class 1 at 1": "SUB_MAJORITY_QUORUM",
    "class 2 at 1 of its 2": "SUB_MAJORITY_QUORUM",
    "3 of 3 declared, class 1 at 2": "INVALID_MANIFEST",
    "an attestor in class 4": "INVALID_MANIFEST",
    "class 2 at 2 of its 1": "INVALID_MANIFEST",
  });
});

test("a listed signer is written as a DID terms can name: one key, or one domain, however it is spelled", async () => {
  const cases: Record<string, unknown> = {};
  // Spellings of one did:kash that are no DID at all.
  for (const alt of [`${x.did} `, ` ${x.did}`, x.did.replace("did:kash:", "DID:KASH:"), `${x.did}​`, `${x.did}?v=1`, `${x.did}/k`]) cases[JSON.stringify(alt)] = of2([x, ref(alt)]);
  // One domain spelled two ways: its case, an escaped dot, a trailing dot, its default port, an escaped letter.
  for (const [a, b] of [["did:web:a.example", "did:web:A.example"], ["did:web:a.example", "did:web:a%2Eexample"], ["did:web:a.example", "did:web:a.example."], ["did:web:a.example", "did:web:a.example%3A443"], ["did:web:a.example:uA", "did:web:a.example:u%41"]] as const) cases[`${a} and ${b}`] = of2([ref(a), ref(b)]);
  // A did:web with what no DID holds: a space, a path, a query.
  for (const alt of ["did:web:a.example ", "did:web:a.example/x", "did:web:a.example?x"]) cases[JSON.stringify(alt)] = of2([ref("did:web:a.example"), ref(alt)]);
  // A method whose spellings terms cannot know.
  cases["did:plc"] = of2([x, ref("did:plc:ewvi7nxzyoun6zhxrhs64oiz")]);
  // Longer than any signer's DID (`MAX_DID_LENGTH` in src/manifest.ts): reading it would cost more than it says.
  const LONGEST_DID = 1_024;
  cases["a did:kash past the bound"] = of2([x, ref(`did:kash:${"z".repeat(LONGEST_DID)}`)]);
  cases["a did:web past the bound"] = of2([x, ref(`did:web:${"a".repeat(LONGEST_DID)}.example`)]);
  expect(await outcomes(cases)).toEqual(Object.fromEntries(Object.keys(cases).map((n) => [n, "INVALID_MANIFEST"])));
});

test("a draft missing a list is refused by name, never with a TypeError", async () => {
  const cases: Record<string, unknown> = {
    "no parties": { ...of2([x, y]), parties: undefined },
    "no validation": { ...of2([x, y]), validation: undefined },
    "no witnesses": { ...of2([x, y]), witnesses: undefined },
    "no priorityClasses": withValidation([x, y], { classThresholds: { 1: 2, 2: 0, 3: 0 }, threshold: 2 }),
  };
  expect(await outcomes(cases)).toEqual(Object.fromEntries(Object.keys(cases).map((n) => [n, "INVALID_MANIFEST"])));
});
