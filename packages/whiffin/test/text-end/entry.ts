/**
 * One question a process, asked by `../text-end.test.ts`: a function given a text that ends in half a character. It
 * prints what the function says, as JSON. The test file says why each has a process of its own.
 */

import { computeChainSummary } from "../../src/report";

const HALF = "\ud800";

/** A ledger of one row, whose first link names the hash of the genesis label. */
export const LEDGER = [
  {
    signed: { grant: { grantId: "grant_1" } },
    transitions: [{ grantId: "grant_1", toState: "ISSUED", actorDid: "did:kash:actor", actorClass: "OPERATOR", reason: "r", code: "c", atUnix: 1 }],
  },
] as unknown as Parameters<typeof computeChainSummary>[0];

export const ASKED: Readonly<Record<string, () => Promise<unknown>>> = {
  "a chain's genesis label": async () => (await computeChainSummary(LEDGER, `abc${HALF}`)).links.map((l) => [l.prevHashHex, l.rowHashHex]),
};

if (import.meta.main) {
  console.log(JSON.stringify(await ASKED[process.argv[2]!]!()));
}
