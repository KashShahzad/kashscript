/**
 * KS-B3 — a runtime whose WebCrypto does not know an algorithm has said nothing of the passkey, the entry or the rows it
 * was asked about either, as one with no memory for a moment has not (KS-B2, `no-room.test.ts`). A browser of 2024 has
 * no Ed25519, which a host's key is, and some passkeys. Each reader is asked on every good conformance case of its kind
 * where the runtime reads no key of one algorithm: it throws `ALG_UNAVAILABLE` where it needs that key, and answers as
 * it does everywhere else where it does not. A signature that was not checked is never one that does not verify, and a
 * row is never said not to be the ledger's.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { untoldOfAnAlgorithmUnder } from "../../attest/test/helpers/catches.ts";
import { type Lacking, lacking, saidLacking } from "../../attest/test/helpers/no-algorithm.ts";
import { type Authenticator, checkAssertion, checkEvidence, readHead, SeatDeviceBase, signedBy } from "../src/index.ts";

const { cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "specs", "tck", "seat@2", "cases.json"), "utf8")) as {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly cases: readonly { readonly name: string; readonly kind: string; readonly valid: boolean; readonly input: any }[];
};
const ALGORITHMS: readonly Lacking[] = ["Ed25519", "P-256"];
const NO_PASSKEY: Authenticator = { create: () => Promise.reject(new Error("PASSKEY_MISSING: this test makes no passkey.")), get: () => Promise.resolve(null) };

/** What a kind's reader is asked on a case, what it says where it can check, and which algorithms it needs for that case. */
interface Asked {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly ask: (input: any) => Promise<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly needs: (input: any) => readonly Lacking[];
}
const KINDS: Readonly<Record<string, Asked>> = {
  // Whether a key signed an entry.
  "signed-by": { ask: ({ envelope, key }) => signedBy(envelope, key), needs: ({ key }) => [resolveVerificationKey(key)!.type] },
  // Whether a passkey signed a challenge.
  assertion: {
    ask: async ({ assertion, passkey, challenge, origin, rpId }) => (await checkAssertion(assertion, passkey, challenge, { origin, rpId })).ok,
    needs: ({ passkey }) => [passkey.alg === "ES256" ? "P-256" : "Ed25519"],
  },
  // Whether evidence shows who signed what a row shows: the host's Ed25519 key opened the ledger, and a device's P-256 key signed each entry.
  evidence: { ask: async ({ evidence, shown, madeBy, ctx, held, declared }) => (await checkEvidence(evidence, shown, madeBy, ctx, held, declared ?? {})).checked, needs: () => ALGORITHMS },
  // What a head answer places under its head: the opening is the host's, and each take a device's under a passkey.
  placed: {
    ask: async ({ ledger, held, seat, answer }) => {
      const device = await SeatDeviceBase.make(NO_PASSKEY, ledger);
      await device.rememberHeads(held);
      if (seat !== null) device.remember(seat);
      return (await device.placedIn(answer)).takes.length === answer.placed.takes.length;
    },
    needs: ({ answer }) => (answer.placed.takes.length > 0 ? ALGORITHMS : ["Ed25519"]),
  },
};

describe("an algorithm the runtime does not have", () => {
  for (const [kind, { ask, needs }] of Object.entries(KINDS)) {
    test(`${kind}: is said of the runtime, and never of what was read`, async () => {
      const good = cases.filter((c) => c.kind === kind && c.valid);
      expect(good.length).toBeGreaterThan(0);
      const said: string[] = [];
      const want: string[] = [];
      for (const { name, input } of good) {
        expect([name, await ask(input)]).toEqual([name, true]);
        for (const alg of ALGORITHMS) {
          said.push(`${name}, no ${alg}: ${await saidLacking(alg, () => ask(input))}`);
          want.push(`${name}, no ${alg}: ${needs(input).includes(alg) ? "ALG_UNAVAILABLE" : "true"}`);
        }
      }
      expect(said).toEqual(want);
    });
  }

  test("a head is still read, and says itself that its signature was not checked", async () => {
    const { envelope, hostKey } = cases.find((c) => c.kind === "head" && c.valid)!.input;
    const read = await readHead(envelope, hostKey);
    if (!read.ok) throw new Error("the sample head does not read");
    expect(await lacking("Ed25519", () => readHead(envelope, hostKey))).toEqual({ ...read, payloadSha256: null, signatureChecked: false });
  });
});

describe("the source", () => {
  /** Each `catch` round an `await` that does not ask of an algorithm, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "proof.ts: return null;": "hashes a row: SHA-256, which every WebCrypto has",
  };

  test("no `catch` takes a missing algorithm for a fault of what it reads, but the one named here with its reason", () => {
    expect(untoldOfAnAlgorithmUnder(join(import.meta.dir, "..", "src"))).toEqual(Object.keys(LEFT).sort());
  });
});
