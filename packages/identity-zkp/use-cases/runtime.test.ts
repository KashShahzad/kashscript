/**
 * What this runtime cannot do is said of the runtime (KS-B3). A disclosure read in a moment without memory, or on a
 * runtime that has no Ed25519, was not judged: a genuine one is never answered as one that does not hold. And a text of a
 * stranger's is read only as far as what it states can be long.
 */

import { afterEach, describe, expect, mock, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { encodeBase58, KashCryptoError, type SignedKashEvent } from "@kashscript/identity-core";
import { Signer } from "@kashscript/identity-core/signer";
import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { digitsDecoded } from "../../attest/test/helpers/digits";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { untrueOf } from "../../attest/test/helpers/no-room";
import {
  createBodyCommitment,
  createSelectiveDisclosure,
  KASH_HEADER_ATTESTATION_DST,
  rebindForVerifier,
  type SelectiveDisclosure,
  signHeaderAttestation,
  unwrapVerifierBoundDisclosure,
  verifySelectiveDisclosure,
} from "../src/disclosure";
import { KashZkpError } from "../src/errors";
import { createPrivacyProof, teardownProver } from "../src/prover";
import type { VerifyRequest } from "../src/types";
import { verifyPrivacyProof } from "../src/verifier";

const SRC = join(import.meta.dir, "..", "src");
const BODY = { citizenship: "Pakistan", dateOfBirth: "2005-04-15", isOver18: true } as const;

/** A signed record, and what its holder shows of it: with its header attested, `hidden` fields redacted. */
async function shown(hidden: readonly string[]) {
  const issuer = await Signer.generate();
  const commitment = await createBodyCommitment(BODY);
  const header = { did: issuer.did, lexicon: "kash.education.student-id@1.0.0", iat: "2026-12-26T00:00:00Z", cid: encodeBase58(commitment.root) };
  const event = { header, body: BODY, signature: await issuer.sign(header, BODY) } as SignedKashEvent;
  const headerAttestation = await signHeaderAttestation(header, (h) => issuer.sign(h, {}, { dst: KASH_HEADER_ATTESTATION_DST }));
  const make = () => createSelectiveDisclosure({ event, body: BODY, salts: commitment.salts, hiddenFields: hidden, headerAttestation });
  return { key: issuer.publicKey, make, disclosure: await make() };
}

/** The error a call ends in, by its class and its code. */
async function refusalOf(call: () => unknown): Promise<string> {
  try {
    return `answered ${JSON.stringify(await call())}`;
  } catch (e) {
    return e instanceof KashZkpError || e instanceof KashCryptoError ? `${e.name} ${e.code}` : String(e);
  }
}

const PROOF: VerifyRequest = {
  proof: { protocol: "groth16", curve: "bn128", pi_a: ["1", "2", "1"], pi_b: [["1", "2"], ["1", "2"], ["1", "0"]], pi_c: ["1", "2", "1"] },
  publicSignals: ["1"],
  verificationKey: { protocol: "groth16", curve: "bn128", nPublic: 1 },
} as unknown as VerifyRequest;

/** snarkjs, for a test: its `verify` ends as the test says. */
const snarkjs = (verify: () => unknown): void => void mock.module("snarkjs", () => ({ groth16: { verify: async () => verify() } }));

describe("a moment without memory", () => {
  test("says nothing of a disclosure: it holds, or the runtime's own error comes through", async () => {
    const part = await shown(["dateOfBirth"]);
    const whole = await shown([]);
    const bound = await rebindForVerifier({ disclosure: part.disclosure, audience: "did:web:library.example", ttlSeconds: 86_400 });
    expect(
      await untrueOf({
        "with a field hidden": () => verifySelectiveDisclosure(part.disclosure, part.key),
        "with every field shown": () => verifySelectiveDisclosure(whole.disclosure, whole.key),
        "bound to its reader": () => unwrapVerifierBoundDisclosure(bound, { expectedAudience: "did:web:library.example" }),
        "being made": part.make,
      }),
    ).toEqual({});
  }, 120_000);

  test("says nothing of a zero-knowledge proof", async () => {
    snarkjs(() => { throw new RangeError("Out of memory"); });
    await expect(verifyPrivacyProof(PROOF)).rejects.toThrow(new RangeError("Out of memory"));
    // What snarkjs itself finds wrong with a proof is still said of the proof.
    snarkjs(() => { throw new Error("point is not on the curve"); });
    expect(await refusalOf(() => verifyPrivacyProof(PROOF))).toBe("KashZkpError INVALID_PROOF");
  });
});

describe("a worker that could not be made for want of memory", () => {
  const real = globalThis.Worker;
  afterEach(() => {
    globalThis.Worker = real;
    teardownProver();
  });

  test("is not a host that has none", async () => {
    const prove = () => createPrivacyProof({ circuit: { id: "c", system: "groth16", wasm: "c.wasm", zkey: "c.zkey" }, witness: { a: 1 } } as unknown as Parameters<typeof createPrivacyProof>[0]);
    globalThis.Worker = class { constructor() { throw new RangeError("Out of memory"); } } as unknown as typeof Worker;
    await expect(prove()).rejects.toThrow(new RangeError("Out of memory"));
    globalThis.Worker = class { constructor() { throw new Error("no worker here"); } } as unknown as typeof Worker;
    expect(await refusalOf(prove)).toBe("KashZkpError WORKER_UNAVAILABLE");
  });
});

describe("what the runtime does not have", () => {
  test("Ed25519: nothing is said of a disclosure, attested or whole", async () => {
    for (const hidden of [["dateOfBirth"], []]) {
      const { disclosure, key } = await shown(hidden);
      expect(await saidLacking("Ed25519", () => verifySelectiveDisclosure(disclosure, key))).toBe("ALG_UNAVAILABLE");
      expect(await saidLacking("P-256", () => verifySelectiveDisclosure(disclosure, key))).toBe(true);
    }
  });

  test("what is shown before any key is asked is said as it was", async () => {
    const { disclosure, key } = await shown(["dateOfBirth"]);
    const changed = { ...disclosure, disclosed: { ...disclosure.disclosed, isOver18: { ...disclosure.disclosed.isOver18!, value: false } } };
    expect(await saidLacking("Ed25519", () => verifySelectiveDisclosure(changed, key))).toBe(false);
  });

  test("WebAssembly, which snarkjs is made of: nothing is said of a proof", async () => {
    const real = globalThis.WebAssembly;
    snarkjs(() => { throw new ReferenceError("WebAssembly is not defined"); });
    try {
      Reflect.deleteProperty(globalThis, "WebAssembly");
      expect(await refusalOf(() => verifyPrivacyProof(PROOF))).toBe("KashZkpError SNARKJS_UNAVAILABLE");
    } finally {
      globalThis.WebAssembly = real;
    }
    // A page whose policy forbids it.
    snarkjs(() => { throw new WebAssembly.CompileError("Refused to compile or instantiate WebAssembly module"); });
    expect(await refusalOf(() => verifyPrivacyProof(PROOF))).toBe("KashZkpError SNARKJS_UNAVAILABLE");
  });
});

describe("a stranger's base58", () => {
  /** A disclosure with one text of it written as `text`. */
  const withText = (d: SelectiveDisclosure, at: "salt" | "leaf" | "sibling" | "root", text: string): SelectiveDisclosure => {
    const hidden = d.redacted.dateOfBirth!;
    if (at === "salt") return { ...d, disclosed: { ...d.disclosed, isOver18: { ...d.disclosed.isOver18!, saltB58: text } } };
    if (at === "root") return { ...d, header: { ...d.header, cid: text } };
    const redacted = at === "leaf" ? { ...hidden, leafB58: text } : { ...hidden, siblingsB58: [text, ...hidden.siblingsB58.slice(1)] };
    return { ...d, redacted: { dateOfBirth: redacted } };
  };

  test("is read only as far as a hash, or a salt, can be long", async () => {
    const { disclosure, key } = await shown(["dateOfBirth"]);
    const said = async (at: "salt" | "leaf" | "sibling" | "root", digits: number) => await refusalOf(() => verifySelectiveDisclosure(withText(disclosure, at, "2".repeat(digits)), key));
    // One digit past the most that 32 bytes take, and past the most that is read of a salt.
    expect([await said("leaf", 45), await said("sibling", 45), await said("root", 45), await said("salt", 1_025)]).toEqual([
      "KashZkpError INVALID_INPUT",
      "KashZkpError INVALID_INPUT",
      "KashZkpError DISCLOSURE_INVALID_ROOT",
      "KashZkpError INVALID_INPUT",
    ]);
    // None of it is decoded: one digit more is no more work.
    for (const [at, past] of [["leaf", 45], ["sibling", 45], ["root", 45], ["salt", 1_025]] as const) {
      expect([at, (await digitsDecoded(() => said(at, past + 1))) - (await digitsDecoded(() => said(at, past)))]).toEqual([at, 0]);
    }
    // A salt somebody else made longer than ours is read, and gives another leaf.
    expect(await said("salt", 1_024)).toBe("answered false");
    // What is no base58 at all is said as it was.
    expect(await refusalOf(() => verifySelectiveDisclosure(withText(disclosure, "leaf", "0".repeat(45)), key))).toBe("KashCryptoError INVALID_ENCODING");
    expect(await refusalOf(() => verifySelectiveDisclosure(withText(disclosure, "root", "0".repeat(45)), key))).toBe("KashZkpError DISCLOSURE_INVALID_ROOT");
  });

  test("a disclosure whose salt is no text is malformed, and no crash", async () => {
    const { disclosure, key } = await shown(["dateOfBirth"]);
    for (const salt of [null, 5, {}] as unknown as readonly string[]) {
      expect(await refusalOf(() => verifySelectiveDisclosure(withText(disclosure, "salt", salt), key))).toBe("KashZkpError INVALID_INPUT");
    }
  });

  test("the source decodes none without saying how long it may be", () => {
    expect(readFileSync(join(SRC, "disclosure.ts"), "utf8")).not.toMatch(/\bdecodeBase58\b/);
  });
});

describe("the source", () => {
  /** Each `catch` that asks nothing of the runtime, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "worker.ts: .catch snarkjsPromise = null;": "the runtime's own words go to the prover, as the worker's failure and nothing of a proof",
    "worker.ts: if (aborted.has(msg.id)) { aborted.delete(msg.id); return; }": "the same",
  };
  /** And those round an `await` that do not ask of an algorithm. */
  const NO_ALGORITHM: Readonly<Record<string, string>> = {
    ...LEFT,
    "verifier.ts: throw new KashZkpError(": "loads snarkjs",
    "verifier.ts: if (refusesWebAssembly(err)) {": "asks of WebAssembly, which is all that snarkjs runs on",
  };

  test("no `catch` takes what the runtime cannot do for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(SRC)).toEqual(Object.keys(LEFT).sort());
    expect(untoldOfAnAlgorithmUnder(SRC)).toEqual(Object.keys(NO_ALGORITHM).sort());
  });
});
