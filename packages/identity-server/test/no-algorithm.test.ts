/**
 * KS-B3 — a runtime whose WebCrypto does not have the algorithm a key needs has judged nothing. A server that reads an
 * agent's token or a handshake on such a runtime says so of the runtime, by identity-core's `ALG_UNAVAILABLE`, and calls
 * no signature bad for it: what a genuine agent showed is never answered as what a forger shows.
 */

import { describe, expect, it } from "bun:test";
import { join } from "node:path";
import { base64ToBytes, bytesToBase64, signRaw } from "@kashscript/attest/ed25519";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { untoldOfAnAlgorithmUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { mintAgentToken, verifyAgentToken } from "../src/agent/token";
import { verifyHandshakeSignature } from "../src/handshake";
import { createIdentityServer } from "../src/index";
import { publishJwks } from "../src/jwks";
import type { SignatureAlgorithm } from "../src/types";

const AUD = "https://mcp.practice.invalid/mcp";

async function party() {
  const kp = await generateKeyPair();
  return { ...kp, did: deriveDid(kp.publicKey) };
}

/** What a reader answers: its reason, or `ok`. A thrown error is left to the caller. */
const reasonOf = async (call: Promise<{ readonly ok: boolean; readonly reason: unknown }>): Promise<unknown> => {
  const said = await call;
  return said.ok ? "ok" : said.reason;
};

describe("an algorithm the runtime does not have", () => {
  it("is said of the runtime, and never of an agent's token, however its owner's key is found", async () => {
    const [owner, agent] = await Promise.all([party(), party()]);
    const { token } = await mintAgentToken({ owner, agent: agent.did, audience: AUD, issuer: "https://as.practice.invalid", clientId: "c", scope: "read", expiresInSeconds: 300 });
    const ways = { "by its owner's name": {}, "by a key set": { jwks: publishJwks([{ publicKey: owner.publicKey, kid: owner.did }]) }, "by a key given": { publicKey: owner.publicKey } };
    const read = (given: string, opts: object) => reasonOf(verifyAgentToken(given, { expectedAudience: AUD, ...opts }));
    for (const [way, opts] of Object.entries(ways)) {
      expect([way, await read(token, opts)]).toEqual([way, "ok"]);
      expect([way, await saidLacking("Ed25519", () => read(token, opts))]).toEqual([way, "ALG_UNAVAILABLE"]);
      expect([way, await saidLacking("P-256", () => read(token, opts))]).toEqual([way, "ok"]);
    }
    // What a token shows before any key is asked is told as it was: here a header that names another algorithm.
    const [, claims, signature] = token.split(".");
    const other = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt", kid: owner.did })).toString("base64url")}.${claims}.${signature}`;
    expect(await saidLacking("Ed25519", () => read(other, {}))).toBe("UNSUPPORTED_ALG");
  });

  it("is said of the runtime, and never of a handshake's signature, under a key of either algorithm", async () => {
    const device = await party();
    const challenge = await createIdentityServer().issueHandshakeChallenge(device.did);
    const payload = base64ToBytes(challenge.payloadB64);
    const passkey = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const shown: Readonly<Record<"ed25519" | "ecdsa-p256", { readonly signatureB64: string; readonly publicKeyB64: string }>> = {
      ed25519: { signatureB64: bytesToBase64(await signRaw(payload, device.privateKey, device.publicKey)), publicKeyB64: bytesToBase64(device.publicKey) },
      "ecdsa-p256": {
        signatureB64: bytesToBase64(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkey.privateKey, payload as unknown as BufferSource))),
        publicKeyB64: bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("spki", passkey.publicKey))),
      },
    };
    const shake = (algorithm: SignatureAlgorithm, over: object = {}) => reasonOf(verifyHandshakeSignature({ challenge, algorithm, ...shown[algorithm as "ed25519"], ...over }));
    for (const [algorithm, its, another] of [["ed25519", "Ed25519", "P-256"], ["ecdsa-p256", "P-256", "Ed25519"]] as const) {
      expect([algorithm, await shake(algorithm)]).toEqual([algorithm, "ok"]);
      expect([algorithm, await saidLacking(its, () => shake(algorithm))]).toEqual([algorithm, "ALG_UNAVAILABLE"]);
      expect([algorithm, await saidLacking(another, () => shake(algorithm))]).toEqual([algorithm, "ok"]);
      // What is shown before any key is asked is told as it was.
      expect([algorithm, await saidLacking(its, () => shake(algorithm, { challenge: { ...challenge, expiresAtUnix: 1 } }))]).toEqual([algorithm, "EXPIRED_CHALLENGE"]);
      expect([algorithm, await saidLacking(its, () => shake(algorithm, { signatureB64: "not base64!" }))]).toEqual([algorithm, "INVALID_SIGNATURE_FORMAT"]);
    }
    // An algorithm this package does not have is the caller's to answer for, and keeps its own word.
    expect(await reasonOf(verifyHandshakeSignature({ challenge, algorithm: "rsa" as SignatureAlgorithm, ...shown.ed25519 }))).toBe("PUBKEY_ALGORITHM_UNSUPPORTED");
  });
});

describe("the source", () => {
  /** Each `catch` round an `await` that does not ask of an algorithm, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "pkce.ts: return false;": "hashes a code's verifier: SHA-256, which every WebCrypto has",
  };

  it("no `catch` takes a missing algorithm for a fault of what it reads, but the one named here with its reason", () => {
    expect(untoldOfAnAlgorithmUnder(join(import.meta.dir, "..", "src"))).toEqual(Object.keys(LEFT).sort());
  });
});
