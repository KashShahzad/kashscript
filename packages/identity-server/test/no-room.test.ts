/**
 * KS-B2 — a runtime that has no room for a moment has said nothing of the token, the request or the handshake it was
 * reading. Each reader a server runs is asked with one of its asks for memory refused, each in turn: it answers exactly
 * as it does with room, or the runtime's own error comes through as itself. A good token is never a forged one, and a
 * record a key has signed is never one it has not.
 */

import { describe, expect, it } from "bun:test";
import { join } from "node:path";
import { pae, signEnvelope } from "@kashscript/attest";
import { base64ToBytes, bytesToBase64, signRaw } from "@kashscript/attest/ed25519";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { untoldUnder } from "../../attest/test/helpers/catches";
import { refusedInTurn } from "../../attest/test/helpers/no-room";
import { mintAgentToken, verifyAgentToken } from "../src/agent/token";
import { acceptCountersignRequest, createCountersignRequest, decodeCompactCountersignRequest } from "../src/countersign";
import { verifyHandshakeSignature } from "../src/handshake";
import { createIdentityServer } from "../src/index";
import { publishJwks } from "../src/jwks";
import { codeChallengeS256, verifyPkce } from "../src/pkce";

const T = 1_800_000_000;
const AUD = "https://mcp.practice.invalid/mcp";

async function party() {
  const kp = await generateKeyPair();
  return { ...kp, did: deriveDid(kp.publicKey) };
}

/** Each call, with one ask refused in turn: what it answered that is not so. Nothing, for each. */
async function untrue(calls: Readonly<Record<string, () => unknown>>): Promise<Record<string, readonly string[]>> {
  const out: Record<string, readonly string[]> = {};
  for (const [name, call] of Object.entries(calls)) {
    const walk = await refusedInTurn(call, (said) => said.slice(0, 200));
    if (walk.asks === 0 || walk.through === 0) out[name] = [`of ${walk.asks} asks refused, none came through`];
    else if (walk.untrue.length > 0) out[name] = walk.untrue;
  }
  return out;
}

describe("a moment without memory", () => {
  it("an agent's token: the same answer, or the refusal, by its owner's own name and by a key set", async () => {
    const [owner, agent] = await Promise.all([party(), party()]);
    const { token } = await mintAgentToken({ owner, agent: agent.did, audience: AUD, issuer: "https://as.practice.invalid", clientId: "c", scope: "read", expiresInSeconds: 300 });
    const jwks = publishJwks([{ publicKey: owner.publicKey, kid: owner.did }]);
    // Each call names itself anew, so its name is left out of what is compared.
    const read = async (opts: Parameters<typeof verifyAgentToken>[1]) => ({ ...(await verifyAgentToken(token, opts)), traceId: null });
    expect((await read({ expectedAudience: AUD })).ok).toBe(true);
    expect((await read({ expectedAudience: AUD, jwks })).ok).toBe(true);
    expect(await untrue({ "by its owner's name": () => read({ expectedAudience: AUD }), "by a key set": () => read({ expectedAudience: AUD, jwks }) })).toEqual({});
  });

  it("a code's proof, a handshake and a request in a link: the same answer, or the refusal", async () => {
    const [host, device] = await Promise.all([party(), party()]);
    const verifier = "a-practice-verifier-of-forty-three-characters-or-more";
    const code = await codeChallengeS256(verifier);
    const challenge = await createIdentityServer().issueHandshakeChallenge(device.did);
    const signatureB64 = bytesToBase64(await signRaw(base64ToBytes(challenge.payloadB64), device.privateKey, device.publicKey));
    const shake = async () => ({ ...(await verifyHandshakeSignature({ challenge, signatureB64, algorithm: "ed25519", publicKeyB64: bytesToBase64(device.publicKey) })), verifiedAtUnix: 0 });
    const subject = await signEnvelope({ delivered: true }, "application/vnd.example.delivery+json", { keyid: host.did, publicKey: host.publicKey, privateKey: host.privateKey }, { canonical: true });
    const { compactB64u } = await createCountersignRequest({ subject, requesterDid: host.did, requesterPrivateKey: host.privateKey, statement: "Confirm.", ttlSeconds: 600, nowSec: T });
    expect([await verifyPkce(verifier, code), (await shake()).ok]).toEqual([true, true]);
    expect(await untrue({ verifyPkce: () => verifyPkce(verifier, code), verifyHandshakeSignature: shake, decodeCompactCountersignRequest: () => decodeCompactCountersignRequest(compactB64u) })).toEqual({});
  });

  it("a record this key has signed, under a name that names no key: it is not signed again", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await signEnvelope({ delivered: true }, "application/vnd.example.delivery+json", { keyid: host.did, publicKey: host.publicKey, privateKey: host.privateKey }, { canonical: true });
    const { request } = await createCountersignRequest({ subject: alone, requesterDid: host.did, requesterPrivateKey: host.privateKey, statement: "Confirm.", ttlSeconds: 600, nowSec: T });
    const sig = bytesToBase64(await signRaw(pae(alone.payloadType, base64ToBytes(alone.payload)), guest.privateKey, guest.publicKey));
    const subject = { ...alone, signatures: [...alone.signatures, { keyid: "front desk", sig }] };
    const accept = () => acceptCountersignRequest({ request, subject, signingKey: { did: guest.did, publicKey: guest.publicKey, privateKey: guest.privateKey, custody: "subject-generated" }, nowSec: T + 60 });
    expect(await accept()).toEqual({ ok: false, reason: "ALREADY_COUNTERSIGNED" });
    expect(await untrue({ acceptCountersignRequest: accept })).toEqual({});
  });
});

describe("the source", () => {
  /** Each `catch` that does not ask `rethrowIfOutOfRoom` first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    'countersign-page.ts: say("That did not go through. Nothing was recorded — you can close this page.");': "a page's own script, which says that nothing was sent and nothing of the record",
  };

  it("no `catch` takes any error for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(join(import.meta.dir, "..", "src"))).toEqual(Object.keys(LEFT).sort());
  });
});
