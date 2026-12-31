/**
 * review-fixes.test.ts — OS-11 (2/2)f regression tests for paths outside the TCK kinds:
 * F3 (`rememberSignIn` DSSE `payloadType` and `body.v`).
 */
import { describe, expect, test } from "bun:test";
import { signEnvelope } from "@kashscript/attest/dsse";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { saidLacking } from "../../attest/test/helpers/no-algorithm.ts";
import {
  type Authenticator,
  bodyOf,
  bytesToBase64Url,
  challengeCode,
  type Challenge,
  ENTRY_PAYLOAD_TYPE,
  headPayloadOf,
  LedgerTree,
  own,
  rowLeafOf,
  SEAT_REQUEST_PAYLOAD_TYPE,
  SeatDeviceBase,
  sha256,
  utf8,
} from "../src/index.ts";

/** Minimal CBOR encoder for an ES256 COSE key map (just enough for a software test authenticator). */
function cborBytes(b: Uint8Array): Uint8Array {
  return new Uint8Array([0x58, b.length, ...b]);
}
function encodeEs256Cose(x: Uint8Array, y: Uint8Array): Uint8Array {
  // map(5): 1:2, 3:-7 (0x26), -1 (0x20):1, -2 (0x21):x, -3 (0x22):y
  return new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, ...cborBytes(x), 0x22, ...cborBytes(y)]);
}

function makeSoftwareAuth(origin: string, rpId: string): Authenticator {
  const creds = new Map<string, { privateKey: CryptoKey; cose: Uint8Array }>();
  return {
    async create(input) {
      const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
      const x = raw.slice(1, 33);
      const y = raw.slice(33, 65);
      const cose = encodeEs256Cose(x, y);
      const credIdBytes = crypto.getRandomValues(new Uint8Array(16));
      const credentialId = bytesToBase64Url(credIdBytes);
      creds.set(credentialId, { privateKey: kp.privateKey, cose });
      const rpHash = await sha256(utf8(rpId));
      const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + cose.length);
      authData.set(rpHash, 0);
      authData[32] = 0x45; // UP | UV | AT
      authData[53] = (credIdBytes.length >> 8) & 0xff;
      authData[54] = credIdBytes.length & 0xff;
      authData.set(credIdBytes, 55);
      authData.set(cose, 55 + credIdBytes.length);
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.create", challenge: input.challenge, origin, crossOrigin: false }));
      return {
        credentialId,
        clientDataJSON: bytesToBase64Url(clientDataJSON),
        authenticatorData: bytesToBase64Url(authData),
        publicKeyCose: bytesToBase64Url(cose),
        alg: -7,
      };
    },
    async get(input) {
      const id = input.allowCredentialIds?.[0] ?? [...creds.keys()][0];
      if (!id || !creds.has(id)) return null;
      const { privateKey } = creds.get(id)!;
      const rpHash = await sha256(utf8(rpId));
      const authData = new Uint8Array(37);
      authData.set(rpHash, 0);
      authData[32] = 0x05; // UP | UV
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.get", challenge: input.challenge, origin, crossOrigin: false }));
      const cdHash = await sha256(clientDataJSON);
      const toSign = new Uint8Array(authData.length + cdHash.length);
      toSign.set(authData, 0);
      toSign.set(cdHash, authData.length);
      const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, toSign));
      // Convert IEEE P1363 (r||s) to DER
      const trim = (b: Uint8Array) => {
        let i = 0;
        while (i < b.length - 1 && b[i] === 0) i++;
        const s = b.slice(i);
        return s[0]! >= 0x80 ? new Uint8Array([0, ...s]) : s;
      };
      const r = trim(rawSig.slice(0, 32));
      const s = trim(rawSig.slice(32, 64));
      const der = new Uint8Array([0x30, 2 + r.length + 2 + s.length, 0x02, r.length, ...r, 0x02, s.length, ...s]);
      return {
        credentialId: id,
        clientDataJSON: bytesToBase64Url(clientDataJSON),
        authenticatorData: bytesToBase64Url(authData),
        signature: bytesToBase64Url(der),
      };
    },
  };
}

async function makeChallenge(secret: Uint8Array, fields: Omit<Challenge, "code">): Promise<Challenge> {
  return { ...fields, code: await challengeCode(secret, fields) };
}

describe("F3: rememberSignIn checks DSSE payloadType and body.v on the take entry", () => {
  test("refuses a take signed under another DSSE payloadType or an unregistered body.v, and accepts a valid take", async () => {
    const origin = "https://acme.example";
    const rpId = "acme.example";
    const est = "est_0123456789abcdef01234567";
    const org = await generateKeyPair();
    const host = await generateKeyPair();
    const orgDid = deriveDid(org.publicKey);
    const hostKey = deriveDid(host.publicKey);
    const secret = await sha256(utf8("f3-test-secret"));
    const auth = makeSoftwareAuth(origin, rpId);
    const ledger = { establishment: est, orgDid, origin, rpId, hostKey };
    const dev = await SeatDeviceBase.make(auth, ledger);

    const tree = new LedgerTree();
    (await tree.grow(await rowLeafOf("0".repeat(64)), 0)).commit();
    const head = await signEnvelope(
      headPayloadOf(tree, hostKey, 1),
      "application/vnd.kash.log-checkpoint+json",
      { keyid: hostKey, privateKey: host.privateKey, publicKey: host.publicKey },
      { canonical: true },
    );

    const issuedAt = "2027-03-01T09:00:00.000Z";
    const until = "2027-03-01T09:05:00.000Z";
    const regCh = await makeChallenge(secret, { v: "challenge/2", purpose: "register", part: origin, establishment: est, origin, invitation: "inv_01", nonce: "n1", issuedAt, until });
    const siCh = await makeChallenge(secret, { v: "challenge/2", purpose: "sign-in", part: origin, establishment: est, origin, nonce: "n2", issuedAt, until });
    const takeEntry = await dev.takeSeat(
      { register: regCh, signIn: siCh, head },
      { role: "member", userName: "A" },
      { act: { name: "example.take", version: 1 } },
    );
    const origBody = bodyOf(takeEntry)!;
    const seatId = origBody.actor.kind === "seat" ? origBody.actor.seat : "";
    expect(seatId).not.toBe("");

    // Sign in again on a fresh device with the same passkey
    const dev2 = await SeatDeviceBase.make(auth, ledger);
    const siCh2 = await makeChallenge(secret, { v: "challenge/2", purpose: "sign-in", part: origin, establishment: est, origin, nonce: "n3", issuedAt, until });
    await dev2.signIn(siCh2);

    const rawSigner = {
      keyid: dev.did,
      alg: "ES256" as const,
      publicKey: dev.keepable.publicKeyRaw,
      sign: async (bytes: Uint8Array) => ({ signature: new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, dev.keepable.privateKey, own(bytes))), format: "raw" as const }),
    };

    const wrongTypeTake = await signEnvelope(origBody, SEAT_REQUEST_PAYLOAD_TYPE, rawSigner, { canonical: true });
    await expect(dev2.rememberSignIn({ seat: { id: seatId }, take: wrongTypeTake }, ["example.take"])).rejects.toThrow("SIGN_IN_SEAT");

    const wrongVersionTake = await signEnvelope({ ...origBody, v: "seat-request/1" }, ENTRY_PAYLOAD_TYPE, rawSigner, { canonical: true });
    await expect(dev2.rememberSignIn({ seat: { id: seatId }, take: wrongVersionTake }, ["example.take"])).rejects.toThrow("SIGN_IN_SEAT");

    // A runtime that cannot check the entry says that of itself, and the device then holds no seat (KS-B3).
    expect(await saidLacking("P-256", () => dev2.rememberSignIn({ seat: { id: seatId }, take: takeEntry }, ["example.take"]))).toBe("ALG_UNAVAILABLE");
    expect(dev2.seat).toBeNull();

    // Honest take still passes
    const kept = await dev2.rememberSignIn({ seat: { id: seatId }, take: takeEntry }, ["example.take"]);
    expect(kept.id).toBe(seatId);
  });
});
