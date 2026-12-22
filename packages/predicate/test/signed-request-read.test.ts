/**
 * TM-29r's fresh read (ADR-0046, its dated note *the fresh read*): what a door's request may carry that the person's
 * side must refuse though the door's own key signed it, and the strongest attacks that held, each with what stops it.
 *
 * Every request here is signed by the door's own key unless a test says otherwise, so what is refused is the request's
 * form and never its signature: a reader that let it through would read a request the standards say it must not.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { base64UrlToBytes, bytesToBase64Url } from "@kashscript/attest/ed25519";
import { decodeJws, jwkOf, signJws } from "@kashscript/attest/sd-jwt";
import { signBytes, type RawSigner } from "@kashscript/attest/signing";
import { compressP256PublicKey, decompressP256PublicKey, deriveDidForKey, encodeBase58, generateKeyPair, generateP256KeyPair, toDidKey } from "@kashscript/identity-core";
import { DID_CLIENT_PREFIX, openRuleRequest, readRule, REQUEST_OBJECT_TYP, ruleRequest, RuleError, signRule, signRuleRequest } from "../src/rule";
import { hiringRule } from "../src/fixtures";
import { hiringWorld, T0, type HiringWorld } from "./world";

const RESPONSE = "https://door.practice.invalid/answer";
const NONCE = "n-read-0123456789abcdef";
const STATE = "s-read-0123";
/** One transaction data item, base64url-encoded JSON (OpenID4VP §5.1): what a wallet that supports none must refuse. */
const TRANSACTION_DATA = ["eyJ0eXBlIjoicHJhY3RpY2UiLCJjcmVkZW50aWFsX2lkcyI6WyJwcm9qZWN0cyJdfQ"];

let w: HiringWorld;
beforeAll(async () => {
  w = await hiringWorld();
});

/** The door's own signed request: its claims, to change and sign again. */
const claimsOf = async () => (await signRuleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE, iatUnix: T0 }, w.door)).claims;

/** The one verification method a did:key names: `did:key:<multibase>#<multibase>` (did:key v0.9). */
const kidOf = (didKey: string): string => `${didKey}#${didKey.slice("did:key:".length)}`;

/** These claims, signed by the door's own key under its own client identifier and `kid`, with `header` added. */
async function byTheDoor(claims: object, header: Readonly<Record<string, unknown>> = {}): Promise<{ client_id: string; request: string }> {
  const did = toDidKey(w.door.did);
  const client_id = `${DID_CLIENT_PREFIX}${did}`;
  const request = await signJws({ typ: REQUEST_OBJECT_TYP, kid: kidOf(did), ...header }, { ...claims, client_id } as Record<string, unknown>, w.door);
  return { client_id, request };
}

/** What the person's side says: `opened`, or the refusal's words. */
async function reading(input: unknown, now = T0): Promise<string> {
  try {
    await openRuleRequest(input, now);
    return "opened";
  } catch (e) {
    if (e instanceof RuleError) return e.message;
    throw e;
  }
}

describe("TM-29r's fresh read · what the door's own key signed, and the person's side must still refuse", () => {
  test("a header that names a critical extension: this reader understands none, so the JWS is invalid (RFC 7515 §4.1.11), as attest's SD-JWT reader already holds", async () => {
    const claims = await claimsOf();
    expect(await reading(await byTheDoor(claims))).toBe("opened");
    for (const header of [{ crit: ["exp"], exp: T0 + 60 }, { crit: ["b64"], b64: true }, { crit: ["kash_door"], kash_door: 1 }, { crit: [] }]) {
      expect({ header, said: await reading(await byTheDoor(claims, header)) }).toEqual({ header, said: expect.stringContaining("crit") });
    }
  });

  test("an nbf ahead of the person's clock by more than the five minutes an iat may be: not yet to be accepted (RFC 7519 §4.1.5; JAR registers nbf for a request)", async () => {
    const claims = await claimsOf();
    expect(await reading(await byTheDoor({ ...claims, nbf: T0 + 300 }))).toBe("opened");
    expect(await reading(await byTheDoor({ ...claims, nbf: T0 + 301 }))).toContain("nbf");
    expect(await reading(await byTheDoor({ ...claims, nbf: String(T0) }))).toContain("nbf");
  });

  test("transaction_data, signed or not: this wallet supports none, so it must refuse the request (OpenID4VP §5, §8.4), as its ask path already does", async () => {
    const claims = await claimsOf();
    expect(await reading(await byTheDoor({ ...claims, transaction_data: TRANSACTION_DATA }))).toContain("transaction_data");
    const unsigned = { ...ruleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE }), transaction_data: TRANSACTION_DATA };
    expect(await reading(unsigned)).toContain("transaction_data");
    expect(await reading(JSON.stringify(unsigned))).toContain("transaction_data");
  });

  test("a redirect_uri beside the response_uri under direct_post, signed or not (OpenID4VP §8.2), as its ask path already refuses", async () => {
    const claims = await claimsOf();
    expect(await reading(await byTheDoor({ ...claims, redirect_uri: RESPONSE }))).toContain("redirect_uri");
    const unsigned = { ...ruleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE }), redirect_uri: RESPONSE };
    expect(await reading(unsigned)).toContain("redirect_uri");
  });
});

/* ── the attacks that held: each kept as a test, with what stops it ─────────────────────────────── */

const enc = new TextEncoder();
const b64uJson = (v: unknown): string => bytesToBase64Url(enc.encode(JSON.stringify(v)));
/** P-256's group order: `s` and `n - s` both verify in plain ECDSA, so a reader that takes both reads one signature two ways. */
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const toBig = (b: Uint8Array): bigint => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
const fromBig = (n: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * (31 - i))) & 0xffn));
/** A raw r‖s signature as DER, the form a JWS never carries (RFC 7518 §3.4). */
function der(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array): number[] => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = [...b.subarray(i)];
    return v[0]! & 0x80 ? [0, ...v] : v;
  };
  const r = int(raw.subarray(0, 32));
  const s = int(raw.subarray(32));
  return Uint8Array.from([0x30, r.length + s.length + 4, 0x02, r.length, ...r, 0x02, s.length, ...s]);
}
/** A JWS written by hand: this header, these claims, signed over its signing input by `signer` with nothing set for it. */
async function handSigned(header: Readonly<Record<string, unknown>>, claims: object, signer: RawSigner): Promise<string> {
  const input = `${b64uJson(header)}.${b64uJson(claims)}`;
  return `${input}.${bytesToBase64Url(await signBytes(signer, enc.encode(input), "raw"))}`;
}

/** A door that signs with P-256, its rule's author the same key (as TM-29r's own P-256 test has it). */
async function p256Door() {
  const p = await generateP256KeyPair();
  const houseDid = deriveDidForKey({ type: "P-256", publicKey: p.publicKey });
  const door = { ...p, alg: "ES256" as const, did: houseDid, keyid: houseDid };
  const rule = await readRule(await signRule(hiringRule({ ...w.parties, author: houseDid }), door));
  const signed = await signRuleRequest(rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE, iatUnix: T0 }, door);
  return { p, door, rule, ...signed, did: toDidKey(houseDid) };
}

describe("TM-29r's fresh read · the attacks that held", () => {
  test("A: a header naming another key — jwk, x5c, jku, x5u — signed by that key in the door's name is refused: the key comes only from the door's did:key (rule.ts, signedClaims), and nothing is fetched", async () => {
    const claims = await claimsOf();
    const did = toDidKey(w.door.did);
    const client_id = `${DID_CLIENT_PREFIX}${did}`;
    const theirs = { jwk: jwkOf(w.stranger.publicKey), x5c: ["MIIBszCCAVmgAwIBAgIUAA"], jku: "https://elsewhere.practice.invalid/jwks", x5u: "https://elsewhere.practice.invalid/cert" };
    for (const [name, value] of Object.entries(theirs)) {
      const request = await signJws({ typ: REQUEST_OBJECT_TYP, kid: kidOf(did), [name]: value }, { ...claims, client_id } as Record<string, unknown>, w.stranger);
      expect({ name, said: await reading({ client_id, request }) }).toEqual({ name, said: expect.stringContaining("signature does not hold") });
    }
  });

  test("A: an algorithm that is not the key's own, with a real signature by another key, either way round; and HS256 keyed by the door's public key, by its did:key, or by its multibase value (attest's verifyJws: the live profile's algorithms, and alg must be the key's)", async () => {
    const [p256, ed] = [await p256Door(), await claimsOf()];
    const attackerEd = await generateKeyPair();
    const attackerP = await generateP256KeyPair();
    const edDid = toDidKey(w.door.did);
    const cases: readonly (readonly [string, string, string])[] = [
      ["EdDSA over the P-256 door's key, signed by another Ed25519 key", `${DID_CLIENT_PREFIX}${p256.did}`, await handSigned({ typ: REQUEST_OBJECT_TYP, kid: kidOf(p256.did), alg: "EdDSA" }, p256.claims, { alg: "Ed25519", ...attackerEd })],
      ["ES256 over the Ed25519 door's key, signed by another P-256 key", `${DID_CLIENT_PREFIX}${edDid}`, await handSigned({ typ: REQUEST_OBJECT_TYP, kid: kidOf(edDid), alg: "ES256" }, { ...ed, client_id: `${DID_CLIENT_PREFIX}${edDid}` }, { alg: "ES256", ...attackerP })],
    ];
    for (const [how, client_id, request] of cases) {
      expect({ how, said: await reading({ client_id, request }) }).toEqual({ how, said: expect.stringContaining("signature does not hold") });
    }
    const input = `${b64uJson({ typ: REQUEST_OBJECT_TYP, kid: kidOf(edDid), alg: "HS256" })}.${b64uJson({ ...ed, client_id: `${DID_CLIENT_PREFIX}${edDid}` })}`;
    for (const secret of [w.door.publicKey, enc.encode(edDid), enc.encode(edDid.slice("did:key:".length))]) {
      const key = await crypto.subtle.importKey("raw", secret as unknown as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(input) as unknown as BufferSource));
      expect(await reading({ client_id: `${DID_CLIENT_PREFIX}${edDid}`, request: `${input}.${bytesToBase64Url(mac)}` })).toContain("signature does not hold");
    }
  });

  test("A: the P-256 door's own signature in its other form — s replaced by n − s, or DER — is refused, so one request object has one signature (identity-core's verifyP256: 64 raw bytes, low s)", async () => {
    const d = await p256Door();
    expect(await reading(d.request)).toBe("opened");
    const [h, p, s] = d.request.request.split(".") as [string, string, string];
    const raw = base64UrlToBytes(s);
    const highS = Uint8Array.from([...raw.subarray(0, 32), ...fromBig(P256_N - toBig(raw.subarray(32)))]);
    for (const [how, sig] of [["n − s", highS], ["DER", der(raw)]] as const) {
      expect({ how, said: await reading({ ...d.request, request: `${h}.${p}.${bytesToBase64Url(sig)}` }) }).toEqual({ how, said: expect.stringContaining("signature does not hold") });
    }
  });

  test("A: the JSON serialization, a fourth or fifth segment (a JWE's shape), or a detached payload, are not a compact JWS (attest's decodeJws: exactly three segments; rule.ts, signedClaims)", async () => {
    const { request } = await byTheDoor(await claimsOf());
    const [h, p, s] = request.split(".") as [string, string, string];
    const did = toDidKey(w.door.did);
    const client_id = `${DID_CLIENT_PREFIX}${did}`;
    for (const form of [JSON.stringify({ protected: h, payload: p, signature: s }), `${h}.${p}.${s}.${s}`, `${h}..${p}.${s}.${s}`, `${h}..${s}`]) {
      expect(await reading({ client_id, request: form })).toContain("not a compact JWS");
    }
    expect(decodeJws(request)).not.toBeNull();
  });

  test("B: a client identifier the door's own key signs, outside and inside alike, that is not decentralized_identifier: and one did:key in its one spelling, is refused: another case, a fragment, the prefix twice, the P-256 key uncompressed, the did:key's version form (rule.ts, signedClaims; identity-core's parseDidKeyMethod)", async () => {
    const d = await p256Door();
    const z = d.did.slice("did:key:".length);
    const uncompressed = `did:key:z${encodeBase58(Uint8Array.from([0x80, 0x24, ...decompressP256PublicKey(compressP256PublicKey(d.p.publicKey))]))}`;
    const variants: readonly (readonly [string, string])[] = [
      [`Decentralized_Identifier:${d.did}`, DID_CLIENT_PREFIX],
      [`${DID_CLIENT_PREFIX}${d.did}#${z}`, "did:key"],
      [`${DID_CLIENT_PREFIX}${DID_CLIENT_PREFIX}${d.did}`, "did:key"],
      [`${DID_CLIENT_PREFIX}${uncompressed}`, "did:key"],
      [`${DID_CLIENT_PREFIX}did:key:1:${z}`, "did:key"],
    ];
    for (const [client_id, said] of variants) {
      const request = await signJws({ typ: REQUEST_OBJECT_TYP, kid: `${client_id.slice(client_id.indexOf("did:"))}#${z}` }, { ...d.claims, client_id } as Record<string, unknown>, d.door);
      expect({ client_id, said: await reading({ client_id, request }) }).toEqual({ client_id, said: expect.stringContaining(said) });
    }
    // In a link, the client identifier is percent-decoded once, as any URL's query is: encoded once it reads, twice it is another identifier.
    const once = `openid4vp://?client_id=${encodeURIComponent(d.request.client_id)}&request=${d.request.request}`;
    const twice = `openid4vp://?client_id=${encodeURIComponent(encodeURIComponent(d.request.client_id))}&request=${d.request.request}`;
    expect([await reading(once), await reading(twice)]).toEqual(["opened", expect.stringContaining("identical")]);
  });

  test("B: the door's own key signing a request whose rule inside does not verify is refused (readRule, inside openRuleRequest)", async () => {
    const claims = await claimsOf();
    const env = claims.kash_rule;
    const sig = env.signatures[0]!.sig;
    const flipped = `${sig.slice(0, 10)}${sig[10] === "A" ? "B" : "A"}${sig.slice(11)}`;
    const tampered = { ...env, signatures: [{ ...env.signatures[0]!, sig: flipped }] };
    expect(await reading(await byTheDoor({ ...claims, kash_rule: tampered }))).toContain("not signed by its author");
  });

  test("F: a time claim that is not a number is refused, and a request with no iat and no exp is read — the plan's choice (ADR-0046 §2: exp optional), the desk's state used once", async () => {
    const claims = await claimsOf();
    expect(await reading(await byTheDoor({ ...claims, exp: String(T0 + 600) }))).toContain("run out");
    expect(await reading(await byTheDoor({ ...claims, iat: String(T0) }))).toContain("ahead");
    const { iat: _iat, ...noTimes } = claims;
    expect("exp" in noTimes).toBe(false);
    expect(await reading(await byTheDoor(noTimes))).toBe("opened");
  });
});
