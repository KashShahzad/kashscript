/**
 * TM-29r (ADR-0046): a door's request, signed in OpenID4VP 1.0's own form — a request object by value (JAR), typed
 * `oauth-authz-req+jwt`, under the `decentralized_identifier:` prefix with the door's `did:key`, signed by the rule's
 * author or the anchor whose adoption it carries. The person's side derives the key from the DID on the device, checks
 * the signature, and reads only the signed claims, so the answer can go nowhere but the `response_uri` the door signed.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { bytesToBase64Url } from "@kashscript/attest/ed25519";
import { decodeJws, signJws, type JwsSigner } from "@kashscript/attest/sd-jwt";
import { deriveDidForKey, deriveDidKey, generateP256KeyPair, toDidKey } from "@kashscript/identity-core";
import { readAdoption, signAdoption } from "../src/adoption";
import { buildPacket, checkPacket, type PacketEntry } from "../src/packet";
import { DID_CLIENT_PREFIX, openRuleRequest, readRule, REQUEST_OBJECT_TYP, ruleRequest, RuleError, SELF_ISSUED_AUDIENCE, signRule, signRuleRequest } from "../src/rule";
import { hiringAdoption, hiringRule } from "../src/fixtures";
import { AS_OF, englishCert, hiringWorld, party, T0, type HiringWorld } from "./world";

const RESPONSE = "https://door.practice.invalid/answer";
const ELSEWHERE = "https://elsewhere.practice.invalid/answer";
const NONCE = "n-signed-0123456789abcdef";
const STATE = "s-signed-0123";

let w: HiringWorld;
beforeAll(async () => {
  w = await hiringWorld();
});

/** The door's own request, signed by `signer` (the door unless a test says otherwise). */
const sign = (over: Partial<Parameters<typeof signRuleRequest>[1]> = {}, signer: JwsSigner = w.door) =>
  signRuleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE, iatUnix: T0, ...over }, signer);

/** The one verification method a did:key names: `did:key:<multibase>#<multibase>` (did:key v0.9). */
const kidOf = (didKey: string): string => `${didKey}#${didKey.slice("did:key:".length)}`;

/** A request object as anyone could write one: these claims, this header, this key. */
const object = (claims: object, header: Record<string, unknown>, signer: JwsSigner): Promise<string> => signJws(header, claims as Record<string, unknown>, signer);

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

describe("TM-29r · a door signs its request in OpenID4VP's own form", () => {
  test("a request object by value under decentralized_identifier: with the door's did:key, typed, aud self-issued, the rule still a parameter, and it reads back as an object, as JSON and as a link", async () => {
    const { request, claims } = await sign();
    const did = deriveDidKey({ type: "Ed25519", publicKey: w.door.publicKey });
    expect(request).toEqual({ client_id: `${DID_CLIENT_PREFIX}${did}`, request: request.request });
    const jws = decodeJws(request.request)!;
    expect(jws.header).toEqual({ typ: REQUEST_OBJECT_TYP, kid: kidOf(did), alg: "EdDSA" });
    expect(jws.payload).toEqual(claims as unknown as Record<string, unknown>);
    expect(claims).toMatchObject({
      aud: SELF_ISSUED_AUDIENCE,
      iat: T0,
      client_id: request.client_id,
      response_type: "vp_token",
      response_mode: "direct_post",
      response_uri: RESPONSE,
      nonce: NONCE,
      state: STATE,
      kash_rule_sha256: w.rule.hash,
    });
    expect(claims.kash_rule).toEqual(w.rule.envelope);
    // §5.9.3: all metadata but the key comes from client_metadata — the formats its own query names.
    expect(claims.client_metadata).toEqual({ vp_formats_supported: { "kash-artifact": {}, "dc+sd-jwt": {} } });
    for (const absent of ["iss", "sub", "exp", "request", "request_uri"]) expect({ absent, there: absent in claims }).toEqual({ absent, there: false });

    const link = `openid4vp://?client_id=${encodeURIComponent(request.client_id)}&request=${request.request}`;
    for (const input of [request, JSON.stringify(request), link]) {
      const opened = await openRuleRequest(input, T0);
      expect(opened.signed).toEqual({ requestObject: request.request, did });
      expect(opened.request).toEqual(claims);
      expect(opened.rule.hash).toBe(w.rule.hash);
    }
  });

  test("a P-256 door signs ES256, under the zDn… did:key of the key that signed its rule", async () => {
    const p = await generateP256KeyPair();
    const houseDid = deriveDidForKey({ type: "P-256", publicKey: p.publicKey });
    const door = { ...p, alg: "ES256" as const, did: houseDid, keyid: houseDid };
    const rule = await readRule(await signRule(hiringRule({ ...w.parties, author: houseDid }), door));
    const { request, claims } = await signRuleRequest(rule, { nonce: NONCE, responseUri: RESPONSE, iatUnix: T0 }, door);
    const did = toDidKey(houseDid);
    expect(did.startsWith("did:key:zDn")).toBe(true);
    expect(request.client_id).toBe(`${DID_CLIENT_PREFIX}${did}`);
    expect(decodeJws(request.request)!.header).toEqual({ typ: REQUEST_OBJECT_TYP, kid: kidOf(did), alg: "ES256" });
    expect((await openRuleRequest(request, T0)).request).toEqual(claims);
  });

  test("an anchor signs its own request under its adoption; the author cannot sign the anchor's, nor a stranger anyone's", async () => {
    const anchor = await party();
    const adoption = await readAdoption(await signAdoption(hiringAdoption(anchor.did, w.rule), w.rule, anchor), w.rule);
    const { request, claims } = await sign({ adoption }, anchor);
    expect(request.client_id).toBe(`${DID_CLIENT_PREFIX}${toDidKey(anchor.did)}`);
    expect(claims.kash_adoption_sha256).toBe(adoption.hash);
    expect((await openRuleRequest(request, T0)).adoption?.hash).toBe(adoption.hash);
    await expect(sign({ adoption }, w.door)).rejects.toThrow("the door's own key");
    await expect(sign({}, w.stranger)).rejects.toThrow("the door's own key");
  });

  test("the signer refuses what a door may not send: a nonce that is not URL-safe, an end before its start", async () => {
    await expect(sign({ nonce: "n with spaces 0123456789" })).rejects.toThrow("URL-safe");
    await expect(sign({ expUnix: T0 })).rejects.toThrow("after it is signed");
    expect((await sign({ expUnix: T0 + 600 })).claims.exp).toBe(T0 + 600);
  });
});

describe("TM-29r · the person's side refuses, before showing anything", () => {
  test("a request signed by a key that is not the door's, in its own name, carrying the door's rule", async () => {
    const { claims } = await sign();
    const did = toDidKey(w.stranger.did);
    const own = { ...claims, client_id: `${DID_CLIENT_PREFIX}${did}` };
    const request = await object(own, { typ: REQUEST_OBJECT_TYP, kid: kidOf(did) }, w.stranger);
    expect(await reading({ client_id: own.client_id, request })).toContain("not the door's");
  });

  test("a request signed by a key that is not the door's, in the door's name", async () => {
    const { request, claims } = await sign();
    const forged = await object(claims, { typ: REQUEST_OBJECT_TYP, kid: kidOf(toDidKey(w.door.did)) }, w.stranger);
    expect(await reading({ client_id: request.client_id, request: forged })).toContain("signature does not hold");
  });

  test("a request object whose claims were changed after the door signed it — its response_uri sent elsewhere", async () => {
    const { request, claims } = await sign();
    const [header, , signature] = request.request.split(".");
    const payload = bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ ...claims, response_uri: ELSEWHERE })));
    expect(await reading({ client_id: request.client_id, request: `${header}.${payload}.${signature}` })).toContain("signature does not hold");
  });

  test("only the request object's own claims are read: a response_uri, nonce or state beside it is ignored", async () => {
    const { request } = await sign();
    const beside = { ...request, response_uri: ELSEWHERE, nonce: "n-beside-0123456789abcdef", state: "beside", response_mode: "direct_post.jwt" };
    const link = `openid4vp://?client_id=${encodeURIComponent(request.client_id)}&request=${request.request}&response_uri=${encodeURIComponent(ELSEWHERE)}&state=beside`;
    for (const input of [beside, JSON.stringify(beside), link]) {
      const { request: read } = await openRuleRequest(input, T0);
      expect({ uri: read.response_uri, nonce: read.nonce, state: read.state, mode: read.response_mode }).toEqual({ uri: RESPONSE, nonce: NONCE, state: STATE, mode: "direct_post" });
    }
  });

  test("the client_id beside the request object missing, or not identical to the one inside, prefix included", async () => {
    const { request } = await sign();
    expect(await reading({ request: request.request })).toContain("identical");
    expect(await reading({ client_id: toDidKey(w.door.did), request: request.request })).toContain("identical");
    expect(await reading({ client_id: `${request.client_id} `, request: request.request })).toContain("identical");
  });

  test("a request object with no typ, or another typ", async () => {
    const { request, claims } = await sign();
    const kid = kidOf(toDidKey(w.door.did));
    for (const header of [{ kid }, { typ: "JWT", kid }, { typ: "application/oauth-authz-req+jwt", kid }]) {
      expect({ header, said: await reading({ client_id: request.client_id, request: await object(claims, header, w.door) }) }).toEqual({ header, said: expect.stringContaining("typ") });
    }
  });

  test("a kid that is not the one verification method the door's did:key names", async () => {
    const { request, claims } = await sign();
    const did = toDidKey(w.door.did);
    for (const kid of [did, `${did}#key-1`, `#${did.slice(8)}`, `${w.door.did}#${w.door.did.slice(9)}`, undefined]) {
      const header = { typ: REQUEST_OBJECT_TYP, ...(kid !== undefined ? { kid } : {}) };
      expect({ kid, said: await reading({ client_id: request.client_id, request: await object(claims, header, w.door) }) }).toEqual({ kid, said: expect.stringContaining("kid") });
    }
  });

  test("an aud that is not https://self-issued.me/v2", async () => {
    const { request, claims } = await sign();
    const header = { typ: REQUEST_OBJECT_TYP, kid: kidOf(toDidKey(w.door.did)) };
    const { aud: _aud, ...noAud } = claims;
    for (const c of [noAud, { ...claims, aud: RESPONSE }]) {
      expect(await reading({ client_id: request.client_id, request: await object(c, header, w.door) })).toContain("aud");
    }
  });

  test("alg none, or an algorithm no live profile names", async () => {
    const { request, claims } = await sign();
    const kid = kidOf(toDidKey(w.door.did));
    const enc = (v: unknown) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(v)));
    const payload = enc(claims);
    for (const alg of ["none", "HS256", "ES256"]) {
      const jws = `${enc({ typ: REQUEST_OBJECT_TYP, kid, alg })}.${payload}.${alg === "none" ? "" : request.request.split(".")[2]}`;
      expect({ alg, said: await reading({ client_id: request.client_id, request: jws }) }).toEqual({ alg, said: expect.stringContaining("signature does not hold") });
    }
  });

  test("a request past its exp, or signed more than five minutes ahead of the person's clock", async () => {
    const ending = await sign({ expUnix: T0 + 60 });
    expect(await reading(ending.request, T0 + 59)).toBe("opened");
    expect(await reading(ending.request, T0 + 60)).toContain("run out");
    expect(await reading((await sign({ iatUnix: T0 + 300 })).request)).toBe("opened");
    expect(await reading((await sign({ iatUnix: T0 + 301 })).request)).toContain("ahead");
  });

  test("a door named by did:kash, by did:web, by an x509 hash, or by a bare DID, though signed: this version reads a did:key under the prefix, and fetches nothing", async () => {
    const { claims } = await sign();
    const did = toDidKey(w.door.did);
    const cases: readonly { readonly client_id: string; readonly kid: string; readonly said: string }[] = [
      { client_id: `${DID_CLIENT_PREFIX}${w.door.did}`, kid: `${w.door.did}#${w.door.did.slice(9)}`, said: "did:key" },
      { client_id: `${DID_CLIENT_PREFIX}did:web:door.practice.invalid`, kid: "did:web:door.practice.invalid#key-1", said: "did:key" },
      { client_id: "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk", kid: kidOf(did), said: DID_CLIENT_PREFIX },
      { client_id: did, kid: kidOf(did), said: DID_CLIENT_PREFIX },
    ];
    for (const c of cases) {
      const request = await object({ ...claims, client_id: c.client_id }, { typ: REQUEST_OBJECT_TYP, kid: c.kid }, w.door);
      expect({ client_id: c.client_id, said: await reading({ client_id: c.client_id, request }) }).toEqual({ client_id: c.client_id, said: expect.stringContaining(c.said) });
    }
  });

  test("a request by reference, a request beside a request_uri, and a request object that carries either inside", async () => {
    const { request, claims } = await sign();
    expect(await reading({ client_id: request.client_id, request_uri: "https://door.practice.invalid/request/1" })).toContain("by value");
    expect(await reading({ ...request, request_uri: "https://door.practice.invalid/request/1" })).toContain("by value");
    const header = { typ: REQUEST_OBJECT_TYP, kid: kidOf(toDidKey(w.door.did)) };
    for (const inside of [{ request: request.request }, { request_uri: "https://door.practice.invalid/request/1" }]) {
      expect(await reading({ client_id: request.client_id, request: await object({ ...claims, ...inside }, header, w.door) })).toContain("inside");
    }
  });

  test("an unsigned request that names its door under the prefix", async () => {
    const { request } = await sign();
    const unsigned = { ...ruleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE }), client_id: request.client_id };
    expect(await reading(unsigned)).toContain("must be signed");
  });

  test("the door's own signed request whose query asks for more than its rule", async () => {
    const { request, claims } = await sign();
    const wider = { ...claims, dcql_query: { ...claims.dcql_query, credentials: [...claims.dcql_query.credentials, { ...claims.dcql_query.credentials[0]!, id: "more" }] } };
    const header = { typ: REQUEST_OBJECT_TYP, kid: kidOf(toDidKey(w.door.did)) };
    expect(await reading({ client_id: request.client_id, request: await object(wider, header, w.door) })).toContain("asks for more than the rule says");
  });
});

describe("TM-29r · the time between, and the audience", () => {
  test("an unsigned request reads as before, and says it is unsigned", async () => {
    const req = ruleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE });
    const opened = await openRuleRequest(req, T0);
    expect(opened.signed).toBeNull();
    expect(opened.request).toEqual(req);
  });

  test("a presentation's audience is the full client identifier: a packet for the signed door is another viewer's to its bare DID", async () => {
    const [certKey, wordKey] = await Promise.all([party(), party()]);
    const entries: PacketEntry[] = [
      ...w.projects.map((a): PacketEntry => ({ kind: "artifact", queryId: "projects", artifact: a as unknown as Record<string, unknown>, signer: w.doer })),
      { kind: "sd-jwt", queryId: "english", held: await englishCert(w.assessor, certKey), signer: certKey },
      { kind: "own-word", queryId: "availability_word", fields: { availableFrom: "2026-11-15" }, signer: wordKey },
    ];
    const { claims } = await sign();
    const packet = await buildPacket({ rule: w.rule, request: claims, entries, iatUnix: T0 });
    const signedDoor = await checkPacket({ rule: w.rule, request: claims, vp_token: packet.vp_token, ctx: { trustLists: [w.list] }, asOf: AS_OF });
    expect(signedDoor.problems).toEqual([]);
    const bare = ruleRequest(w.rule, { nonce: NONCE, responseUri: RESPONSE, state: STATE });
    const bareDoor = await checkPacket({ rule: w.rule, request: bare, vp_token: packet.vp_token, ctx: { trustLists: [w.list] }, asOf: AS_OF });
    // The SD-JWTs' key bindings name another audience, and so does the countersigned records' binding.
    expect(new Set(bareDoor.problems.map((p) => p.why))).toEqual(new Set(["does not check (AUDIENCE_MISMATCH)", "bound to another viewer"]));
  });
});
