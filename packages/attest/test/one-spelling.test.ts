/**
 * KS-A1e, step 1 (ADR-0050's note *KS-A1e, the plan* of 2026-12-24): one token, one id.
 *
 * A token is named by the hash of its text, and a decoder that forgives gives the same bytes for more than one text:
 * one that is padded, one in the other alphabet, one whose last character has its spare bits set, one with white space
 * in it. RFC 7515 §2 has one spelling. A part in another is not read, and the answer is the one its reader already had
 * for what it cannot read.
 *
 * Wherever a part is held as text by a signature or a digest, it is signed or digested here as it is written. So what
 * is refused is its spelling, and never a signature or a digest that does not check.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { openArtefact, PAGE_SEAL_HEADER, pageKeyOf, sealArtefact } from "../src/attestation";
import { INDUS_PREFIX_DST, parseIndusToken, publicKeyFromJwks, verifyIndusToken } from "../src/compat/indus-token";
import { signEnvelope } from "../src/dsse";
import { base64UrlToBytes, bytesToBase64Url, signRaw } from "../src/ed25519";
import { AttestError } from "../src/errors";
import { DST_STATUS_LIST, STATUS_LIST_FORMAT, contentIdOf, createStatusBitstring, encodeStatusList, makeKeyResolver, verifyStatusList } from "../src/holder";
import { decodeDisclosure, decodeJws, jwkOf, keyOfJwk, verifyJws, verifySdJwt, type SdJwtReport } from "../src/sd-jwt";
import { answersFor, asIs, everywhere, inEveryWay, jwsAsWritten as jws, others, partOf, PARTS, type Part } from "./helpers/spellings";

const T = 1_790_294_400;
const DAY = 86_400;
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1e-spelling-0001";
const resolveKey = makeKeyResolver(new Map(), new Map());
const enc = new TextEncoder();
const digestOf = async (s: string): Promise<string> => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));

let issuer: KashKeyPair;
let holder: KashKeyPair;
beforeAll(async () => {
  [issuer, holder] = await Promise.all([generateKeyPair(), generateKeyPair()]);
});

/** A credential of the issuer's as it is held, with its parts, or its one disclosure, as `how` writes them. */
async function held(part: Part | "disclosure" | null = null, how: (one: string) => string = asIs): Promise<string> {
  const one = partOf(["a-salt-0123456789", "said", "????"]);
  const disclosure = part === "disclosure" ? how(one) : one;
  const digest = await digestOf(disclosure);
  const claims = (n: number) => ({ iss: deriveDid(issuer.publicKey), iat: T, exp: T + DAY, vct: "https://practice.invalid/vct/spelling/1", cnf: { jwk: jwkOf(holder.publicKey) }, n, _sd: [digest], _sd_alg: "sha-256" });
  return `${await jws({ alg: "EdDSA", typ: "dc+sd-jwt" }, claims, issuer, part === "disclosure" ? null : part, how)}~${disclosure}~`;
}
/** The credential presented: bound to its holder's key, this audience and this nonce, its binding's parts as `how` writes them. */
async function presented(token: string, part: Part | null = null, how: (one: string) => string = asIs): Promise<string> {
  const sd_hash = await digestOf(token);
  return token + (await jws({ alg: "EdDSA", typ: "kb+jwt" }, (n) => ({ iat: T, aud: AUD, nonce: NONCE, sd_hash, n }), holder, part, how));
}
const read = (token: string): Promise<SdJwtReport> =>
  token.endsWith("~") ? verifySdJwt(token, { resolveKey, requireKeyBinding: false, nowSec: T }) : verifySdJwt(token, { resolveKey, requireKeyBinding: true, audience: AUD, nonce: NONCE, nowSec: T });

const said = (r: SdJwtReport): string => (r.ok ? "read" : `${r.reason}${r.claims === null ? "" : ", its claims shown"}`);

describe("a token in another spelling than RFC 7515's is not read, though its signature holds over it", () => {
  test("a part of the issuer's token: MALFORMED_SD_JWT, held or presented", async () => {
    expect(said(await read(await held()))).toBe("read");
    expect(said(await read(await presented(await held())))).toBe("read");
    expect(await answersFor(PARTS, async (part, how) => said(await read(await held(part, how))))).toEqual(everywhere(PARTS, "MALFORMED_SD_JWT"));
    expect(await answersFor(PARTS, async (part, how) => said(await read(await presented(await held(part, how)))))).toEqual(everywhere(PARTS, "MALFORMED_SD_JWT"));
  });

  test("a disclosure: INVALID_DISCLOSURE", async () => {
    const one = ["disclosure"] as const;
    expect(await answersFor(one, async (part, how) => said(await read(await held(part, how))))).toEqual(everywhere(one, "INVALID_DISCLOSURE"));
  });

  test("a part of the key binding: KEY_BINDING_INVALID, and nothing of the binding is read", async () => {
    const token = await held();
    const binding = async (part: Part, how: (one: string) => string): Promise<string> => {
      const r = await read(await presented(token, part, how));
      return `${r.reason}, audience ${r.keyBinding.audience}, signature ${r.keyBinding.signatureOk}`;
    };
    expect(await answersFor(PARTS, binding)).toEqual(everywhere(PARTS, "KEY_BINDING_INVALID, audience null, signature false"));
  });

  test("so one token has one id: of the texts a token can be written in, one is read", async () => {
    const token = await held();
    const [issuerJwt, ...rest] = token.split("~");
    const [h, p, s] = issuerJwt!.split(".");
    const texts = [token, ...others(s!).map(([, signature]) => [`${h}.${p}.${signature}`, ...rest].join("~"))];
    // Six texts, six ids: the id is the text's, so the texts that read are the ids a token has.
    expect(new Set(await Promise.all(texts.map((value) => contentIdOf({ kind: "sd-jwt", value })))).size).toBe(6);
    expect((await Promise.all(texts.map(read))).map((r) => r.ok)).toEqual([true, false, false, false, false, false]);
  });

  test("the parts themselves: decodeJws and decodeDisclosure give null, and a JWS put together by hand does not verify", async () => {
    const [issuerJwt, disclosure] = (await held()).split("~");
    const whole = decodeJws(issuerJwt!)!;
    expect(await verifyJws(whole, issuer.publicKey)).toBe(true);
    for (const [kind, signatureB64u] of others(whole.signatureB64u)) {
      expect({ kind, verifies: await verifyJws({ ...whole, signatureB64u }, issuer.publicKey) }).toEqual({ kind, verifies: false });
    }
    const jwsParts = await answersFor(PARTS, async (part, how) => (decodeJws((await held(part, how)).split("~")[0]!) === null ? "null" : "read"));
    expect(jwsParts).toEqual(everywhere(PARTS, "null"));
    expect((await decodeDisclosure(disclosure!))?.name).toBe("said");
    for (const [kind, text] of others(disclosure!)) expect({ kind, read: await decodeDisclosure(text) }).toEqual({ kind, read: null });
  });

  test("a part that is no base64url at all, and one with nothing in it, keep the answers they had", async () => {
    const [issuerJwt, ...rest] = (await held()).split("~");
    const [h, p, s] = issuerJwt!.split(".");
    const reasonOf = async (jwt: string) => (await read([jwt, ...rest].join("~"))).reason;
    for (const bad of ["*", "A", "Aé", "="]) {
      expect({ bad, header: await reasonOf(`${bad}.${p}.${s}`), payload: await reasonOf(`${h}.${bad}.${s}`) }).toEqual({ bad, header: "MALFORMED_SD_JWT", payload: "MALFORMED_SD_JWT" });
    }
    // An unsigned token has an empty signature, which has one spelling: it is refused for its alg, and one that names a live alg for its signature.
    expect(await reasonOf(`${bytesToBase64Url(enc.encode('{"alg":"none","typ":"dc+sd-jwt"}'))}.${p}.`)).toBe("ALG_UNSUPPORTED");
    expect(await reasonOf(`${h}.${p}.`)).toBe("ISSUER_SIGNATURE_INVALID");
  });
});

describe("the other texts of a stranger's that are base64url", () => {
  test("an Indus token's header, body or signature: MALFORMED_TOKEN", async () => {
    const dst = INDUS_PREFIX_DST.IBPS1!;
    const token = async (part: Part | null = null, how: (one: string) => string = asIs): Promise<string> => {
      const written = (p: Part, one: string): string => (p === part ? how(one) : one);
      for (let n = 0; ; n++) {
        const head = `${written("header", partOf({ alg: "EdDSA", kid: deriveDid(issuer.publicKey) }))}.${written("payload", partOf({ iat: T, exp: T + DAY, n }))}`;
        const signature = bytesToBase64Url(await signRaw(new Uint8Array([...enc.encode(dst), 0, ...enc.encode(head)]), issuer.privateKey, issuer.publicKey));
        if (inEveryWay(signature)) return `IBPS1.${head}.${written("signature", signature)}`;
      }
    };
    const answer = async (text: string): Promise<string> => {
      try {
        parseIndusToken(text);
        return (await verifyIndusToken(text, issuer.publicKey, { nowSec: T })).ok ? "read" : "read, and refused";
      } catch (err) {
        return err instanceof AttestError ? err.code : String(err);
      }
    };
    expect(await answer(await token())).toBe("read");
    expect(await answersFor(PARTS, async (part, how) => answer(await token(part, how)))).toEqual(everywhere(PARTS, "MALFORMED_TOKEN"));
  });

  test("a page's sealed artefact, in any of its parts: nothing, as for one that does not open", async () => {
    const disclosure = bytesToBase64Url(enc.encode(JSON.stringify(["a-salt-0123456789", "record", "ab".repeat(32)])));
    const artefact = { said: "????", n: 1 };
    const sealed = await sealArtefact(disclosure, artefact);
    expect(await openArtefact(disclosure, sealed)).toEqual(artefact);
    // The header is held as text by the seal, so it is sealed here as it is written. The other three are not.
    const opened: string[] = [];
    const key = await pageKeyOf(disclosure);
    const one = bytesToBase64Url(enc.encode(JSON.stringify(PAGE_SEAL_HEADER)));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealWith = async (header: string): Promise<string> => {
      const box = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(header), tagLength: 128 }, key, enc.encode(JSON.stringify(artefact))));
      return `${header}..${bytesToBase64Url(iv)}.${bytesToBase64Url(box.slice(0, -16))}.${bytesToBase64Url(box.slice(-16))}`;
    };
    expect(await openArtefact(disclosure, await sealWith(one))).toEqual(artefact);
    const tried: Record<string, number> = { header: 0, iv: 0, ciphertext: 0, tag: 0 };
    const tryIt = async (part: string, kind: string, text: string): Promise<void> => {
      tried[part]! += 1;
      if ((await openArtefact(disclosure, text)) !== null) opened.push(`${part}, ${kind}`);
    };
    for (const [kind, header] of others(one)) await tryIt("header", kind, await sealWith(header));
    const parts = sealed.split(".");
    for (const [at, part] of [[2, "iv"], [3, "ciphertext"], [4, "tag"]] as const) {
      for (const [kind, text] of others(parts[at]!)) await tryIt(part, kind, parts.map((x, i) => (i === at ? text : x)).join("."));
    }
    expect(opened).toEqual([]);
    // Each part was tried with white space in it at the least; how many other ways a random part can be written differs.
    for (const [part, times] of Object.entries(tried)) expect({ part, enough: times >= 2 }).toEqual({ part, enough: true });
  });

  test("a status list's encodedList: STATUS_LIST_UNDECODABLE", async () => {
    const id = "https://host.practice.invalid/status/spelling";
    // A list whose packed bytes can be written in every way: a bit more is set until they can.
    let one = "";
    for (let n = 1; one === "" || !inEveryWay(one); n++) {
      const bits = createStatusBitstring();
      bits.set(crypto.getRandomValues(new Uint8Array(16)), 0);
      one = (await encodeStatusList(bits)).slice(1);
      if (n > 1_000) throw new Error("no list of the test's own can be written in every way");
    }
    const answer = async (encoded: string): Promise<string> => {
      const payload = { format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id, issuer: deriveDid(issuer.publicKey), statusPurpose: "revocation", encodedList: `u${encoded}`, issuedAtUnix: T, validUntilUnix: null };
      const r = await verifyStatusList(await signEnvelope(payload, DST_STATUS_LIST, { ...issuer, keyid: deriveDid(issuer.publicKey) }, { canonical: true }), { resolveKey, nowSec: T });
      return r.ok ? "read" : String(r.reason);
    };
    expect(await answer(one)).toBe("read");
    expect(await answersFor(["encodedList"], (_part, how) => answer(how(one)))).toEqual(everywhere(["encodedList"], "STATUS_LIST_UNDECODABLE"));
  });
});

describe("what is not held, and why", () => {
  test("a key is named by its bytes: a JWK whose x is written another way is the same key, in a token and in a key set", async () => {
    const jwk = jwkOf(holder.publicKey) as { readonly x: string };
    for (const [kind, x] of others(jwk.x)) {
      expect({ kind, key: bytesToBase64Url(keyOfJwk({ ...jwk, x })!.publicKey) }).toEqual({ kind, key: jwk.x });
      expect({ kind, key: bytesToBase64Url(publicKeyFromJwks({ keys: [{ kty: "OKP", crv: "Ed25519", x }] })!) }).toEqual({ kind, key: jwk.x });
    }
  });

  test("base64UrlToBytes, which other packages call, reads what it read", () => {
    const one = partOf({ any: "thing" });
    for (const [kind, text] of others(one)) expect({ kind, bytes: bytesToBase64Url(base64UrlToBytes(text)) }).toEqual({ kind, bytes: one });
  });
});
