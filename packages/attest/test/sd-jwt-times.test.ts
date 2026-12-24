/**
 * KS-A1, step 2 (ADR-0050 §3): a credential's own times in the SD-JWT reader.
 *
 * RFC 7519 §4.1.4: "The processing of the "exp" claim requires that the current date/time MUST be before the
 * expiration date/time listed in the "exp" claim." §4.1.5: "The processing of the "nbf" claim requires that the
 * current date/time MUST be after or equal to the not-before date/time listed in the "nbf" claim." Of each: "Its
 * value MUST be a number containing a NumericDate value." SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) §2.2.2.3: nbf
 * and exp "MUST NOT be selectively disclosed". RFC 9901 §7.3 step 5.h: the Key Binding JWT is "a valid JWT in all
 * other respects, per [RFC7519]". No leeway, as there was none for exp.
 */

import { describe, expect, it } from "bun:test";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { bytesToBase64Url } from "../src/ed25519";
import { makeKeyResolver, recordIdOf, verifyHeldRecord, type HeldRecord } from "../src/holder";
import {
  decodeJws,
  issueSdJwt,
  jwkOf,
  parseSdJwt,
  presentSdJwt,
  signJws,
  verifySdJwt,
  type VerifyPresentedSdJwtOptions,
  type VerifySdJwtOptions,
} from "../src/sd-jwt";
import { signBytes } from "../src/signing";

const T = 1_790_294_400;
const DAY = 86_400;
const VCT = "https://practice.invalid/vct/times/1";
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1-times-nonce-0001";
const resolveKey = makeKeyResolver(new Map(), new Map());
const kjs = (k: KashKeyPair) => ({ privateKey: k.privateKey, publicKey: k.publicKey });
const enc = new TextEncoder();
const b64uJson = (v: unknown): string => bytesToBase64Url(enc.encode(JSON.stringify(v)));
const pair = async (): Promise<[KashKeyPair, KashKeyPair]> => [await generateKeyPair(), await generateKeyPair()];

const held = (nowSec: number) => ({ resolveKey, requireKeyBinding: false as const, nowSec });
const presented = (nowSec: number): VerifyPresentedSdJwtOptions => ({ resolveKey, requireKeyBinding: true, audience: AUD, nonce: NONCE, nowSec });

/** A held credential: the issuer's iss, iat, vct and cnf in the clear, with `times`; `disclosable` are top-level disclosures beside a note. */
async function credential(issuer: KashKeyPair, holder: KashKeyPair, times: Record<string, unknown>, disclosable: Record<string, unknown> = {}): Promise<string> {
  const iss = deriveDid(issuer.publicKey);
  if ("exp" in disclosable || "nbf" in disclosable) {
    // By hand: attest's own issueSdJwt refuses exp and nbf as disclosures (KS-A1, the fresh read), and these tests
    // hand the reader what a non-conforming issuer could still sign.
    const disclosures: string[] = [];
    const sd: string[] = [];
    for (const [name, value] of Object.entries({ note: "a claim the holder may disclose", ...disclosable })) {
      const d = b64uJson([bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16))), name, value]);
      disclosures.push(d);
      sd.push(bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(d)))));
    }
    const payload = { iss, iat: T - (T % DAY), vct: VCT, cnf: { jwk: jwkOf(holder.publicKey) }, ...times, _sd: sd.sort(), _sd_alg: "sha-256" };
    return `${await signJws({ kid: iss, typ: "dc+sd-jwt" }, payload, kjs(issuer))}~${disclosures.map((d) => `${d}~`).join("")}`;
  }
  return issueSdJwt({
    header: { kid: iss },
    claims: { iss, iat: T - (T % DAY), vct: VCT, cnf: { jwk: jwkOf(holder.publicKey) }, ...times },
    sdProperties: { note: "a claim the holder may disclose", ...disclosable },
    signer: kjs(issuer),
  });
}

/** A held credential whose payload is written by hand, so it can carry what JSON.stringify cannot write (1e400). */
async function credentialFromText(issuer: KashKeyPair, holder: KashKeyPair, timesText: string): Promise<string> {
  const iss = deriveDid(issuer.publicKey);
  const h = b64uJson({ kid: iss, typ: "dc+sd-jwt", alg: "EdDSA" });
  const p = bytesToBase64Url(enc.encode(`{"iss":${JSON.stringify(iss)},"vct":${JSON.stringify(VCT)},"cnf":${JSON.stringify({ jwk: jwkOf(holder.publicKey) })},${timesText}}`));
  const sig = await signBytes(kjs(issuer), enc.encode(`${h}.${p}`), "raw");
  return `${h}.${p}.${bytesToBase64Url(sig)}~`;
}

/** A presentation that keeps no disclosure, whose key binding carries `extra` beside iat, aud, nonce and sd_hash (presentSdJwt writes no other claim). */
async function presentWith(heldCredential: string, holder: KashKeyPair, iat: number, extra: Record<string, unknown>): Promise<string> {
  const base = `${parseSdJwt(heldCredential)!.issuerJwt}~`;
  const sdHash = bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(base))));
  return base + (await signJws({ typ: "kb+jwt" }, { iat, aud: AUD, nonce: NONCE, sd_hash: sdHash, ...extra }, kjs(holder)));
}

const presentNone = (c: string, holder: KashKeyPair, iat = T) => presentSdJwt(c, () => false, kjs(holder), { aud: AUD, nonce: NONCE, iatUnix: iat });

describe("the issuer's nbf (RFC 7519 §4.1.5)", () => {
  it("is refused while it is ahead, and read from the second it names: held and presented", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { nbf: T + 1, exp: T + 30 * DAY });
    expect((await verifySdJwt(c, held(T))).reason).toBe("CREDENTIAL_NOT_YET_VALID");
    expect((await verifySdJwt(c, held(T + 1))).ok).toBe(true);
    expect((await verifySdJwt(c, held(T + 2))).ok).toBe(true);
    const p = await presentNone(c, h);
    expect((await verifySdJwt(p, presented(T))).reason).toBe("CREDENTIAL_NOT_YET_VALID");
    expect((await verifySdJwt(p, presented(T + 1))).ok).toBe(true);
  });

  it("a refusal for time keeps the claims, and comes only after the signature and every disclosure have checked", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { nbf: T + DAY });
    const early = await verifySdJwt(c, held(T));
    expect(early.reason).toBe("CREDENTIAL_NOT_YET_VALID");
    expect(early.claims?.nbf).toBe(T + DAY);
    expect(early.issuer).toBe(deriveDid(iss.publicKey));
    // Another issuer's signature over it: the signature is the reason, not the time.
    const [jwt, ...rest] = c.split("~");
    const other = await credential((await pair())[0], h, { nbf: T + DAY });
    const forged = [`${jwt!.split(".").slice(0, 2).join(".")}.${other.split("~")[0]!.split(".")[2]}`, ...rest].join("~");
    expect((await verifySdJwt(forged, held(T))).reason).toBe("ISSUER_SIGNATURE_INVALID");
    // A disclosure the issuer never signed: that is the reason, not the time.
    const fake = bytesToBase64Url(enc.encode(JSON.stringify(["salt", "note", "not signed"])));
    expect((await verifySdJwt(`${c}${fake}~`, held(T))).reason).toBe("UNREFERENCED_DISCLOSURE");
  });
});

describe("the issuer's exp (RFC 7519 §4.1.4)", () => {
  it("is refused from the second it names: read one second before, refused at it and after", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { exp: T });
    expect((await verifySdJwt(c, held(T - 1))).ok).toBe(true);
    expect((await verifySdJwt(c, held(T))).reason).toBe("CREDENTIAL_EXPIRED");
    expect((await verifySdJwt(c, held(T + 1))).reason).toBe("CREDENTIAL_EXPIRED");
    const p = await presentNone(c, h, T - 1);
    expect((await verifySdJwt(p, presented(T - 1))).ok).toBe(true);
    expect((await verifySdJwt(p, presented(T))).reason).toBe("CREDENTIAL_EXPIRED");
  });

  it("a NumericDate may be a fraction of a second (RFC 7519 §2), and is read as one", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { nbf: T - 0.5, exp: T + 0.5 });
    expect((await verifySdJwt(c, held(T))).ok).toBe(true);
    expect((await verifySdJwt(c, held(T + 1))).reason).toBe("CREDENTIAL_EXPIRED");
    expect((await verifySdJwt(c, held(T - 1))).reason).toBe("CREDENTIAL_NOT_YET_VALID");
  });
});

describe("an issuer's time claim that is not a NumericDate", () => {
  it("exp or nbf as a string, null, an object, an array or a boolean is TIME_CLAIM_INVALID", async () => {
    const [iss, h] = await pair();
    for (const times of [{ exp: String(T + DAY) }, { exp: null }, { exp: { at: T + DAY } }, { exp: true }, { nbf: String(T - DAY) }, { nbf: null }, { nbf: [T - DAY] }]) {
      expect({ times, reason: (await verifySdJwt(await credential(iss, h, times), held(T))).reason }).toEqual({ times, reason: "TIME_CLAIM_INVALID" });
    }
  });

  it("a number too large for a double (1e400) is no NumericDate: such an exp never expired before", async () => {
    const [iss, h] = await pair();
    const never = await credentialFromText(iss, h, `"exp":1e400`);
    expect(decodeJws(parseSdJwt(never)!.issuerJwt)!.payload.exp).toBe(Infinity);
    expect((await verifySdJwt(never, held(T))).reason).toBe("TIME_CLAIM_INVALID");
    expect((await verifySdJwt(await credentialFromText(iss, h, `"nbf":-1e400`), held(T))).reason).toBe("TIME_CLAIM_INVALID");
    // The same text with a real number checks: the reader reads the hand-written form.
    expect((await verifySdJwt(await credentialFromText(iss, h, `"exp":${T + DAY}`), held(T))).ok).toBe(true);
  });
});

describe("a disclosed exp or nbf (SD-JWT VC §2.2.2.3: MUST NOT be selectively disclosed)", () => {
  it("a top-level disclosure named exp or nbf is refused, held and presented; its value is never honoured", async () => {
    const [iss, h] = await pair();
    const late = await credential(iss, h, {}, { exp: T + DAY });
    expect((await verifySdJwt(late, held(T))).reason).toBe("VALIDITY_CLAIM_DISCLOSED");
    const early = await credential(iss, h, { exp: T + 30 * DAY }, { nbf: T - DAY });
    expect((await verifySdJwt(early, held(T))).reason).toBe("VALIDITY_CLAIM_DISCLOSED");
    const shown = await presentSdJwt(late, (d) => d.name === "exp", kjs(h), { aud: AUD, nonce: NONCE, iatUnix: T });
    expect((await verifySdJwt(shown, presented(T))).reason).toBe("VALIDITY_CLAIM_DISCLOSED");
  });

  it("withheld, the reader sees no exp at all: a verifier that needs one must require it (RFC 9901 §9.7), and this reader requires none", async () => {
    const [iss, h] = await pair();
    const late = await credential(iss, h, {}, { exp: T - DAY });
    const r = await verifySdJwt(await presentNone(late, h), presented(T));
    expect(r.ok).toBe(true);
    expect(r.claims?.exp).toBeUndefined();
  });

  it("a claim named exp inside another claim is not the credential's, and is read as before", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { exp: T + DAY }, { detail: { exp: "the detail's own word" } });
    const r = await verifySdJwt(c, held(T));
    expect(r.ok).toBe(true);
    expect(r.claims?.detail).toEqual({ exp: "the detail's own word" });
  });
});

describe("the key binding's exp and nbf (RFC 9901 §7.3 step 5.h)", () => {
  it("a presentation: an exp at or before the time checked, an nbf after it, or either malformed, is refused", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { exp: T + 30 * DAY });
    const check = async (extra: Record<string, unknown>) => (await verifySdJwt(await presentWith(c, h, T, extra), presented(T))).reason;
    expect(await check({})).toBeNull();
    expect(await check({ exp: T })).toBe("KEY_BINDING_EXPIRED");
    expect(await check({ exp: T - 1 })).toBe("KEY_BINDING_EXPIRED");
    expect(await check({ exp: T + 1 })).toBeNull();
    expect(await check({ nbf: T + 1 })).toBe("KEY_BINDING_NOT_YET_VALID");
    expect(await check({ nbf: T })).toBeNull();
    expect(await check({ exp: "soon" })).toBe("TIME_CLAIM_INVALID");
    expect(await check({ nbf: null })).toBe("TIME_CLAIM_INVALID");
  });

  it("a held check judges them only where it judges the binding's iat, as maxKbAgeSec asks", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { exp: T + 30 * DAY });
    const p = await presentWith(c, h, T, { exp: T });
    expect((await verifySdJwt(p, held(T))).ok).toBe(true);
    expect((await verifySdJwt(p, { ...held(T), maxKbAgeSec: 600 })).reason).toBe("KEY_BINDING_EXPIRED");
  });

  it("they come after the binding's own checks: a stale binding is stale first", async () => {
    const [iss, h] = await pair();
    const c = await credential(iss, h, { exp: T + 30 * DAY });
    expect((await verifySdJwt(await presentWith(c, h, T - 3_600, { exp: T }), presented(T))).reason).toBe("KEY_BINDING_STALE");
  });
});

describe("judgeCredentialTimes: false, a held check's alone (ADR-0050 §3.4)", () => {
  it("a held check that passes it judges neither nbf nor exp against the clock, and says so", async () => {
    const [iss, h] = await pair();
    for (const times of [{ nbf: T + DAY, exp: T + 2 * DAY }, { exp: T - DAY }]) {
      const r = await verifySdJwt(await credential(iss, h, times), { ...held(T), judgeCredentialTimes: false });
      expect(r.ok).toBe(true);
      expect(r.notes.join(" ")).toContain("not judged against the clock");
    }
  });

  it("their form is still checked, and neither may be disclosed", async () => {
    const [iss, h] = await pair();
    const untimed = { ...held(T), judgeCredentialTimes: false };
    expect((await verifySdJwt(await credential(iss, h, { exp: "never" }), untimed)).reason).toBe("TIME_CLAIM_INVALID");
    expect((await verifySdJwt(await credential(iss, h, {}, { exp: T + DAY }), untimed)).reason).toBe("VALIDITY_CLAIM_DISCLOSED");
  });

  it("a presentation cannot use it: its options have no such member, and at run time it is ignored", async () => {
    const [iss, h] = await pair();
    const p = await presentNone(await credential(iss, h, { nbf: T + DAY, exp: T + 2 * DAY }), h);
    // @ts-expect-error — a presentation's options have no judgeCredentialTimes
    const typed: VerifyPresentedSdJwtOptions = { ...presented(T), judgeCredentialTimes: false };
    expect((await verifySdJwt(p, typed)).reason).toBe("CREDENTIAL_NOT_YET_VALID");
    const untyped = { ...presented(T), judgeCredentialTimes: false } as unknown as VerifySdJwtOptions;
    expect((await verifySdJwt(p, untyped)).reason).toBe("CREDENTIAL_NOT_YET_VALID");
  });
});

describe("the holder's export judges no credential's times, and still reads their form (ADR-0050 §3.4, §4.6)", () => {
  const heldRecord = async (issuer: KashKeyPair, value: string, expiresAtUnix: number | null): Promise<HeldRecord> => {
    const artifact = { kind: "sd-jwt" as const, value };
    return {
      manifest: {
        recordId: await recordIdOf(artifact), issuer: deriveDid(issuer.publicKey), relationship: null,
        type: { tag: VCT, family: "sd-jwt-vct", attestation: "issuer-signed" },
        receivedAtUnix: T, expiresAtUnix, retentionSource: expiresAtUnix === null ? "none-declared" : "record", status: null, listing: "unlisted", keptUnlistedAtUnix: T,
      },
      artifact,
    } as unknown as HeldRecord;
  };
  const ctx = { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: T, exportedAtUnix: null };

  it("a held credential whose nbf is ahead still checks there, and its exp is still the retention", async () => {
    const [iss, h] = await pair();
    const r = await verifyHeldRecord(await heldRecord(iss, await credential(iss, h, { nbf: T + DAY, exp: T + 30 * DAY }), T + 30 * DAY), ctx);
    expect(r.signatureOk).toBe(true);
    expect(r.reasons).not.toContain("SIGNATURE_INVALID");
    expect(r.retention.expiresAtUnix).toBe(T + 30 * DAY);
  });

  it("a held credential with a malformed or disclosed exp does not check there", async () => {
    const [iss, h] = await pair();
    for (const value of [await credential(iss, h, { exp: "never" }), await credential(iss, h, {}, { exp: T + DAY })]) {
      const r = await verifyHeldRecord(await heldRecord(iss, value, null), ctx);
      expect(r.signatureOk).toBe(false);
      expect(r.reasons).toContain("SIGNATURE_INVALID");
    }
  });
});
