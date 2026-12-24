/**
 * KS-A1b, step 6, and KS-A1c, step 4 (ADR-0050's notes of 2026-12-24): the claims SD-JWT VC says are never disclosed.
 *
 * SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) §2.2.2.3: "The following registered JWT claims, including any of their
 * subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore
 * MUST NOT be selectively disclosed:" iss, nbf, exp, cnf, vct, vct#integrity, aka_vcts, status. A holder who withholds
 * one leaves no trace a reader can see, so attest's issuer makes none of the eight a disclosure, and its reader refuses
 * one, or any part of one, that arrives as a disclosure. exp and nbf are in sd-jwt-times.test.ts too (KS-A1).
 */

import { describe, expect, test } from "bun:test";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { bytesToBase64Url } from "../src/ed25519";
import { makeKeyResolver } from "../src/holder";
import { issueSdJwt, jwkOf, presentSdJwt, signJws, verifySdJwt, type VerifyPresentedSdJwtOptions } from "../src/sd-jwt";

const T = 1_790_294_400;
const DAY = 86_400;
const VCT = "https://practice.invalid/vct/never-disclosed/1";
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1b-never-disclosed-01";
const resolveKey = makeKeyResolver(new Map(), new Map());
const held = { resolveKey, requireKeyBinding: false as const, nowSec: T };
const presented: VerifyPresentedSdJwtOptions = { resolveKey, requireKeyBinding: true, audience: AUD, nonce: NONCE, nowSec: T };
const signer = (k: KashKeyPair) => ({ privateKey: k.privateKey, publicKey: k.publicKey });
const enc = new TextEncoder();
/** SD-JWT VC's status claim (Token Status List), with an address that names somebody: what a note must not repeat. */
const STATUS = { status_list: { idx: 7, uri: "https://issuer.example/alice-smith" } };
/** SD-JWT VC's other two names for a type: the hash of its metadata, and the types it is also known by. */
const TYPES = { "vct#integrity": "sha256-YWxpY2Utc21pdGg", aka_vcts: ["https://practice.invalid/vct/alice-smith/1"] };

interface World {
  readonly issuer: KashKeyPair;
  readonly holder: KashKeyPair;
  /** The credential's own claims, by name. */
  readonly own: Readonly<Record<string, unknown>>;
}
async function world(): Promise<World> {
  const [issuer, holder] = await Promise.all([generateKeyPair(), generateKeyPair()]);
  return { issuer, holder, own: { iss: deriveDid(issuer.publicKey), iat: T - (T % DAY), exp: T + 30 * DAY, vct: VCT, cnf: { jwk: jwkOf(holder.publicKey) }, status: STATUS, ...TYPES } };
}
/** Disclosures of these claims, or of a list's elements, and the digests an issuer signs for them. */
async function disclosuresOf(hidden: Readonly<Record<string, unknown>> | readonly unknown[]): Promise<{ readonly made: readonly string[]; readonly sd: readonly string[] }> {
  const holds: readonly (readonly unknown[])[] = Array.isArray(hidden) ? hidden.map((value: unknown) => [value]) : Object.entries(hidden);
  const made = holds.map((held) => bytesToBase64Url(enc.encode(JSON.stringify([bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16))), ...held]))));
  const sd = await Promise.all(made.map(async (d) => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(d))))));
  return { made, sd: sd.sort() };
}
/** A credential made by hand, as an issuer outside the specification could sign one: `clear` in its payload, `hidden` as top-level disclosures, `inside` as disclosures within its claim `detail`. */
async function byHand(w: World, clear: Readonly<Record<string, unknown>>, hidden: Readonly<Record<string, unknown>>, inside: Readonly<Record<string, unknown>> = {}): Promise<string> {
  const [top, deep] = [await disclosuresOf(hidden), await disclosuresOf(inside)];
  const detail = deep.made.length > 0 ? { detail: { _sd: deep.sd } } : {};
  const jwt = await signJws({ kid: deriveDid(w.issuer.publicKey), typ: "dc+sd-jwt" }, { ...clear, ...detail, _sd: top.sd, _sd_alg: "sha-256" }, signer(w.issuer));
  return `${jwt}~${[...top.made, ...deep.made].map((d) => `${d}~`).join("")}`;
}
const without = (o: Readonly<Record<string, unknown>>, name: string): Record<string, unknown> => Object.fromEntries(Object.entries(o).filter(([k]) => k !== name));
const show = (w: World, credential: string, all = true): Promise<string> => presentSdJwt(credential, () => all, signer(w.holder), { aud: AUD, nonce: NONCE, iatUnix: T });

describe("a claim SD-JWT VC says is never disclosed (§2.2.2.3)", () => {
  test("the credential with every one of them in the clear checks, held and presented", async () => {
    const w = await world();
    const c = await byHand(w, w.own, { note: "a claim the holder may disclose" });
    expect((await verifySdJwt(c, held)).reason).toBeNull();
    expect((await verifySdJwt(await show(w, c), presented)).reason).toBeNull();
  });

  test("any of them arriving as a top-level disclosure is VALIDITY_CLAIM_DISCLOSED, held and presented; the note says which, never what it holds", async () => {
    const w = await world();
    for (const name of ["vct", "vct#integrity", "aka_vcts", "cnf", "status"]) {
      const c = await byHand(w, without(w.own, name), { [name]: w.own[name] });
      for (const r of [await verifySdJwt(c, held), await verifySdJwt(await show(w, c), presented)]) {
        expect({ name, ok: r.ok, reason: r.reason }).toEqual({ name, ok: false, reason: "VALIDITY_CLAIM_DISCLOSED" });
        expect(r.notes.join(" ")).toContain(`a disclosure is named ${name}`);
        expect(r.notes.join(" ")).not.toMatch(/alice/i);
      }
    }
  });

  test("so is any part of one, however deep in it, a list's element among them: the sentence holds their subclaims too", async () => {
    const w = await world();
    const { jwk } = w.own.cnf as { readonly jwk: Readonly<Record<string, unknown>> };
    const parts: readonly (readonly [string, Readonly<Record<string, unknown>> | readonly unknown[], (sd: readonly string[]) => unknown])[] = [
      ["cnf", { jwk }, (sd) => ({ _sd: sd })],
      ["cnf", { x: jwk.x }, (sd) => ({ jwk: { ...without(jwk, "x"), _sd: sd } })],
      ["status", { uri: STATUS.status_list.uri }, (sd) => ({ status_list: { idx: STATUS.status_list.idx, _sd: sd } })],
      ["aka_vcts", TYPES.aka_vcts, (sd) => sd.map((digest) => ({ "...": digest }))],
    ];
    for (const [name, hidden, around] of parts) {
      const { made, sd } = await disclosuresOf(hidden);
      const jwt = await signJws({ kid: w.own.iss, typ: "dc+sd-jwt" }, { ...w.own, [name]: around(sd), _sd_alg: "sha-256" }, signer(w.issuer));
      const c = `${jwt}~${made.map((d) => `${d}~`).join("")}`;
      for (const r of [await verifySdJwt(c, held), await verifySdJwt(await show(w, c), presented)]) {
        expect({ name, ok: r.ok, reason: r.reason }).toEqual({ name, ok: false, reason: "VALIDITY_CLAIM_DISCLOSED" });
        expect(r.notes.join(" ")).toContain(`a disclosure lies inside ${name}`);
        expect(r.notes.join(" ")).not.toMatch(/alice/i);
      }
    }
  });

  test("a digest inside one with no disclosure shown is not refused: it may be a decoy, and the sentence speaks of disclosures", async () => {
    const w = await world();
    const { sd } = await disclosuresOf({ kid: "never shown" });
    const jwt = await signJws({ kid: w.own.iss, typ: "dc+sd-jwt" }, { ...w.own, cnf: { ...(w.own.cnf as object), _sd: sd }, _sd_alg: "sha-256" }, signer(w.issuer));
    const r = await verifySdJwt(await show(w, `${jwt}~`), presented);
    expect({ reason: r.reason, cnf: r.claims?.cnf }).toEqual({ reason: null, cnf: w.own.cnf });
  });

  test("iss disclosed alone leaves no issuer to check, and any of them disclosed beside the same claim in the clear is INVALID_DISCLOSURE, as before", async () => {
    const w = await world();
    expect((await verifySdJwt(await byHand(w, without(w.own, "iss"), { iss: w.own.iss }), held)).reason).toBe("ISSUER_KEY_UNRESOLVED");
    for (const name of ["iss", "vct", "vct#integrity", "aka_vcts", "cnf", "status"]) {
      expect({ name, reason: (await verifySdJwt(await byHand(w, w.own, { [name]: w.own[name] }), held)).reason }).toEqual({ name, reason: "INVALID_DISCLOSURE" });
    }
  });

  test("one of those names inside another claim is not the credential's own, disclosed with it or by itself, and sub may be disclosed: all are read as before", async () => {
    const w = await world();
    const detail = { vct: "the detail's own word", cnf: "its own", status: "done", iss: "its own", aka_vcts: ["its own"], "vct#integrity": "its own" };
    const whole = await verifySdJwt(await byHand(w, w.own, { detail, sub: "a subject the holder may disclose" }), held);
    expect(whole.reason).toBeNull();
    expect(whole.claims?.detail).toEqual(detail);
    expect(whole.claims?.sub).toBe("a subject the holder may disclose");
    const eachAlone = await verifySdJwt(await byHand(w, w.own, {}, detail), held);
    expect(eachAlone.reason).toBeNull();
    expect(eachAlone.claims?.detail).toEqual(detail);
    expect(eachAlone.disclosed.map((d) => d.path[1]).sort()).toEqual(["aka_vcts", "cnf", "iss", "status", "vct", "vct#integrity"]);
  });

  test("nor is it inside a signed member named __proto__, which is a member like any other: a cnf disclosed there names no holder", async () => {
    // Assigned, that name sets an object's prototype, and what it holds then reads as the object's own members.
    const w = await world();
    const { made, sd } = await disclosuresOf({ cnf: w.own.cnf, status: STATUS });
    const payload = { ...without(without(w.own, "cnf"), "status"), ["__proto__"]: { _sd: sd, sub: "a subject written there" }, _sd_alg: "sha-256" };
    const c = `${await signJws({ kid: w.own.iss, typ: "dc+sd-jwt" }, payload, signer(w.issuer))}~${made.map((d) => `${d}~`).join("")}`;
    const r = await verifySdJwt(c, held);
    const claims = r.claims as Readonly<Record<string, unknown>>;
    expect({ reason: r.reason, holder: r.holder, read: [claims.cnf, claims.status, claims.sub] }).toEqual({ reason: null, holder: null, read: [undefined, undefined, undefined] });
    expect(Object.getOwnPropertyDescriptor(claims, "__proto__")?.value).toEqual({ cnf: w.own.cnf, status: STATUS, sub: "a subject written there" });
    expect((await verifySdJwt(await show(w, c), presented)).reason).toBe("HOLDER_KEY_MISSING");
  });

  test("withheld, none of them leaves a trace: a verifier that needs one must require it (RFC 9901 §9.7)", async () => {
    const w = await world();
    const kind = await verifySdJwt(await show(w, await byHand(w, without(w.own, "vct"), { vct: VCT }), false), presented);
    expect({ ok: kind.ok, vct: kind.vct, claim: kind.claims?.vct }).toEqual({ ok: true, vct: null, claim: undefined });
    // A withheld cnf leaves no key to bind to, so a presentation of one is refused already.
    expect((await verifySdJwt(await show(w, await byHand(w, without(w.own, "cnf"), { cnf: w.own.cnf }), false), presented)).reason).toBe("HOLDER_KEY_MISSING");
  });
});

describe("attest's own issuer makes none of them a disclosure", () => {
  test("each of the eight is refused as a claim or as a list's elements, and nothing is signed; sub is made", async () => {
    const w = await world();
    for (const name of ["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"]) {
      const claims = without(w.own, name);
      const value = w.own[name] ?? T;
      let signed = 0;
      const counting = { alg: "Ed25519" as const, publicKey: w.issuer.publicKey, sign: async (bytes: Uint8Array): Promise<Uint8Array> => (signed++, bytes.slice(0, 64)) };
      await expect(issueSdJwt({ claims, sdProperties: { [name]: value }, signer: counting })).rejects.toThrow(`claim ${name} is never selectively disclosable`);
      await expect(issueSdJwt({ claims, sdArrays: { [name]: [value] }, signer: counting })).rejects.toThrow(`claim ${name} is never selectively disclosable`);
      expect({ name, signed }).toEqual({ name, signed: 0 });
    }
    const c = await issueSdJwt({ header: { kid: w.own.iss }, claims: w.own, sdProperties: { sub: "a subject" }, sdArrays: { rests: ["a", "b"] }, signer: signer(w.issuer) });
    expect((await verifySdJwt(c, held)).claims?.sub).toBe("a subject");
  });
});
