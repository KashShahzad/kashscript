/**
 * KS-A1d (ADR-0050's note *KS-A1d* of 2026-12-24): `attest verify`, under plain Node with the network switched off, on
 * files whose reader has an answer and whose answer the command could not write down: a time no date can hold, and a
 * member that is no text. It ends in a RESULT, and never in an error.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveDid, generateKeyPair, type KashKeyPair } from "@kashscript/identity-core";
import { ATTESTATION_VCT } from "../src/attestation";
import { signEnvelope } from "../src/dsse";
import { bytesToBase64Url, signRaw } from "../src/ed25519";
import { PREDICATE_VCT, THANK_YOU_VCT } from "../src/exchange";
import { jwkOf } from "../src/sd-jwt";

const PKG = join(import.meta.dir, "..");
const WIN = process.platform === "win32";
const T = 1_790_294_400;
const DAY = 86_400;
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1d-files-000001";
const enc = new TextEncoder();
const b64 = (text: string): string => bytesToBase64Url(enc.encode(text));
const vector = (name: string): Record<string, unknown> => JSON.parse(readFileSync(join(PKG, "test", "vectors", "holder", name), "utf8")) as Record<string, unknown>;

let dir: string;
let issuer: KashKeyPair;
let holder: KashKeyPair;
beforeAll(async () => {
  const build = spawnSync("bun", ["run", "build:bin"], { cwd: PKG, encoding: "utf8", shell: WIN });
  if (build.status !== 0) throw new Error(`build:bin failed:\n${build.stderr || build.stdout}`);
  dir = mkdtempSync(join(tmpdir(), "attest-kinds-"));
  [issuer, holder] = await Promise.all([generateKeyPair(), generateKeyPair()]);
}, 120_000);
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** What the command says of a file holding `text`. */
function said(text: string, args: readonly string[] = []): { readonly status: number | null; readonly stdout: string; readonly stderr: string } {
  const file = join(dir, "handed-in.txt");
  writeFileSync(file, text);
  const r = spawnSync("node", ["--require", "./test/offline-guard.cjs", "dist/bin/attest.js", "verify", file, ...args], { cwd: PKG, encoding: "utf8", shell: WIN });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}
async function jws(header: string, payload: string, k: KashKeyPair): Promise<string> {
  const head = `${b64(header)}.${b64(payload)}`;
  return `${head}.${bytesToBase64Url(await signRaw(enc.encode(head), k.privateKey, k.publicKey))}`;
}
/** A credential whose claims are JSON texts, as they are written. */
async function credential(claims: Readonly<Record<string, string>>): Promise<string> {
  const all = { iss: `"${deriveDid(issuer.publicKey)}"`, iat: `${T}`, exp: `${T + DAY}`, cnf: JSON.stringify({ jwk: jwkOf(holder.publicKey) }), ...claims };
  const payload = `{${Object.entries(all).filter(([, text]) => text !== "").map(([name, text]) => `${JSON.stringify(name)}:${text}`).join(",")}}`;
  return `${await jws('{"alg":"EdDSA","typ":"dc+sd-jwt"}', payload, issuer)}~`;
}
const at = ["--at", String(T + 60)];

describe("attest verify, on a time no date can hold", () => {
  test("a thank-you, a trust list and a wallet's export say the number that stands there", async () => {
    const thanks = said(await credential({ vct: `"${THANK_YOU_VCT}"`, for: '{"act":"answered-ask","ask":"an ask"}', value: '"one cup"', redeemAt: '"the front desk"', exp: "1e300" }), at);
    expect(thanks).toMatchObject({ status: 0, stderr: "" });
    expect(thanks.stdout).toContain("expires            : unix time 1e+300");
    expect(thanks.stdout).toContain("RESULT: PASS");

    const did = deriveDid(issuer.publicKey);
    const was = vector("trust-list.v1.json") as { payloadType: string; payload: string };
    const list = JSON.parse(Buffer.from(was.payload, "base64").toString("utf8")) as Record<string, unknown>;
    const signed = await signEnvelope({ ...list, publisher: did, validUntilUnix: 1e300 }, was.payloadType, { keyid: did, privateKey: issuer.privateKey, publicKey: issuer.publicKey }, { canonical: true });
    const trust = said(JSON.stringify(signed));
    expect(trust.stderr).toBe("");
    expect(trust.stdout).toContain("(until unix time 1e+300)");
    expect(trust.stdout).toContain("RESULT: ");

    const wallet = said(JSON.stringify({ ...vector("holder-export.v1.json"), exportedAtUnix: 1e300 }));
    expect(wallet.stderr).toBe("");
    expect(wallet.stdout).toContain("exported unix time 1e+300)");
    expect(wallet.stdout).toContain("RESULT: ");
  }, 60_000);
});

describe("attest verify, on a member that is no text", () => {
  const NONE = '{"toString":1}';

  test("an attestation copy that is none is NOT_AN_ATTESTATION_COPY and a FAIL, with an artefact handed in or without", async () => {
    const head = '{"kind":"receipt","outcome":"accepted"}';
    const cases: readonly (readonly [string, Readonly<Record<string, string>>])[] = [
      ["no end", { exp: "" }],
      ["an end no date can hold", { exp: "1e300" }],
      ["a class that is no text", { attestation: `{"kind":${NONE},"outcome":"accepted"}` }],
      ["no class", { attestation: "" }],
      ["a record that is no text", { record: "1" }],
    ];
    for (const [what, over] of cases) {
      const held = await credential({ vct: `"${ATTESTATION_VCT}"`, attestation: head, ...over });
      for (const args of [at, [...at, "--artifact", "../../specs/attestation/examples/receipt-booking/record.dsse.json"]]) {
        const r = said(held, args);
        expect({ what, status: r.status, stderr: r.stderr }).toEqual({ what, status: 1, stderr: "" });
        expect(r.stdout).toContain("attests            : not read — ");
        expect(r.stdout).toContain("reason             : NOT_AN_ATTESTATION_COPY");
        expect(r.stdout).toContain("RESULT: FAIL");
        if (args.length > 2) expect(r.stdout).toContain("artefact           : not shown — not an attestation copy (");
      }
    }
    const whole = said(await credential({ vct: `"${ATTESTATION_VCT}"`, attestation: head, iat: "1e300" }), at);
    expect(whole).toMatchObject({ status: 0, stderr: "" });
    expect(whole.stdout).toContain("issued             : unix time 1e+300");
  }, 120_000);

  test("a thank-you's act and a predicate's rule are a FAIL by the reader's own reason", async () => {
    const thanks = said(await credential({ vct: `"${THANK_YOU_VCT}"`, for: `{"act":"answered-ask","ask":${NONE}}`, value: '"one cup"', redeemAt: '"the front desk"' }), at);
    expect(thanks).toMatchObject({ status: 1, stderr: "" });
    expect(thanks.stdout).toContain("for                : unknown");
    expect(thanks.stdout).toContain("reason             : ANSWER_CARRIED");

    const token = await credential({ vct: `"${PREDICATE_VCT}"`, predicate: `{"kind":"stay.completed/1","answer":true,"rule":{"id":"a rule","hash":"00","version":${NONE}},"window":{"from":"2026-01-01T00:00:00Z","to":"2026-09-01T00:00:00Z"}}` });
    const sdHash = bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(token))));
    const shown = token + (await jws('{"alg":"EdDSA","typ":"kb+jwt"}', JSON.stringify({ iat: T, aud: AUD, nonce: NONCE, sd_hash: sdHash }), holder));
    const predicate = said(shown, [...at, "--audience", AUD, "--nonce", NONCE]);
    expect(predicate).toMatchObject({ status: 1, stderr: "" });
    expect(predicate.stdout).toContain("reason             : PREDICATE_MALFORMED");
  }, 60_000);

  test("a file that is nothing at all is an artifact it does not know, as a list or a number is", () => {
    for (const json of ["null", "1", "[]"]) {
      const r = said(json);
      expect({ json, status: r.status, unknown: r.stderr.startsWith("unrecognized artifact:") }).toEqual({ json, status: 2, unknown: true });
    }
  }, 60_000);
});
