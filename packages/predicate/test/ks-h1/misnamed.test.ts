// KS-H1 (WS-7's F4, the fresh review) — kept out of the public repository until the fixed versions were on npm
// (2026-12-05; KS-B2, step 8).
//
// A desk reads a receipt through attest's SD-JWT check with the resolver it is given. A resolver that answers somebody's
// did:kash with another key must not make a receipt that other key signed read as theirs.

import { describe, expect, it } from "bun:test";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import type { KeyResolver } from "@kashscript/attest/holder";
import { issueSdJwt } from "@kashscript/attest/sd-jwt";
import { readReceipt } from "../../src/receipts";

const NOW = 1_780_000_000;

describe("KS-H1 · a receipt read under a resolver that answers a did:kash with another key", () => {
  it("is not read as that did:kash's, checked", async () => {
    const [victim, forger] = await Promise.all([generateKeyPair(), generateKeyPair()]);
    const victimDid = deriveDid(victim.publicKey);
    const sd = await issueSdJwt({ claims: { iss: victimDid, vct: "https://example.invalid/practice", iat: NOW - 10 }, signer: { privateKey: forger.privateKey, publicKey: forger.publicKey } });
    const lying: KeyResolver = (kid) => (kid.split("#")[0] === victimDid ? { keyid: kid, publicKey: forger.publicKey, type: "Ed25519", source: "held-key" } : null);
    const v = await readReceipt({ ref: "r1", value: sd }, { resolveKey: lying, nowSec: NOW });
    expect(v === null || v.sdJwt?.ok !== true).toBe(true);
    expect(v === null || v.problems.length > 0).toBe(true);
  });
});
