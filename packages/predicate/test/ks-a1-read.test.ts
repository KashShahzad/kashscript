/**
 * KS-A1, the fresh read (attest 0.3.0-alpha.12): what predicate meets from the SD-JWT reader's times.
 *
 * attest returns CREDENTIAL_EXPIRED as soon as the issuer's exp has passed, before it reads any key binding, and
 * readReceipt takes that reason as "readable, judged by its own expiry". Its own expiry reads an integer exp only,
 * while attest's reader takes any NumericDate (RFC 7519 §2 allows a fraction). A past fractional exp then counted:
 * held, and presented to a door with no key binding at all.
 */

import { describe, expect, test } from "bun:test";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { readReceipt } from "../src/receipts";

const T = 1_790_294_400;
const DAY = 86_400;

describe("readReceipt and a credential's exp", () => {
  test("a credential whose exp has passed never counts, whatever the form of its NumericDate, held or presented", async () => {
    const [issuer, holder] = [await generateKeyPair(), await generateKeyPair()];
    const iss = deriveDid(issuer.publicKey);
    for (const exp of [T - 100, T - 100.5, T - 0.25]) {
      const held = await issueSdJwt({
        header: { kid: iss },
        claims: { iss, iat: T - 2 * DAY, exp, vct: "https://practice.invalid/vct/receipt/1", cnf: { jwk: jwkOf(holder.publicKey) } },
        signer: { privateKey: issuer.privateKey, publicKey: issuer.publicKey },
      });
      const asHeld = await readReceipt({ ref: "held", value: held }, { nowSec: T });
      // Presented with no key binding at all: a copy anyone holding it could show.
      const unbound = await readReceipt({ ref: "presented", value: held }, { nowSec: T }, { presentedTo: { audience: "did:web:door.example", nonce: "n-1" } });
      expect({ exp, held: asHeld!.counts, presented: unbound!.counts }).toEqual({ exp, held: false, presented: false });
      expect(asHeld!.problems.length).toBeGreaterThan(0);
    }
  });
});
