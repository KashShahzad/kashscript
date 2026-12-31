/**
 * What a stranger writes in base58 is held to the length of what it can be, before any of it is decoded (KS-B2).
 *
 * Each digit costs more to decode than the one before it, and a runtime may refuse a number of too many digits in the
 * words it has for a lack of memory. So a name longer than any key, a signature longer than any signature and a multikey
 * longer than any key known here are refused by their length. Each is refused by the word it had when it was decoded.
 */

import { describe, expect, test } from "bun:test";
import { decodeBase58, encodeBase58 } from "./base58";
import { isKashDid, didKeyType, parseDid, parseDidKey } from "./did";
import { anyKeyDidType, parseAnyKeyDid } from "./did-key";
import { decodeMultikey } from "./document";
import { generateKeyPair } from "./keys";
import { generateP256KeyPair } from "./p256";
import { verifyBatch, verifyEvent, type SignedKashEvent } from "./signatures";

/** What a call answers, or the code of what it throws; and how many digits it turned into a number on the way. */
async function reading(call: () => unknown): Promise<{ readonly said: unknown; readonly digits: number }> {
  const real = globalThis.BigInt;
  let digits = 0;
  globalThis.BigInt = new Proxy(real, {
    apply(make, self, args: [bigint]) {
      digits++;
      return Reflect.apply(make, self, args) as bigint;
    },
  });
  try {
    return { said: await call(), digits };
  } catch (e) {
    return { said: (e as { code?: unknown }).code ?? e, digits };
  } finally {
    globalThis.BigInt = real;
  }
}
const digitsOf = async (call: () => unknown): Promise<number> => (await reading(call)).digits;

const ONE_TOO_LONG = { "the largest digit": "z".repeat(49), "the smallest": "1".repeat(49), "a key's body and one digit more": `${"Dnaep5pwy6by9mdJWGtn4L5pmqBZENLHc2DJwZLcF44XwCpY"}2` };

describe("a did:kash longer than any key", () => {
  test("is no key, by its length alone", async () => {
    for (const [name, body] of Object.entries(ONE_TOO_LONG)) {
      const did = `did:kash:${body}`;
      const seen = {
        parseDid: await reading(() => parseDid(did)),
        parseDidKey: await reading(() => parseDidKey(did)),
        parseAnyKeyDid: await reading(() => parseAnyKeyDid(did)),
        isKashDid: await reading(() => isKashDid(did)),
        didKeyType: await reading(() => didKeyType(did)),
        anyKeyDidType: await reading(() => anyKeyDidType(did)),
      };
      expect([name, seen]).toEqual([
        name,
        {
          parseDid: { said: "INVALID_KEY_BYTES", digits: 0 },
          parseDidKey: { said: "INVALID_KEY_BYTES", digits: 0 },
          parseAnyKeyDid: { said: "INVALID_KEY_BYTES", digits: 0 },
          isKashDid: { said: false, digits: 0 },
          didKeyType: { said: null, digits: 0 },
          anyKeyDidType: { said: null, digits: 0 },
        },
      ]);
    }
  });

  test("the longest a key can be is read, and what is as long and names none is refused as before", async () => {
    const longest = "did:kash:Dnaep5pwy6by9mdJWGtn4L5pmqBZENLHc2DJwZLcF44XwCpY";
    expect(longest.length - "did:kash:".length).toBe(48);
    expect([didKeyType(longest), (await digitsOf(() => parseDidKey(longest))) >= 48]).toEqual(["P-256", true]);
    expect((await reading(() => parseDidKey(`did:kash:${"z".repeat(48)}`))).said).toBe("INVALID_KEY_BYTES");
    // No text of more digits is as short as a key: the fewest bytes 49 digits can spell are 36, and a key has 32 or 35.
    expect([decodeBase58(`2${"1".repeat(48)}`).length, decodeBase58("1".repeat(49)).length]).toEqual([36, 49]);
  });
});

describe("a signature longer than any signature", () => {
  const event = (alg: string, sig: string): SignedKashEvent => ({ header: { t: 1 }, body: { v: 1 }, signature: { alg, sig, dst: "kash-record-v1\n" } }) as SignedKashEvent;

  test("matches nothing, by its length alone, for either algorithm and in a batch", async () => {
    const keys = { ed25519: (await generateKeyPair()).publicKey, es256: (await generateP256KeyPair()).publicKey };
    for (const [alg, key] of Object.entries(keys)) {
      for (const digit of ["z", "1", "2"]) {
        const long = event(alg, `z${digit.repeat(89)}`);
        expect([alg, digit, await reading(() => verifyEvent(long, key))]).toEqual([alg, digit, { said: false, digits: 0 }]);
        expect([alg, digit, await reading(() => verifyBatch([long], [key]))]).toEqual([alg, digit, { said: [false], digits: 0 }]);
      }
    }
  });

  test("what is no base58 is still refused as no encoding, however long", async () => {
    const key = (await generateKeyPair()).publicKey;
    for (const sig of [`z${"z".repeat(100)}0`, `z0${"z".repeat(100)}`, `z${"z".repeat(100)}\n`, `z${"z".repeat(100)}é`, "z0", "x".repeat(100)]) {
      expect([sig, (await reading(() => verifyEvent(event("ed25519", sig), key))).said]).toEqual([sig, "INVALID_ENCODING"]);
    }
  });

  test("the longest a signature can be is read", async () => {
    const key = (await generateKeyPair()).publicKey;
    const longest = encodeBase58(new Uint8Array(64).fill(0xff));
    expect(longest.length).toBe(88);
    const r = await reading(() => verifyEvent(event("ed25519", `z${longest}`), key));
    expect([r.said, r.digits >= 88]).toEqual([false, true]);
    expect([decodeBase58(`2${"1".repeat(88)}`).length, decodeBase58("1".repeat(89)).length]).toEqual([65, 89]);
  });
});

describe("a multikey longer than any key known here", () => {
  test("is no key we read, by its length alone; what is no base58 is refused as that", async () => {
    expect(await reading(() => decodeMultikey(`z${"z".repeat(1_025)}`))).toEqual({ said: "INVALID_KEY_FORMAT", digits: 0 });
    expect((await reading(() => decodeMultikey(`z${"z".repeat(1_025)}0`))).said).toBe("INVALID_ENCODING");
  });

  test("a key of another kind within it is refused as before: by its codec, or by its length", async () => {
    const of = (prefix: readonly number[], length: number): string => `z${encodeBase58(Uint8Array.from([...prefix, ...new Uint8Array(length).fill(7)]))}`;
    // An RSA key's multicodec (0x1205) and a 2048-bit key's DER, a secp256k1 key's (0xe7), and an Ed25519 prefix over too much.
    for (const [key, code] of [[of([0x85, 0x24], 270), "INVALID_KEY_FORMAT"], [of([0xe7, 0x01], 33), "INVALID_KEY_FORMAT"], [of([0xed, 0x01], 33), "INVALID_KEY_BYTES"], [of([0x80, 0x24], 300), "INVALID_KEY_BYTES"]] as const) {
      expect([key.length, (await reading(() => decodeMultikey(key))).said]).toEqual([key.length, code]);
    }
  });
});
