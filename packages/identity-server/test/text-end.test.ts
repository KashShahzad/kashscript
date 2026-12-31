/**
 * KS-B2 (ADR-0052's note of 2026-12-26, step 9): a text that ends in half a character has the bytes the Encoding standard
 * gives it, on every runtime. JSON can carry such a text, so anybody who may send a server one could end it: a brought
 * code hashed through `sha256HexOfUtf8` did, on Windows, by a request that asks for no credential.
 *
 * Each function is asked in a process of its own (`text-end/entry.ts`), since a runtime's own encoder may not answer.
 */

import { describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { encodersUnder } from "../../attest/test/helpers/encoders";
import { deriveRelationshipSalt, deriveRelationshipSigningKey } from "../src/countersign";
import { sha256HexOfUtf8 } from "../src/index";
import { ASKED } from "./text-end/entry";

/** The same text, with a whole character where the half stands: what the standard reads it as. */
const WHOLE = "abc\ufffd";

function asked(name: string): unknown {
  const r = spawnSync(process.execPath, [join(import.meta.dir, "text-end", "entry.ts"), name], { encoding: "utf8", timeout: 60_000 });
  return r.status === 0 ? (JSON.parse(r.stdout) as unknown) : `no answer: ${r.status}`;
}

describe("a text that ends in half a character", () => {
  it("is hashed, and derived from, by the bytes of the whole one, by every function a server gives a caller's text", async () => {
    const said: Readonly<Record<keyof typeof ASKED, unknown>> = {
      "a text's hash": await sha256HexOfUtf8(WHOLE),
      "a relationship's salt, by who asks": await deriveRelationshipSalt({ requesterDid: `did:kash:${WHOLE}` as never, contextLabel: "a" }),
      "a relationship's salt, by its context": await deriveRelationshipSalt({ requesterDid: "did:kash:abc" as never, contextLabel: WHOLE }),
      "a relationship's key": (await deriveRelationshipSigningKey({ masterSeed: new Uint8Array(32), relationshipSalt: WHOLE })).did,
      "a record's content id": `cid_sha256_${await sha256HexOfUtf8(WHOLE)}`,
      "an agent's token, each part": [false, false, false],
      "a code's verifier": false,
    };
    expect(Object.fromEntries(Object.keys(ASKED).map((name) => [name, asked(name)]))).toEqual({ ...said });
  }, 120_000);
});

describe("the source", () => {
  it("makes no encoder of its own: every text becomes bytes through identity-core's `encodeUtf8`", () => {
    expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
