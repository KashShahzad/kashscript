/**
 * Asks attest's own openssl check about a real token from the log vectors' SAMPLE authority, in a process whose `PATH` a
 * test chose, and prints what it said: whether openssl is there, the answer (or the words of what was thrown), the answer
 * for a digest the token does not stamp, and the state of a witness's verdict that rests on it.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { opensslAvailable, opensslRfc3161Check } from "../../src/bin/openssl";
import { bytesToBase64 } from "../../src/ed25519";
import { readRfc3161Token } from "../../src/witness/rfc3161";
import { witnessVerdictsFor } from "../../src/witness/verdict";

const V = join(import.meta.dir, "..", "vectors", "log");
const tsr = new Uint8Array(readFileSync(join(V, "original", "witness", "4.tsr")));
const { digestHex } = await readRfc3161Token(tsr);
const { check } = opensslRfc3161Check(join(V, "sample-tsa-root.crt"));
const ask = (digest: string) => check(tsr, digest).catch((e: unknown) => (e instanceof Error ? e.message : String(e)));
const [answer, another] = [await ask(digestHex), await ask("0".repeat(64))];
const [verdict] = await witnessVerdictsFor([{ kind: "rfc3161", proofBase64: bytesToBase64(tsr) }], digestHex, { verifyRfc3161Signature: check });
process.stdout.write(JSON.stringify({ there: opensslAvailable(), answer, another, state: verdict?.state }));
