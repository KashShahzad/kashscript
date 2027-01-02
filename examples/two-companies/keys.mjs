// A company's key: made once, kept in this folder as keys.json. The file is not encrypted.
// Whoever reads it can sign as this company, so keep it as you would a password.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";

export async function key() {
  if (!existsSync("keys.json")) {
    const pair = await generateKeyPair(); // Ed25519
    const hex = (b) => Buffer.from(b).toString("hex");
    writeFileSync("keys.json", JSON.stringify({ privateKey: hex(pair.privateKey), publicKey: hex(pair.publicKey) }), { mode: 0o600 });
  }
  const k = JSON.parse(readFileSync("keys.json", "utf8"));
  const publicKey = new Uint8Array(Buffer.from(k.publicKey, "hex"));
  const did = deriveDid(publicKey); // did:kash:…, the public key written as a name
  return { did, keyid: did, alg: "Ed25519", publicKey, privateKey: new Uint8Array(Buffer.from(k.privateKey, "hex")), custody: "subject-generated" };
}
export const read = (file) => JSON.parse(readFileSync(file, "utf8"));
export const write = (file, value) => writeFileSync(file, JSON.stringify(value, null, 2));
