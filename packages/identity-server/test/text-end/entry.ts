/**
 * One question a process, asked by `../text-end.test.ts`: a function given a text that ends in half a character. It
 * prints what the function says, as JSON. The test file says why each has a process of its own.
 */

import { deriveDid } from "@kashscript/identity-core";
import { deriveRelationshipSalt, deriveRelationshipSigningKey } from "../../src/countersign";
import { sha256HexOfUtf8, verifyAgentToken, verifyPkce, writePdsRecord, type PdsStore } from "../../src/index";

const HALF = "\ud800";
/** RFC 8032's first test key: any key a name can be made of. */
const DID = deriveDid(Uint8Array.from(Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex")));
const provisioned: PdsStore = { isProvisioned: async () => true, read: async () => null, put: async () => undefined };
const part = (value: unknown): string => btoa(JSON.stringify(value)).replace(/=/g, "");
const reasonOf = async (token: string): Promise<unknown> => (await verifyAgentToken(token, { expectedAudience: "a" })).ok;

export const ASKED: Readonly<Record<string, () => Promise<unknown>>> = {
  "a text's hash": () => sha256HexOfUtf8(`abc${HALF}`),
  "a relationship's salt, by who asks": () => deriveRelationshipSalt({ requesterDid: `did:kash:abc${HALF}` as never, contextLabel: "a" }),
  "a relationship's salt, by its context": () => deriveRelationshipSalt({ requesterDid: "did:kash:abc" as never, contextLabel: `abc${HALF}` }),
  "a relationship's key": async () => (await deriveRelationshipSigningKey({ masterSeed: new Uint8Array(32), relationshipSalt: `abc${HALF}` })).did,
  "a record's content id": async () => {
    const r = await writePdsRecord(provisioned, DID as never, { collection: "a.b" as never, recordKey: "k", schemaVersion: 1, contentJson: `abc${HALF}`, expectedRevision: null }, 1);
    return r.ok ? r.cid : r.reason;
  },
  "an agent's token, each part": async () => {
    const [head, body] = [part({ alg: "EdDSA", typ: "at+jwt" }), part({})];
    return [await reasonOf(`${head}${HALF}.${body}.AAAA`), await reasonOf(`${head}.${body}${HALF}.AAAA`), await reasonOf(`${head}.${body}.AAAA${HALF}`)];
  },
  "a code's verifier": () => verifyPkce(`${"a".repeat(43)}${HALF}`, "x"),
};

if (import.meta.main) {
  console.log(JSON.stringify(await ASKED[process.argv[2]!]!()));
}
