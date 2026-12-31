/**
 * One question a process, asked by `../text-end.test.ts`: a function given a text that ends in half a character. It
 * prints what the function says, as JSON. The test file says why each has a process of its own.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bytesToHex, checkAssertion, hashOf, sha256Hex, utf8 } from "../../src/index.ts";

const HALF = "\ud800";
const { cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "..", "specs", "tck", "seat@2", "cases.json"), "utf8")) as {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly cases: readonly { readonly kind: string; readonly valid: boolean; readonly input: any }[];
};
const touch = cases.find((c) => c.kind === "assertion" && c.valid)!.input;

export const ASKED: Readonly<Record<string, () => unknown>> = {
  "a text's bytes": () => bytesToHex(utf8(`abc${HALF}`)),
  "a text's hash": () => sha256Hex(`abc${HALF}`),
  "a body's hash": () => hashOf({ a: `abc${HALF}` }),
  "the address a passkey belongs to": async () => {
    const r = await checkAssertion(touch.assertion, touch.passkey, touch.challenge, { origin: touch.origin, rpId: `${touch.rpId}${HALF}` });
    return r.ok ? "taken" : r.code;
  },
};

if (import.meta.main) {
  console.log(JSON.stringify(await ASKED[process.argv[2]!]!()));
}
