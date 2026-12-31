/**
 * The bare form of an envelope, and the reader of one from text (KS-A1b, step 4; ADR-0050's note of 2026-12-24). What
 * every other reader and writer of an envelope does with them is in envelope-extras.test.ts.
 */

import { describe, expect, test } from "bun:test";
import { bareEnvelope, parseEnvelope, type DsseEnvelope } from "../src/dsse";
import { AttestError } from "../src/errors";
import { bareArtifact, recordIdOf } from "../src/holder";

const PLAIN: DsseEnvelope = { payloadType: "application/vnd.sample+json", payload: "e30=", signatures: [{ keyid: "did:web:sample.example", sig: "AAAA" }, { keyid: "", sig: "BBBB" }] };
const EXTRA = { note: "Alice Smith", more: [{ of: "alice@example.com" }] };
const carried = { ...EXTRA, ...PLAIN, signatures: PLAIN.signatures.map((s) => ({ ...EXTRA, ...s })) };

describe("the bare form", () => {
  test("is the members DSSE defines and nothing else, and changes nothing it is given", () => {
    const before = JSON.stringify(carried);
    expect(bareEnvelope(carried)).toEqual(PLAIN);
    expect(bareEnvelope(PLAIN)).toEqual(PLAIN);
    expect(JSON.stringify(carried)).toBe(before);
    expect(Object.keys(bareEnvelope(carried))).toEqual(["payloadType", "payload", "signatures"]);
  });

  test("a keyid left unset, or null, is written empty; an entry that is no signature is left out", () => {
    const signatures = [{ sig: "AAAA" }, { keyid: null, sig: "BBBB" }, "Alice Smith", null, 7, ["Alice Smith"], { keyid: "x" }, { keyid: 7, sig: "CCCC" }, { keyid: "x", sig: null }, { keyid: "x", sig: "DDDD" }];
    expect(bareEnvelope({ ...PLAIN, signatures } as unknown as DsseEnvelope).signatures).toEqual([{ keyid: "", sig: "AAAA" }, { keyid: "", sig: "BBBB" }, { keyid: "x", sig: "DDDD" }]);
  });

  test("what is not an envelope comes back as it is", () => {
    for (const v of [null, undefined, "text", 7, [], {}, { ...PLAIN, payload: 7 }, { ...PLAIN, payloadType: null }, { ...PLAIN, signatures: {} }] as readonly unknown[]) expect(bareEnvelope(v)).toBe(v);
  });

  test("a held artifact's envelopes are bare by its kind; any other kind, and any other value, comes back as it is", async () => {
    const bundle = { formatVersion: "kashscript-countersign/1", subject: carried, request: { header: {} }, acceptances: [], withdrawal: null };
    const session = { formatVersion: "kashscript-session-receipt/1", events: [carried, PLAIN, "Alice Smith"], anchor: null };
    const bare = (kind: string, value: unknown) => bareArtifact({ kind, value });
    expect(bare("dsse", carried)).toEqual({ kind: "dsse", value: PLAIN });
    expect(bare("countersign-bundle", bundle)).toEqual({ kind: "countersign-bundle", value: { ...bundle, subject: PLAIN } });
    expect(bare("session-receipt", session)).toEqual({ kind: "session-receipt", value: { ...session, events: [PLAIN, PLAIN, "Alice Smith"] } });
    for (const other of [{ kind: "sd-jwt", value: "a.b.c~" }, { kind: "kash-event", value: { header: {}, body: carried } }, { kind: "countersign-bundle", value: null }, { kind: "session-receipt", value: { events: "none" } }, { kind: "dsse", value: "text" }]) {
      expect(bareArtifact(other)).toEqual(other);
    }
    expect(await recordIdOf({ kind: "dsse", value: carried })).toBe(await recordIdOf({ kind: "dsse", value: PLAIN }));
  });
});

/** What {@link parseEnvelope} throws for a text, its code and its words. */
function refusal(text: string): { readonly code: string; readonly message: string } | null {
  try {
    parseEnvelope(text);
    return null;
  } catch (e) {
    if (e instanceof AttestError) return { code: e.code, message: e.message };
    throw e;
  }
}

describe("an envelope read from text", () => {
  test("is the envelope the text holds, however it is spaced", () => {
    expect(parseEnvelope(JSON.stringify(PLAIN))).toEqual(PLAIN);
    expect(parseEnvelope(JSON.stringify(PLAIN, null, 2))).toEqual(PLAIN);
    // Its extra members are the reader's to ignore, and a wrong entry the reader's to refuse: nothing is dropped here unsaid.
    expect(parseEnvelope(JSON.stringify(carried)) as unknown).toEqual(carried);
  });

  test("a member DSSE defines, named twice at its own place, is refused; the same name anywhere else, or another name, is ignored", () => {
    const { payloadType, payload } = PLAIN;
    const q = JSON.stringify;
    const env = (before: string, entry: string): string => `{${before}"payloadType":${q(payloadType)},"payload":${q(payload)},"signatures":[${entry}]}`;
    const good = `{"keyid":"k","sig":"AAAA"}`;
    for (const text of [
      env(`"payload":"Alice Smith",`, good),
      env(`"payloadType":"Alice Smith",`, good),
      env(`"signatures":["Alice Smith"],`, good),
      env(`"\\u0070ayload":"Alice Smith",`, good),
      env("", `{"keyid":"Alice Smith","keyid":"k","sig":"AAAA"}`),
      env("", `${good},{"keyid":"k","sig":"Alice Smith","sig":"AAAA"}`),
    ]) {
      const r = refusal(text);
      expect({ text, code: r?.code }).toEqual({ text, code: "MALFORMED_ENVELOPE" });
      // Its words say what was refused, never what the text holds.
      expect(r?.message).not.toMatch(/alice/i);
    }
    for (const text of [
      env(`"note":1,"note":2,`, good),
      env(`"note":{"payload":1,"payload":2,"signatures":[{"sig":1,"sig":2}]},`, good),
      env("", `{"keyid":"k","who":1,"who":2,"more":{"sig":1,"sig":2},"sig":"AAAA"}`),
    ]) {
      expect({ text, refused: refusal(text) }).toEqual({ text, refused: null });
    }
  });

  test("a text that is not one envelope is refused, and what it holds is not repeated", () => {
    for (const text of ["", "Alice Smith", "{", `{"payload":"Alice Smith"}`, "null", "[]", `"Alice Smith"`, q3({ payload: 7 }), q3({ payloadType: null }), q3({ signatures: { 0: "Alice Smith" } })]) {
      const r = refusal(text);
      expect({ text, code: r?.code }).toEqual({ text, code: "MALFORMED_ENVELOPE" });
      expect(r?.message).not.toMatch(/alice/i);
    }
  });

  test("a name given twice many times over, deep inside a member DSSE does not define, costs no more than its length", () => {
    // Anyone can write this. A repeat below the longest path asked for is passed over with no path built, and the longest
    // one asked for is that of DSSE's own members.
    const n = 20_000;
    const text = `{"x":${"[".repeat(n)}{"a":0${',"a":0'.repeat(n)}}${"]".repeat(n)},"payloadType":"t","payload":"","signatures":[]}`;
    const from = performance.now();
    expect(parseEnvelope(text).payloadType).toBe("t");
    expect(performance.now() - from).toBeLessThan(4000);
  });
});

const q3 = (over: object): string => JSON.stringify({ ...PLAIN, ...over });
