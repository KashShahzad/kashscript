/**
 * KS-B2 (ADR-0052's note of 2026-12-26, step 9): a text that ends in half a character has one form in bytes, and the
 * same one on every runtime: the replacement character the Encoding standard gives for it. JSON can carry such a text,
 * so a stranger can send one, as the tag of a signed event.
 *
 * Each reader is asked in a process of its own, since a runtime's own encoder may not answer for it: Bun's, on Windows,
 * ends the process.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as core from "./index";

/** What a piece of code prints, as JSON, in a process of its own; or how the process ended. */
function asked(code: string): unknown {
  const entry = `import * as core from ${JSON.stringify(Bun.pathToFileURL(`${import.meta.dir}/index.ts`).href)}; const HALF = "\\ud800", WHOLE = "\\ufffd"; console.log(JSON.stringify(await (async () => { ${code} })()));`;
  const r = spawnSync(process.execPath, ["-e", entry], { encoding: "utf8", timeout: 60_000 });
  return r.status === 0 ? (JSON.parse(r.stdout) as unknown) : `no answer: ${r.status}`;
}

/** The Encoding standard's UTF-8 encoder, written out: half a character on its own is U+FFFD. */
function standard(text: string): number[] {
  const out: number[] = [];
  for (const char of text) {
    let c = char.codePointAt(0)!;
    if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return out;
}

describe("a text that ends in half a character", () => {
  test("every text has the bytes the Encoding standard gives it, however it ends", () => {
    const ends = ["", "a", "é", "کاش", "中", "😀", "\ud800", "\udbff", "\udc00", "\udfff", "\ud800\ud800", "\udc00\ud800", "\ud800a", "\ufffd", "\u0000"];
    for (const start of ["", "a", "é", "😀", "\ud800", "\udc00", "x".repeat(5_000)]) {
      for (const end of ends) expect({ start: start.length, end, bytes: [...core.encodeUtf8(start + end)] }).toEqual({ start: start.length, end, bytes: standard(start + end) });
    }
  });

  test("as an event's tag, it is signed and read by the bytes of the whole one, by every function that takes a tag", () => {
    const event = `const kp = await core.generateKeyPair(); const signed = async (dst) => ({ header: { a: 1 }, body: { v: 1 }, signature: await core.signEvent({ a: 1 }, { v: 1 }, kp.privateKey, { dst }) }); const as = (e, dst) => ({ ...e, signature: { ...e.signature, dst } });`;
    const hex = `const hex = (dst) => core.encodeHex(core.kashEventSigningInput({ a: 1 }, { v: 1 }, dst));`;
    const said = {
      kashEventSigningInput: asked(`${hex} return hex("a.tag" + HALF) === hex("a.tag" + WHOLE);`),
      signEvent: asked(`${event} return core.verifyEvent(as(await signed("a.tag" + HALF), "a.tag" + WHOLE), kp.publicKey);`),
      verifyEvent: asked(`${event} const e = await signed("a.tag" + WHOLE); return [await core.verifyEvent(as(e, "a.tag" + HALF), kp.publicKey), await core.verifyEvent(as(e, "another" + HALF), kp.publicKey)];`),
      verifyBatch: asked(`${event} const e = await signed("a.tag" + WHOLE); return core.verifyBatch([e, as(e, "a.tag" + HALF), as(e, "another" + HALF)], [kp.publicKey, kp.publicKey, kp.publicKey]);`),
    };
    expect(said).toEqual({ kashEventSigningInput: true, signEvent: true, verifyEvent: [true, false], verifyBatch: [true, true, false] });
  }, 120_000);
});

describe("the source", () => {
  test("only `utf8.ts` makes an encoder: every text becomes bytes through `encodeUtf8`", async () => {
    const makers: string[] = [];
    for await (const file of new Bun.Glob("**/*.ts").scan(import.meta.dir)) {
      if (file.endsWith(".test.ts")) continue;
      const source = (await Bun.file(`${import.meta.dir}/${file}`).text()).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
      if (/\bTextEncoder\b/.test(source)) makers.push(file.replaceAll("\\", "/"));
    }
    expect(makers).toEqual(["utf8.ts"]);
  });
});
