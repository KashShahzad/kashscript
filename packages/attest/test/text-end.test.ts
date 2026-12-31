/**
 * KS-A1d (ADR-0050's note *KS-A1d* of 2026-12-24): a text that ends in half a character has one form in bytes, and the
 * same one on every runtime: the replacement character the Encoding standard gives for it. JSON can carry such a text,
 * so a stranger can send one, and a check over it ends in the answer it has for any other text.
 *
 * Each reader is asked in a process of its own (`text-end/entry.ts`), since a runtime's own encoder may not give it.
 * What is expected of each is what Node 22 gave for it before the fix, whose encoder does.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { utf8 } from "../src/utf8";
import { encodersUnder } from "./helpers/encoders";
import { ASKED, calendars } from "./text-end/entry";

const enc = new TextEncoder();
const sha256 = async (bytes: Uint8Array): Promise<string> => Buffer.from(await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource)).toString("hex");
/** What `utf8` must give for a text ending in half a character, written with a whole one: U+FFFD. */
const WHOLE = "\ufffd";

function asked(name: string): unknown {
  const r = spawnSync(process.execPath, [join(import.meta.dir, "text-end", "entry.ts"), name], { encoding: "utf8", timeout: 60_000 });
  if (r.status !== 0) return `no answer: ${r.status}`;
  return JSON.parse(r.stdout) as unknown;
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

test("every text has the bytes the Encoding standard gives it, however it ends", () => {
  const ends = ["", "a", "é", "کاش", "中", "😀", "\ud800", "\udbff", "\udc00", "\udfff", "\ud800\ud800", "\udc00\ud800", "\ud800a", "\ufffd", "\u0000"];
  for (const start of ["", "a", "é", "😀", "\ud800", "\udc00", "x".repeat(5_000)]) for (const end of ends) expect({ start: start.length, end, bytes: [...utf8(start + end)] }).toEqual({ start: start.length, end, bytes: standard(start + end) });
});

describe("a text that ends in half a character", () => {
  test("is read by every reader that turns a stranger's text into bytes, by the answer it has for any other", async () => {
    const malformed = { ok: false, reasons: ["MALFORMED_ARTIFACT", "MALFORMED_MANIFEST"] };
    const said: Readonly<Record<keyof typeof ASKED, unknown>> = {
      "an envelope's payloadType": false,
      "the name of a held text": await sha256(enc.encode(`abc${WHOLE}`)),
      "the content of a held envelope": await sha256(enc.encode(`DSSEv1 6 abc${WHOLE} 2 {}`)),
      "the content of a held token": await sha256(enc.encode(`abc${WHOLE}`)),
      "a held text of each kind": Array.from({ length: 6 }, () => malformed),
      "a held event's tag": { ok: false, reasons: ["SIGNATURE_INVALID", "RECORD_ID_MISMATCH", "MANIFEST_TYPE_MISMATCH", "LISTING_CLAIM_UNSUPPORTED"] },
      "a session's id": await sha256(enc.encode(`indorania-session-genesis\u0000a session${WHOLE}`)),
      "a session receipt's id": false,
      "an Indus token's label": false,
      "a report's genesis label": { ok: false, chain: true },
      "a report's tag": { ok: false, chain: true },
      "a chain's previous hash": "an exception",
      "any text's hash": await sha256(enc.encode(`abc${WHOLE}`)),
      "a page's disclosure": null,
      "a token taken apart by hand": false,
      "a calendar's address": calendars(`https://c.example/${WHOLE}`),
    };
    const got = Object.fromEntries(Object.keys(ASKED).map((name) => [name, asked(name)]));
    expect(got).toEqual({ ...said });
  }, 120_000);
});

describe("the source", () => {
  test("makes no encoder of its own: every text becomes bytes through identity-core's `encodeUtf8`", () => {
    expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual([]);
  });
});
