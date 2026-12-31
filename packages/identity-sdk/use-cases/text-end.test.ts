/**
 * KS-B2 (ADR-0052's note of 2026-12-26, step 9): a text that ends in half a character has the bytes the Encoding standard
 * gives it, on every runtime. The provider puts a caller's tag before what it signs. It needs a page to run, so its
 * source is read here: nothing in it makes an encoder of its own, and its texts become bytes through identity-core's
 * `encodeUtf8`, which is tested there.
 */

import { expect, test } from "bun:test";
import { join } from "node:path";

const SRC = join(import.meta.dir, "..", "src");

test("no file of this package makes an encoder of its own", async () => {
  const makers: string[] = [];
  for await (const file of new Bun.Glob("**/*.{ts,tsx}").scan(SRC)) {
    const code = (await Bun.file(join(SRC, file)).text()).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
    if (/\bTextEncoder\b/.test(code)) makers.push(file.replaceAll("\\", "/"));
  }
  expect(makers).toEqual([]);
  // The tag before the canonical bytes, by the one encoder.
  expect(await Bun.file(join(SRC, "provider.tsx")).text()).toContain("const dstBytes = encodeUtf8(dst);");
});
