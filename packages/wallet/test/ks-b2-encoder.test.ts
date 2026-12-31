/**
 * KS-B2 (ADR-0052's note of 2026-12-26, step 9): the wallet's texts become bytes through identity-core's `encodeUtf8`,
 * which makes a text whole at its end first, and nothing in its source makes an encoder of its own. What the wallet says
 * of such a text is held in `ks-w1-readers.test.ts` (KS-W1 step 1).
 */

import { expect, test } from "bun:test";
import { join } from "node:path";
import { encodeUtf8 } from "@kashscript/identity-core";
import { encodersUnder } from "../../attest/test/helpers/encoders";
import { utf8 } from "../src/crypto/bytes";

test("one encoder: identity-core's, by the name the wallet's files know it by", () => {
  expect(utf8).toBe(encodeUtf8);
  // The adapter asks only whether the phone's runtime has one.
  expect(encodersUnder(join(import.meta.dir, "..", "src"))).toEqual(["expo/adapter.ts"]);
});
