/**
 * Version-sync guard (KS-B2). `IDENTITY_SDK_VERSION` is written by hand and moves with every version; until now nothing held
 * it to the package's own. identity-zkp's and muffler's, which nothing held either, had each fallen behind.
 */

import { expect, test } from "bun:test";
import pkg from "../package.json";
import { IDENTITY_SDK_VERSION } from "../src/index";

test("IDENTITY_SDK_VERSION is the package's own version", () => {
  // Widen the `as const` literal, so the comparison is string to string.
  expect(IDENTITY_SDK_VERSION as string).toBe(pkg.version);
});
