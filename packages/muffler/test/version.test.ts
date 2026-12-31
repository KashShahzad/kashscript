/**
 * Version-sync guard (KS-B2). `MUFFLER_VERSION` is written by hand and said 0.1.0 where the package was 0.2.0-alpha.2,
 * as identity-server's and whiffin's constants had drifted before it (KS-P3). This fails the moment the two part again.
 */

import { expect, test } from "bun:test";
import pkg from "../package.json";
import { MUFFLER_VERSION } from "../src/index";

test("MUFFLER_VERSION is the package's own version", () => {
  // Widen the `as const` literal, so the comparison is string to string.
  expect(MUFFLER_VERSION as string).toBe(pkg.version);
});
