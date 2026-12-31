/**
 * Version-sync guard (KS-B2). `IDENTITY_ZKP_VERSION` is written by hand and said 0.2.3 where the package was 0.2.4, as
 * identity-server's and whiffin's constants had drifted before it (KS-P3). This fails the moment the two part again.
 */

import { expect, test } from "bun:test";
import pkg from "../package.json";
import { IDENTITY_ZKP_VERSION } from "../src/index";

test("IDENTITY_ZKP_VERSION is the package's own version", () => {
  // Widen the `as const` literal, so the comparison is string to string.
  expect(IDENTITY_ZKP_VERSION as string).toBe(pkg.version);
});
