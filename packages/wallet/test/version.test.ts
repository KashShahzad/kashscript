/**
 * Version-sync guard (TM-29i). `WALLET_VERSION` is written by hand, and the practice report prints it; it read
 * 0.1.0-alpha.5 while the package was published as 0.1.0-alpha.11 (found by ADR-0044's plan, the same kind of stale
 * constant TM-29 corrected in PREDICATE_VERSION). This test fails the moment the two drift apart again.
 */

import { expect, test } from "bun:test";
import pkg from "../package.json";
import { WALLET_VERSION } from "../src/index";

test("WALLET_VERSION is the package's own version", () => {
  // Widen the `as const` literal, so the comparison is string to string.
  expect(WALLET_VERSION as string).toBe(pkg.version);
});
