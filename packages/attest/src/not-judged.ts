/**
 * What a reader that has no report to say it in throws where this runtime cannot run a signature's algorithm:
 * identity-core's own `ALG_UNAVAILABLE`, so that a caller has one code to look for. Nothing was judged, so nothing is
 * said of the record: not that it is unsigned, and not that it is malformed (KS-B3).
 *
 * `notJudged` is given by `@kashscript/attest/errors` too, for a reader in another package that turns a report's
 * `RUNTIME_CANNOT_CHECK` into its own answer.
 */

import { KashCryptoError } from "@kashscript/identity-core";

/** Defined false by a host's release (ADR-0043, point 4; KS-B1): the developer sentences fold, each code kept. */
declare const KASH_DIAG: boolean | undefined;

/** What each reader of a log says of a checkpoint whose key's algorithm this runtime does not have. */
export const LOG_KEY_NOT_RUN = "this runtime cannot run the log key's algorithm — nothing was judged";

export function notJudged(): KashCryptoError {
  return new KashCryptoError((typeof KASH_DIAG === "undefined") || KASH_DIAG ? ("This runtime's WebCrypto cannot run a signature algorithm this record needs; nothing was judged.") : "", "ALG_UNAVAILABLE");
}
