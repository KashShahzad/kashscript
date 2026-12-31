/**
 * What attest could not judge is no fault of the file (KS-B3). Its reports say `RUNTIME_CANNOT_CHECK` where this runtime
 * had not the algorithm a signature needs. A command that is about to refuse on a report asks this of the reason first,
 * so that kash says what the runtime could not do, and nothing of the record, the head or the approval.
 */

import { notJudged } from "@kashscript/attest/errors";

export function stopIfNotJudged(reason: string | null): void {
  if (reason === "RUNTIME_CANNOT_CHECK") throw notJudged();
}
