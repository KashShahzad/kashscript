/**
 * The artefact a page holds, in the form a page seals, opens and shows (KS-A1b; ADR-0050's note of 2026-12-24).
 * Internal: `./index` does not export it.
 */

import { isCountersignBundle } from "../countersign";
import { bareArtifact } from "../holder/record-id";

/** A countersigned record, or an envelope, with nothing DSSE does not define; any other value as it is. */
export function bareArtefact(artefact: unknown): unknown {
  return bareArtifact({ kind: isCountersignBundle(artefact) ? "countersign-bundle" : "dsse", value: artefact }).value;
}
