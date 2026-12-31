/**
 * What this device could not do, kept apart from what is wrong with what it reads (KS-B3): a phone out of memory for a
 * moment, or one whose WebCrypto does not know an algorithm, has said nothing of the offer, the request, the record or
 * the file in front of it. So a `catch` that would answer *this is no …* asks `rethrowIfOutOfRoom` first, as everywhere
 * in the kernel, and nothing the wallet keeps is deleted on such an error: what a refusal would clear stays as it is
 * stored, for the next `resume`.
 */

import { isAlgorithmUnsupported, isOutOfRoom, rethrowIfOutOfRoom, rethrowIfUnavailable } from "@kashscript/identity-core";
import { isWalletError, WalletError, type WalletErrorCode } from "./errors";

export { isAlgorithmUnsupported, rethrowIfOutOfRoom, rethrowIfUnavailable };

/** Whether an error, or what caused it, is this device's own: no memory for a moment, or no such algorithm, in the wallet's word for that too. */
export const runtimesOwn = (e: unknown): boolean => isOutOfRoom(e) || isAlgorithmUnsupported(e) || isWalletError(e, "RUNTIME_UNSUPPORTED");

/** The wallet's word for an error of this device's own, for a result that says why something was not read. */
export const wordForIt = (e: unknown): WalletErrorCode => (isOutOfRoom(e) ? "RUNTIME_NO_ROOM" : "RUNTIME_UNSUPPORTED");

/**
 * A report of attest's that says only that this runtime cannot run an algorithm judged nothing, so it is no refusal: the
 * wallet says it in its own word for that. Where the report found something wrong as well, that stands, for its caller to say.
 */
export function mustBeJudged(reasons: readonly (string | null)[], detail: string | null = null): void {
  const said = reasons.filter((r) => r !== null);
  if (said.length > 0 && said.every((r) => r === "RUNTIME_CANNOT_CHECK")) throw new WalletError("RUNTIME_UNSUPPORTED", detail ?? "this runtime cannot run an algorithm a signature needs, so nothing was judged");
}
