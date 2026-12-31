/**
 * Whose address an issuer's is, as it shows it itself (KS-W4; ADR-0052's note of 2026-12-31).
 *
 * The issuer is asked for its metadata once more, signed (OpenID4VCI 1.0 §12.2.2 and §12.2.3), and what is read is whose
 * key signed it. Both sides speak in it. The address answers with it, so the address says that it is that host's. The
 * host's key signs the issuer's very identifier, path and all, so the host says so too. One of the two alone shows
 * nothing: an address may name any host, and a host any address, and either way a person's key for the one would go to
 * the other.
 *
 * The answer is a key's one name, or nothing. No member that names a key to prove with, a host or a person is looked
 * for: an issuer that puts one there is not heard. Nothing is remembered, so an address that passes to somebody else is
 * known by its next answer.
 */

import { CLOCK_SKEW_SEC, selfCertifyingTypedKey } from "@kashscript/attest/holder";
import { decodeJws, verifyJws } from "@kashscript/attest/sd-jwt";
import { deriveDidForKey } from "@kashscript/identity-core";
import type { WalletCore } from "./core";
import { WalletError } from "./errors";
import { signerOf } from "./keys";
import { again } from "./readings";
import { isAlgorithmUnsupported, rethrowIfOutOfRoom } from "./runtimes-own";
import { timeState } from "./times";

/** What OpenID4VCI 1.0 §12.2.3 names an issuer's signed metadata, so nothing else a host's key signs is taken for it. */
export const SIGNED_METADATA_TYP = "openidvci-issuer-metadata+jwt";

/** The most of an answer that is read, in characters. */
const LONGEST_ANSWER = 1_048_576;
/** The longest a host may say an address is its own for, in seconds: a month, and then it says so again. */
const LONGEST_SHOWN = 31 * 86_400;

/**
 * A bad moment, of the server or of a gateway before it, which says nothing of whose address it is: it waited too long
 * (408), was asked too early (425) or too often (429), or has a fault of its own. So is a number below any that HTTP
 * ends with, which a transport may give where no answer came.
 */
const isBadMoment = (status: number): boolean => status < 200 || status === 408 || status === 425 || status === 429 || status >= 500;

/** An issuer as a hand-over has read it: where its metadata is, its identifier, and where a key would be proved. */
export interface AskedIssuer {
  readonly metadataUrl: string;
  readonly issuer: string;
  readonly credentialEndpoint: string;
}

/**
 * The one name of the host this issuer's address is shown to be, or null where nothing is shown: the issuer signs nothing,
 * as most do, or what it answers does not hold. A server's bad moment is neither, and is refused, so that it never
 * chooses which key a person proves with. No answer at all, and what this device could not do, are thrown as anywhere else.
 */
export async function hostShownAt(core: WalletCore, at: AskedIssuer): Promise<string | null> {
  const { status, text } = await core.sendText({ url: at.metadataUrl, method: "GET", headers: { accept: "application/jwt" }, body: null });
  if (isBadMoment(status)) throw new WalletError("ISSUER_REFUSED", `signed issuer metadata answered ${status}`);
  if (status !== 200 || text.length > LONGEST_ANSWER) return null;
  const read = (): Promise<string | null> => signerOfStatement(text, at, core.now());
  return (await read()) ?? again(read);
}

/** Who signed an issuer's statement that this address is theirs, or null where it does not say so, of this issuer and now. */
async function signerOfStatement(text: string, { issuer, credentialEndpoint }: AskedIssuer, now: number): Promise<string | null> {
  const jws = decodeJws(text.trim());
  if (jws === null) return null;
  const { header, payload } = jws;
  if (header.typ !== SIGNED_METADATA_TYP || header.crit !== undefined || typeof header.kid !== "string") return null;
  // The key is read from its own name, with no list and no one asked.
  const key = selfCertifyingTypedKey(header.kid);
  if (key === null) return null;
  const signer = deriveDidForKey(key);

  // The issuer the offer names, and the one endpoint a key is proved at: it goes where its host signed, and nowhere else.
  if (payload.sub !== issuer || payload.credential_issuer !== issuer || payload.credential_endpoint !== credentialEndpoint) return null;
  const { iss, iat, exp } = payload;
  if (iss !== undefined && (typeof iss !== "string" || signerOf(iss) !== signer)) return null;
  // Said by now, as two honest clocks tell it, not over, and never for longer than a month at a time.
  if (typeof iat !== "number" || iat > now + CLOCK_SKEW_SEC || typeof exp !== "number" || exp - iat > LONGEST_SHOWN || timeState(payload, now) !== "good") return null;

  try {
    return (await verifyJws(jws, key)) ? signer : null;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    if (isAlgorithmUnsupported(e)) throw new WalletError("RUNTIME_UNSUPPORTED", "this runtime cannot check who signed the issuer's metadata");
    throw e;
  }
}
