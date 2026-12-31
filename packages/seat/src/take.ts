// ============================================================================
// A take, as evidence counts it (OS-11t; specs/seat.md §7, step 6, and §6.7,
// step 7).
// ----------------------------------------------------------------------------
// What `checkEvidence` asks of every take, a seat's first and each on a link,
// and what `placedIn` asks of each take the host places under its head: one
// check, in one place. Moved here from evidence.ts byte for byte. The package
// does not export this module: evidence.ts re-exports `signedBy` and
// `EvidenceContext` under the names they had.
// ============================================================================

import { type DsseEnvelope, verifyEnvelope } from "@kashscript/attest/dsse";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import { isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";

import { isObj } from "./bytes.ts";
import { bodyOf, type EntryBody } from "./entry.ts";
import { ENTRY_FORMAT, ENTRY_FORMAT_FIRST, ENTRY_PAYLOAD_TYPE, SIGN_IN_STATEMENT_FORMAT } from "./format.ts";
import { partHashOf, passkeyChallengeFor, readChallenge, readStatement } from "./statement.ts";
import { checkAssertion, passkeyOfCose, type RegisteredPasskey } from "./webauthn.ts";

/** What a device knows of the ledger, and of the row it shows. */
export interface EvidenceContext {
  readonly establishment: string;
  readonly orgDid: string;
  readonly origin: string;
  readonly rpId: string;
  readonly hostKey: string;
}

/**
 * Whether this key, and it alone, signed this entry. Where the runtime has no algorithm for that key it throws
 * identity-core's `ALG_UNAVAILABLE`: nothing was judged, so nothing is said of the entry (KS-B3).
 */
export async function signedBy(env: DsseEnvelope, key: string): Promise<boolean> {
  if (!isObj(env) || env.payloadType !== ENTRY_PAYLOAD_TYPE || !Array.isArray(env.signatures) || env.signatures.length !== 1 || env.signatures[0]!.keyid !== key) return false;
  try {
    const v = await verifyEnvelope(env, (k) => resolveVerificationKey(k));
    return v.ok && v.verifiedKeyids.includes(key);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    if (isAlgorithmUnsupported(err)) throw err;
    return false;
  }
}

export function entryBodyOf(env: DsseEnvelope): EntryBody | null {
  if (!isObj(env) || env.payloadType !== ENTRY_PAYLOAD_TYPE) return null;
  const body = bodyOf(env);
  if (body === null || (body.v !== ENTRY_FORMAT && body.v !== ENTRY_FORMAT_FIRST)) return null;
  return body;
}

/**
 * The passkey a seat took, read from its `seat.take` or `passkey.take` entry, held to the seat, key, ledger and
 * passkey-vouched sign-in ceremony the signed entry names — asking the same of a take as `rememberSignIn` (G4).
 */
export async function passkeyOfTake(take: DsseEnvelope | undefined, seat: string, key: string, ctx: EvidenceContext): Promise<RegisteredPasskey | null> {
  if (!isObj(take)) return null;
  const body = entryBodyOf(take);
  if (body === null || body.establishment !== ctx.establishment || body.principal !== ctx.orgDid || body.actor.kind !== "seat" || body.actor.seat !== seat || body.actor.key !== key) return null;
  if (!(await signedBy(take, body.actor.device))) return null;
  const p = (body.data as { passkey?: Record<string, unknown> } | undefined)?.passkey;
  if (!isObj(p) || p.did !== key || typeof p.credentialId !== "string" || typeof p.cose !== "string" || (p.alg !== "ES256" && p.alg !== "EdDSA")) return null;
  // Its algorithm and did:kash are the key's own, never the take's word for them, as `rememberSignIn` reads them: else one
  // passkey could stand behind two seats under two names, and the one-key check would not see it (the founder's ruling,
  // 2026-12-07).
  const derived = passkeyOfCose(p.credentialId, p.cose);
  if (!derived.ok || derived.passkey.did !== p.did || derived.passkey.alg !== p.alg) return null;
  // The take must itself be signed in by the passkey it registers, vouching for the device that signed it, at this address (G4).
  if ((await checkSignInCeremony(body, derived.passkey, body.actor.device, ctx)) !== null) return null;
  return derived.passkey;
}

export async function checkSignInCeremony(body: EntryBody, passkey: RegisteredPasskey, device: string, ctx: EvidenceContext): Promise<string | null> {
  const si = (body.ceremony as { signIn?: Record<string, unknown> } | undefined)?.signIn;
  if (!isObj(si) || !readStatement(si.statement, SIGN_IN_STATEMENT_FORMAT) || !readChallenge(si.challenge, "sign-in") || !isObj(si.assertion)) {
    return "A signature here was made in a sign-in this device does not check (the first form).";
  }
  const st = si.statement;
  const ch = si.challenge;
  if (st.carrier !== device || st.origin !== ctx.origin || ch.origin !== ctx.origin || ch.establishment !== ctx.establishment || !st.parts.includes(await partHashOf(ch.part, ch))) {
    return "A sign-in here does not vouch for the key that signed, on this address.";
  }
  const assertion = await checkAssertion(si.assertion as never, passkey, await passkeyChallengeFor(st), { origin: ctx.origin, rpId: ctx.rpId });
  if (!assertion.ok) return "A passkey signature here does not verify.";
  return null;
}
