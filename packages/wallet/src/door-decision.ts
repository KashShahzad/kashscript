/**
 * A door's decision, kept — the wallet's half of TM-29i (ADR-0044, adopted as recommended on 2026-12-22). A door
 * whose desk decides hands its decision back as a receipt the person keeps (d84(a)). The desk's reply to the answer
 * carries an OpenID4VCI 1.0 credential offer under `decision_offer` (a reply parameter of our own, which OpenID4VP 1.0
 * §8.2 allows), and the wallet redeems it at once, for that door's one copy:
 *
 *   the offer     on the door's own origin, its `response_uri`'s — any other is refused unopened: nothing is fetched,
 *                 nothing is sent there, and no key is made
 *   the metadata  one configuration, an SD-JWT decision (`DECISION_VCT`); every endpoint on that origin
 *   the token     pre-authorized and anonymous: no client id, and no transaction code (the offer came back inside the
 *                 reply to the wallet that answered, never as a code on a screen)
 *   the key       made only now, with a live token, so a refused answer or offer leaves none: one fresh copy key, in
 *                 the chip where there is one, never one the packet showed
 *   the proof     one key proof (`openid4vci-proof+jwt`: the issuer as audience, the desk's nonce), for one copy
 *   the copy      exactly one credential, bound to that key, and read as a decision under the door's own rule (and
 *                 adoption) from the deciding organisation — or refused, and the key removed
 *   kept          that door's alone: assigned to it, and the holder's own log says the door knows this key and this
 *                 copy (it made one for the other), so an export and an import keep it so
 *   or waiting    a person has still to decide: the desk answers `202` with a transaction and an interval (OpenID4VCI
 *                 1.0 §8.3). The wallet seals the issuer, its deferred endpoint, the access token, the transaction, the
 *                 key, the time to ask again and the door's rule in the vault, and `resume` asks the deferred endpoint
 *                 (§9) on the app's schedule, never by push (d91), no sooner than the interval. The copy is kept only if
 *                 bound to the key first proved; a transaction that ends without one removes the key and the entry
 *
 * The person's yes at the door covered keeping this one copy (Q3): the per-place switch is neither read nor set.
 * Nothing of the wallet's own rides beside the answer: the door's post is `vp_token` and `state` alone (Q1, Q2). The
 * wallet never sends one key to two doors, nor to two copies (Q4): a key is made for each copy's one proof, and a key
 * bound to a record, or proved for a waiting decision, is never put in another.
 */

import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { credentialCopySha256, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { decodeJws, didOfJwk, parseSdJwt, signJws } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT, readAdoption, readDecision, readRule, type ReadAdoption, type ReadRule } from "@kashscript/predicate";
import { bytesToHex } from "./crypto/bytes";
import type { JsonResponse, WalletCore } from "./core";
import { WalletError, type WalletErrorCode } from "./errors";
import type { RecordLocal } from "./records";
import { asOffer, holdPending, httpsOrigin, isPlainObject, parseInput, PRE_AUTH, PROOF_TYP, wellKnown, type CredentialOffer, type PendingRecords } from "./receive";
import { counterpartyOf } from "./relationships";
import { PREFIX } from "./vault";

/** The reply parameter a door's offer rides in. Ours, as OpenID4VP 1.0 §8.2 allows; a wallet that does not know it ignores it. */
export const DECISION_OFFER = "decision_offer";

/** What a door's reply handed back, and what became of it. */
export type DoorDecision =
  /** The reply carried no offer: every door but one whose desk hands its decision back. */
  | { readonly status: "none" }
  | { readonly status: "stored"; readonly slots: readonly string[] }
  /** From a desk no pinned list names: kept only on the holder's choice (`receive.keep`), or discarded with its key. */
  | { readonly status: "needs-keep-choice"; readonly pending: PendingRecords }
  /** A person has still to decide: `receive.resume()` collects the copy, no sooner than `notBeforeUnix`. */
  | { readonly status: "waiting"; readonly counterparty: string; readonly notBeforeUnix: number }
  /**
   * The answer arrived; the copy did not, and nothing of it was kept — no record, no key. `code` and `detail` say why
   * (an offer from another origin, a copy bound to another key, a desk that refused the proof).
   */
  | { readonly status: "refused"; readonly counterparty: string; readonly code: WalletErrorCode; readonly detail: string | null };

/** What `receive.resume()` found for each waiting decision. */
export type ResumeResult =
  | { readonly status: "stored"; readonly counterparty: string; readonly slots: readonly string[] }
  | { readonly status: "needs-keep-choice"; readonly counterparty: string; readonly pending: PendingRecords }
  /** Not yet: asked no sooner than `notBeforeUnix` (unchanged when it was not due, or the desk could not be reached). */
  | { readonly status: "waiting"; readonly counterparty: string; readonly notBeforeUnix: number }
  /** The desk will not issue it (the transaction is unknown to it, or lapsed): its key and its entry are gone. */
  | { readonly status: "ended"; readonly counterparty: string }
  /** A copy came that is not this decision's on this key: refused, and its key and its entry are gone. */
  | { readonly status: "refused"; readonly counterparty: string; readonly code: WalletErrorCode; readonly detail: string | null };

/** The door a copy is that of: the deciding organisation, and the rule (and adoption) it decided under. */
export interface DecidingDoor {
  /** The deciding organisation (the request's `client_id`): the copy's one verifier. */
  readonly door: string;
  readonly rule: ReadRule;
  readonly adoption: ReadAdoption | null;
}

/** The door the answer went to. */
export interface AskingDoor extends DecidingDoor {
  readonly responseUri: string;
}

/** A waiting decision, sealed in the vault under `PREFIX.waiting`. Never exported, never sent but to its own desk. */
interface WaitingDecision {
  readonly counterparty: string;
  readonly deferredEndpoint: string;
  readonly accessToken: string;
  readonly transactionId: string;
  /** The key proved for this copy, and the only one it may come bound to. */
  readonly keyId: string;
  readonly intervalSec: number;
  readonly notBeforeUnix: number;
  readonly door: string;
  /** The rule and adoption as signed, read again when the copy comes, so it is bound as at the door. */
  readonly rule: DsseEnvelope;
  readonly adoption: DsseEnvelope | null;
}

/** Redeem a door's reply for its decision copy. Never throws for the copy: the answer has already arrived. */
export async function redeemDoorDecision(core: WalletCore, reply: unknown, at: AskingDoor): Promise<DoorDecision> {
  const input = isPlainObject(reply) ? reply[DECISION_OFFER] : undefined;
  if (input === undefined || input === null) return { status: "none" };
  const origin = new URL(at.responseUri).origin;
  const made: string[] = [];
  try {
    return await redeem(core, await doorOffer(core, input, origin), origin, at, made);
  } catch (e) {
    for (const k of made) await dropKey(core, k);
    if (e instanceof WalletError) return { status: "refused", counterparty: origin, code: e.code, detail: e.detail };
    return { status: "refused", counterparty: origin, code: "RECORD_REFUSED", detail: e instanceof Error ? e.message : String(e) };
  }
}

/** The offer, read — and only from the door's own origin. Sends nothing, unless it is a link on that origin. */
async function doorOffer(core: WalletCore, input: unknown, origin: string): Promise<CredentialOffer> {
  if (typeof input !== "string" && !isPlainObject(input)) throw new WalletError("OFFER_INVALID", "the door's decision offer is not an offer");
  const parsed = parseInput(input);
  if (parsed.offer !== null) {
    if (counterpartyOf(parsed.offer.credential_issuer) !== origin) throw new WalletError("OFFER_ORIGIN", `the decision offer's issuer is not on the door's own origin, ${origin}`);
    return parsed.offer;
  }
  // By reference: fetched only from the door's own origin, carrying nothing of the wallet's.
  const uri = parsed.offerUri as string;
  if (counterpartyOf(uri) !== origin) throw new WalletError("OFFER_ORIGIN", `the decision offer's link is not on the door's own origin, ${origin}`);
  const res = await core.getJson(uri);
  if (res.status !== 200) throw new WalletError("OFFER_INVALID", `the offer link answered ${res.status}`);
  const offer = asOffer(res.json);
  if (counterpartyOf(offer.credential_issuer) !== origin) throw new WalletError("OFFER_ORIGIN", `the decision offer's issuer is not on the door's own origin, ${origin}`);
  return offer;
}

async function redeem(core: WalletCore, offer: CredentialOffer, origin: string, at: AskingDoor, made: string[]): Promise<DoorDecision> {
  const grant = offer.grants[PRE_AUTH];
  if (!isPlainObject(grant) || typeof grant["pre-authorized_code"] !== "string") throw new WalletError("OFFER_INVALID", "a door's decision comes by a pre-authorized offer");
  if (grant.tx_code !== undefined) throw new WalletError("OFFER_INVALID", "a door's decision offer asks for no code: it came back to the wallet that answered");
  if (offer.credential_configuration_ids.length !== 1) throw new WalletError("OFFER_INVALID", "a door's decision offer is for its one copy");
  const issuer = offer.credential_issuer;
  const sameOrigin = (url: unknown): string => {
    if (httpsOrigin(url) !== origin) throw new WalletError("OFFER_ORIGIN", `endpoint ${String(url)} is not on ${origin}`);
    return url as string;
  };

  const md = await core.getJson(wellKnown(issuer, "openid-credential-issuer"));
  if (md.status !== 200 || !isPlainObject(md.json)) throw new WalletError("ISSUER_REFUSED", `issuer metadata answered ${md.status}`);
  const meta = md.json;
  if (meta.credential_issuer !== issuer) throw new WalletError("OFFER_ORIGIN", "the issuer metadata names another issuer than the one asked");
  const configId = offer.credential_configuration_ids[0]!;
  const config = isPlainObject(meta.credential_configurations_supported) ? meta.credential_configurations_supported[configId] : undefined;
  if (!isPlainObject(config) || config.format !== "dc+sd-jwt" || config.vct !== DECISION_VCT) throw new WalletError("OFFER_INVALID", "a door's offer is for its decision, and nothing else");
  const credentialEndpoint = sameOrigin(meta.credential_endpoint);
  const nonceEndpoint = sameOrigin(meta.nonce_endpoint);
  const listed = Array.isArray(meta.authorization_servers) ? meta.authorization_servers.filter((s): s is string => typeof s === "string") : [];
  const authServer = listed[0] ?? issuer;
  const as = await core.getJson(wellKnown(sameOrigin(authServer), "oauth-authorization-server"));
  if (as.status !== 200 || !isPlainObject(as.json)) throw new WalletError("ISSUER_REFUSED", `authorization server metadata answered ${as.status}`);
  if (as.json.issuer !== authServer) throw new WalletError("OFFER_ORIGIN", "the authorization server's metadata names another issuer than the one asked (RFC 8414 §3.3)");
  // Anonymous pre-authorized access, as the holder contract requires: no client id is ever sent.
  if (as.json["pre-authorized_grant_anonymous_access_supported"] !== true) throw new WalletError("ISSUER_REFUSED", "the issuer would need a client id");
  const tokenEndpoint = sameOrigin(as.json.token_endpoint);

  const token = await core.postForm(tokenEndpoint, { grant_type: PRE_AUTH, "pre-authorized_code": grant["pre-authorized_code"] });
  const accessToken = isPlainObject(token.json) ? token.json.access_token : undefined;
  if (token.status !== 200 || typeof accessToken !== "string") throw new WalletError("ISSUER_REFUSED", `token endpoint answered ${token.status}`);

  // Only now, with a live token, is the key made — so a refused answer or offer leaves nothing behind.
  const key = await core.keys.create("copy");
  made.push(key.keyId);
  const nonceRes = await core.send({ url: nonceEndpoint, method: "POST", headers: {}, body: null }, []);
  const cNonce = isPlainObject(nonceRes.json) ? nonceRes.json.c_nonce : undefined;
  if (nonceRes.status !== 200 || typeof cNonce !== "string") throw new WalletError("ISSUER_REFUSED", `nonce endpoint answered ${nonceRes.status}`);
  const proof = await core.keys.withSigner(key.keyId, (s) => signJws({ typ: PROOF_TYP, kid: s.did }, { aud: issuer, iat: core.now(), nonce: cNonce }, s));
  const res = await core.postJson(credentialEndpoint, { credential_configuration_id: configId, proofs: { jwt: [proof] } }, await core.allowed([key.keyId]), { authorization: `Bearer ${accessToken}` });
  if (res.status === 202) return wait(core, res, { origin, deferred: meta.deferred_credential_endpoint, sameOrigin, accessToken, keyId: key.keyId, at });
  if (res.status !== 200 || !isPlainObject(res.json)) throw new WalletError("ISSUER_REFUSED", `credential endpoint answered ${res.status}`);
  return keepDecision(core, oneCopy(res.json, key.keyId), key.keyId, origin, at, retentionOf(res.json));
}

const retentionOf = (body: Readonly<Record<string, unknown>>): number | null => (typeof body.kash_retention_until === "number" ? body.kash_retention_until : null);

/** A positive number of seconds, rounded up — or null. */
const intervalOf = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.ceil(v) : null);

/** A person has still to decide (OpenID4VCI 1.0 §8.3): seal what collects the copy later, and keep the key proved for it. */
async function wait(
  core: WalletCore,
  res: JsonResponse,
  w: { readonly origin: string; readonly deferred: unknown; readonly sameOrigin: (url: unknown) => string; readonly accessToken: string; readonly keyId: string; readonly at: AskingDoor },
): Promise<DoorDecision> {
  if (w.deferred === undefined) throw new WalletError("ISSUER_REFUSED", "the desk deferred its decision, and names no deferred endpoint to collect it from");
  const deferredEndpoint = w.sameOrigin(w.deferred);
  const transactionId = isPlainObject(res.json) ? res.json.transaction_id : undefined;
  const interval = intervalOf(isPlainObject(res.json) ? res.json.interval : undefined);
  if (typeof transactionId !== "string" || transactionId.length === 0 || interval === null) {
    throw new WalletError("ISSUER_REFUSED", "a deferred answer names its transaction and its interval (OpenID4VCI 1.0 §8.3)");
  }
  const entry: WaitingDecision = {
    counterparty: w.origin,
    deferredEndpoint,
    accessToken: w.accessToken,
    transactionId,
    keyId: w.keyId,
    intervalSec: interval,
    notBeforeUnix: core.now() + interval,
    door: w.at.door,
    rule: w.at.rule.envelope,
    adoption: w.at.adoption?.envelope ?? null,
  };
  await core.vault.put(PREFIX.waiting + (await core.vault.newSlot()), entry);
  return { status: "waiting", counterparty: w.origin, notBeforeUnix: entry.notBeforeUnix };
}

/**
 * The decisions still waiting. An entry whose key a held copy is bound to is not one: its copy was kept, and the app
 * stopped before the wait was cleared (the next resume clears it, asking nothing).
 */
async function stillWaiting(core: WalletCore): Promise<readonly WaitingDecision[]> {
  const held = await heldCopies(core);
  return (await core.vault.all<WaitingDecision>(PREFIX.waiting)).map((e) => e.value).filter((w) => !held.has(w.keyId));
}

/** How many doors' decisions are waiting — counted by an export, which never carries them. */
export async function waitingCount(core: WalletCore): Promise<number> {
  return (await stillWaiting(core)).length;
}

/** The keys proved for waiting decisions: bound to no record, and of use only with their transaction. */
export async function waitingKeys(core: WalletCore): Promise<ReadonlySet<string>> {
  return new Set((await stillWaiting(core)).map((w) => w.keyId));
}

/** Statuses below 500 that end no transaction: a request timeout, too early, too many requests. */
const NOT_AN_END: ReadonlySet<number> = new Set([408, 425, 429]);

/** The held copy each key is bound to, by its slot. A key binds one copy (Q4), and is never removed under it. */
async function heldCopies(core: WalletCore): Promise<ReadonlyMap<string, string>> {
  const out = new Map<string, string>();
  for (const e of await core.records.list()) if (e.local.boundKey !== null) out.set(e.local.boundKey, e.slot);
  return out;
}

/** Remove a key made for a copy that did not come — never one a held copy is bound to. */
async function dropKey(core: WalletCore, keyId: string): Promise<void> {
  if (!(await heldCopies(core)).has(keyId)) await core.keys.remove(keyId);
}

/** A resume in progress, per wallet: a second call while one runs joins it, so no transaction is asked twice at once. */
const resuming = new WeakMap<WalletCore, Promise<readonly ResumeResult[]>>();

/** `receive.resume()`: ask each due waiting decision's desk once, and keep, end or refuse what comes. */
export function resumeWaiting(core: WalletCore): Promise<readonly ResumeResult[]> {
  const running = resuming.get(core);
  if (running !== undefined) return running;
  const run = resumeOnce(core).finally(() => resuming.delete(core));
  resuming.set(core, run);
  return run;
}

async function resumeOnce(core: WalletCore): Promise<readonly ResumeResult[]> {
  const out: ResumeResult[] = [];
  const held = await heldCopies(core);
  for (const { name, value: w } of await core.vault.all<WaitingDecision>(PREFIX.waiting)) {
    const keptBefore = held.get(w.keyId);
    if (keptBefore !== undefined) {
      // Its copy was kept, and the app stopped before the wait was cleared: it is cleared now, and the desk is not asked again.
      await core.vault.remove(name);
      out.push({ status: "stored", counterparty: w.counterparty, slots: [keptBefore] });
      continue;
    }
    const now = core.now();
    if (now < w.notBeforeUnix) {
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix });
      continue;
    }
    let res: JsonResponse;
    try {
      // The transaction and its access token, and nothing of the wallet's (OpenID4VCI 1.0 §9.1).
      res = await core.postJson(w.deferredEndpoint, { transaction_id: w.transactionId }, [], { authorization: `Bearer ${w.accessToken}` });
    } catch (e) {
      // Offline, or the desk could not be reached: it waits, unchanged.
      if (!(e instanceof WalletError)) throw e;
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix });
      continue;
    }
    if (res.status === 202) {
      const interval = intervalOf(isPlainObject(res.json) ? res.json.interval : undefined) ?? w.intervalSec;
      const next: WaitingDecision = { ...w, intervalSec: interval, notBeforeUnix: now + interval };
      await core.vault.put(name, next);
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: next.notBeforeUnix });
      continue;
    }
    if (res.status >= 500 || NOT_AN_END.has(res.status)) {
      // Down, busy, slow or asked too early: the transaction has not ended (§9.3), so it waits, unchanged.
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix });
      continue;
    }
    if (res.status !== 200) {
      // The desk will not issue it: unknown to it, or lapsed (§9.3). The key served nothing else; it goes.
      await dropKey(core, w.keyId);
      await core.vault.remove(name);
      out.push({ status: "ended", counterparty: w.counterparty });
      continue;
    }
    let kept: Awaited<ReturnType<typeof keepDecision>>;
    try {
      const rule = await readRule(w.rule);
      const adoption = w.adoption === null ? null : await readAdoption(w.adoption, rule);
      const body = isPlainObject(res.json) ? res.json : {};
      kept = await keepDecision(core, oneCopy(body, w.keyId), w.keyId, w.counterparty, { door: w.door, rule, adoption }, retentionOf(body));
    } catch (e) {
      await dropKey(core, w.keyId);
      await core.vault.remove(name);
      out.push({ status: "refused", counterparty: w.counterparty, code: e instanceof WalletError ? e.code : "RECORD_REFUSED", detail: e instanceof WalletError ? e.detail : e instanceof Error ? e.message : String(e) });
      continue;
    }
    // Kept. If clearing the wait fails, the next resume finds the copy held on its key and clears it then, asking nothing.
    await core.vault.remove(name).catch(() => undefined);
    if (kept.status === "stored") out.push({ status: "stored", counterparty: w.counterparty, slots: kept.slots });
    else out.push({ status: "needs-keep-choice", counterparty: w.counterparty, pending: kept.pending });
  }
  return out;
}

/** Exactly one credential, bound to the key proved for it: one key, one copy (OpenID4VCI 1.0 §8.3, and Q4). */
function oneCopy(body: Readonly<Record<string, unknown>>, keyId: string): string {
  const list = Array.isArray(body.credentials) ? body.credentials : null;
  if (list === null) throw new WalletError("ISSUER_REFUSED", "the answer carries no credentials");
  if (list.length !== 1) throw new WalletError("RECORD_REFUSED", `one key binds one copy, and ${list.length} came for it`);
  const value = isPlainObject(list[0]) ? list[0].credential : undefined;
  if (typeof value !== "string") throw new WalletError("RECORD_REFUSED", "an SD-JWT credential is a string");
  const parsed = parseSdJwt(value);
  const claims = parsed === null ? null : (decodeJws(parsed.issuerJwt)?.payload ?? null);
  const cnf = claims !== null && isPlainObject(claims.cnf) ? claims.cnf : null;
  if (cnf === null || didOfJwk(cnf.jwk) !== keyId) throw new WalletError("RECORD_REFUSED", "the copy is not bound to the key proved for it");
  return value;
}

/**
 * Keep the copy as that door's: read first as a decision under the door's own rule, from the deciding organisation,
 * bound to this key — then held, assigned to the door, and logged.
 */
async function keepDecision(
  core: WalletCore,
  value: string,
  keyId: string,
  counterparty: string,
  at: DecidingDoor,
  declared: number | null,
): Promise<{ readonly status: "stored"; readonly slots: readonly string[] } | { readonly status: "needs-keep-choice"; readonly pending: PendingRecords }> {
  const read = await readDecision(value, { nowSec: core.now(), resolveKey: await core.trust.resolver(), rule: at.rule, ...(at.adoption !== null ? { adoption: at.adoption } : {}) });
  if (read === null) throw new WalletError("RECORD_REFUSED", "what came back is not a decision");
  if (!read.ok || read.holder !== keyId) throw new WalletError("RECORD_REFUSED", `not this door's decision on this key: ${read.notes.join("; ")}`);
  const built = await core.records.build({ kind: "sd-jwt", value }, { relationship: keyId, declaredRetention: declared, keepUnlisted: false });
  if (built.status === "refused") throw new WalletError("RECORD_REFUSED", built.reasons.join(", "));
  const local: RecordLocal = { counterparty, boundKey: keyId, copyGroup: bytesToHex(await core.random(8)), assignedVerifier: at.door };
  // The door made this copy, for the key proved to it: the holder's own log says the door knows both.
  const log: PresentationLogEntry = {
    kind: "presentation",
    atUnix: core.now(),
    verifier: at.door,
    relationship: keyId,
    ask: { key: at.rule.body.id, version: at.rule.body.version, sha256: at.rule.hash },
    credentials: [{ vct: DECISION_VCT, copySha256: await credentialCopySha256(value) }],
    disclosed: [],
    attachedRecordIds: [],
    linkedByHolder: false,
  };
  const needsKeep = built.status === "needs-keep-choice";
  const pending: PendingRecords = { counterparty, unlistedIssuers: needsKeep ? [built.issuer] : [], items: [{ record: built.record, local, needsKeep }], copyKeys: [keyId], log: [log] };
  if (needsKeep) return { status: "needs-keep-choice", pending };
  return { status: "stored", slots: await holdPending(core, pending) };
}
