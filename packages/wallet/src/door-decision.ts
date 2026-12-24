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
 *   the entry     written first, once the token is live: a sealed entry under `PREFIX.waiting` naming the slot the key
 *                 will be made in, and when the wallet began (TM-29w, ADR-0047 §2). It carries the copy to its end —
 *                 asking, then kept, or a keep choice, or a wait — and whatever stops the app, the key can be cleared
 *                 later by that name alone. Never a sweep: only a key an entry names is ever cleared
 *   the key       made only now, in that slot, so a refused answer or offer leaves none: one fresh copy key, in the
 *                 chip where there is one, never one the packet showed
 *   the proof     one key proof (`openid4vci-proof+jwt`: the issuer as audience, the desk's nonce), for one copy, its
 *                 key named by its public `jwk` in the header (OpenID4VCI 1.0 F.1), never by a `did:kash` `kid` a
 *                 stranger's issuer cannot resolve (TM-29w, ADR-0047 §6)
 *   the copy      exactly one credential, bound to that key, and read as a decision under the door's own rule (and
 *                 adoption) from the deciding organisation — or refused, and the key removed
 *   kept          that door's alone: assigned to it, and the holder's own log says the door knows this key and this
 *                 copy (it made one for the other), so an export and an import keep it so
 *   or waiting    a person has still to decide: the desk answers `202` with a transaction and an interval (OpenID4VCI
 *                 1.0 §8.3). The wallet seals the issuer, its deferred endpoint, the access token, the transaction, the
 *                 key, the time to ask again and the door's rule in the vault, and `resume` asks the deferred endpoint
 *                 (§9) on the app's schedule, never by push (d91), no sooner than the interval. The copy is kept only if
 *                 bound to the key first proved; a transaction that ends without one removes the key and the entry
 *   or busy       the credential endpoint, or the nonce endpoint before it (TM-29y, ADR-0049 §6), answered 408, 429 or
 *                 5xx: the desk is down, busy or slow, and bound nothing (RFC 9110 §15.5.9, §15.6; RFC 6585 §4). The
 *                 entry becomes a credential request — the token, the endpoints and the key kept — and `resume` asks
 *                 again, no sooner than `REQUEST_RETRY_SEC`, with a fresh nonce and a fresh proof by the same key
 *                 (OpenID4VCI 1.0 §7.1, §8.3.1.2). A connection lost at the yes is still a refusal: it says nothing of
 *                 what the desk did (TM-29w, ADR-0047 §5)
 *   lost          an entry an earlier run of the app left (its answer, or its keep choice, went with the app's memory)
 *                 is cleared, its key with it, at the next `resume`; one live in this run is left alone (ADR-0047 §4)
 *
 * The person's yes at the door covered keeping this one copy (Q3): the per-place switch is neither read nor set.
 * Nothing of the wallet's own rides beside the answer: the door's post is `vp_token` and `state` alone (Q1, Q2). The
 * wallet never sends one key to two doors, nor to two copies (Q4): a key is made for each copy's one proof, and a key
 * bound to a record, or proved for a waiting decision, is never put in another.
 */

import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { credentialCopySha256, type PresentationLogEntry } from "@kashscript/attest/exchange";
import { decodeJws, didOfJwk, jwkOf, parseSdJwt, signJws } from "@kashscript/attest/sd-jwt";
import { signerKey } from "@kashscript/attest/signing";
import { DECISION_VCT, readAdoption, readDecision, readRule, type ReadAdoption, type ReadRule } from "@kashscript/predicate";
import { forgetEntry, handOut } from "./choices";
import { fill, type Copy } from "./copy";
import { bytesToHex } from "./crypto/bytes";
import type { JsonResponse, WalletCore } from "./core";
import { WalletError, type WalletErrorCode } from "./errors";
import { clearLeftHandoffs } from "./handoff";
import type { RecordLocal } from "./records";
import { asOffer, holdPending, httpsOrigin, isPlainObject, parseInput, PRE_AUTH, PROOF_TYP, wellKnown, type CredentialOffer, type PendingRecords } from "./receive";
import { counterpartyOf } from "./relationships";
import { said } from "./said";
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

/**
 * Why a door's copy will not come (TM-29w, ADR-0047). `no-answer`: the desk did not send it within `WAIT_LIMIT_SEC` of
 * the yes, and the wallet stopped waiting. `desk-ended`: the desk will not issue it (the transaction is unknown to it,
 * or lapsed, or the request was refused). `not-arrived`: the app closed while it was being collected, and its answer
 * went with the app's memory. `not-chosen`: the choice whether to keep a copy from a desk the person's list does not
 * name ended before they made it (the app closed, or `WAIT_LIMIT_SEC` passed).
 */
export type EndReason = "no-answer" | "desk-ended" | "not-arrived" | "not-chosen";

/**
 * How long a door's copy is waited for, from the yes: 30 days. **The founder's number of 2026-12-22, not a standard's**
 * (no desk has yet shown how long a person's decision takes): a change is this one edit. The end is found only when the
 * wallet next reads the entry (`resume`, which an app calls when it opens), never by a schedule, a timer or a notice
 * (ADR-0047 §3).
 */
export const WAIT_LIMIT_SEC = 30 * 86_400;

/** What `receive.resume()` found for each waiting decision. */
export type ResumeResult =
  | { readonly status: "stored"; readonly counterparty: string; readonly slots: readonly string[] }
  | { readonly status: "needs-keep-choice"; readonly counterparty: string; readonly pending: PendingRecords }
  /** Not yet: asked no sooner than `notBeforeUnix` (unchanged when it was not due, or the desk could not be reached). */
  | { readonly status: "waiting"; readonly counterparty: string; readonly notBeforeUnix: number }
  /** The copy will not come, for `reason`: its key and its entry are gone. `words` say so to the person. */
  | { readonly status: "ended"; readonly counterparty: string; readonly reason: EndReason; readonly words: string }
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

/**
 * A door's copy being collected: the entry under `PREFIX.waiting`, version 2 (TM-29w, ADR-0047 §2). Sealed, never
 * exported, never in a backup, never sent but to its own desk. A new entry's name is `PREFIX.waiting` and its key's slot.
 */
interface EntryBase {
  readonly v: 2;
  /** When the wallet began collecting the copy: the entry is written before the key is made. */
  readonly begunAtUnix: number;
  /** The vault slot the copy's key is made in, named before it is made. "" for a version-1 entry whose key is gone. */
  readonly keySlot: string;
  /** The door's origin: every endpoint the copy is collected from is on it. */
  readonly counterparty: string;
  /** The door's full client identifier: the copy's one verifier. */
  readonly door: string;
}

/** The credential request is out, or about to be: written once the token is live, before the key is made. */
interface Asking extends EntryBase {
  readonly kind: "asking";
}

/** The copy came from a desk the person's list does not name: it waits, in the app's hands, for their keep choice. */
interface Choosing extends EntryBase {
  readonly kind: "choice";
}

/** What asks the desk again, and what the copy is read under when it comes, so it is bound as at the door. */
interface Asked extends EntryBase {
  readonly accessToken: string;
  readonly intervalSec: number;
  readonly notBeforeUnix: number;
  readonly rule: DsseEnvelope;
  readonly adoption: DsseEnvelope | null;
}

/**
 * The credential endpoint was down, busy or slow at the yes (408, 429, 5xx): asked again with a fresh nonce and a fresh
 * proof by the same key, under the same token (ADR-0047 §5). Every endpoint here was checked on the door's origin.
 */
interface Request extends Asked {
  readonly kind: "request";
  readonly issuer: string;
  readonly credentialEndpoint: string;
  readonly nonceEndpoint: string;
  readonly configurationId: string;
  /** Where a `202` to an ask again is collected; null when the desk's metadata named none. */
  readonly deferredEndpoint: string | null;
}

/** A person has still to decide: the desk answered `202` (OpenID4VCI 1.0 §8.3), collected at its deferred endpoint (§9). */
interface Transaction extends Asked {
  readonly kind: "transaction";
  readonly deferredEndpoint: string;
  readonly transactionId: string;
}

type Entry = Asking | Choosing | Request | Transaction;

/**
 * How long a busy credential endpoint is left before it is asked again, at the least: this build's number, not the
 * founder's and not a standard's. Longer where the desk's own `Retry-After` says so ({@link retryAt}).
 */
export const REQUEST_RETRY_SEC = 60;

/**
 * When a busy desk is asked again (KS-W1): when its `Retry-After` says (RFC 9110 §10.2.3: seconds, or a date), never
 * sooner than `REQUEST_RETRY_SEC`, which is also the answer when it says nothing readable. And never so late that the
 * wait would end first with nothing asked: one that says so is asked once more just before its 30 days end.
 */
function retryAt(core: WalletCore, begunAtUnix: number, res: JsonResponse): number {
  const now = core.now();
  const text = res.retryAfter?.trim() ?? "";
  const said = /^\d+$/.test(text) ? now + Number(text) : /^[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT$/.test(text) ? Math.ceil(Date.parse(text) / 1000) : Number.NaN;
  const wanted = Number.isNaN(said) ? 0 : said;
  return Math.max(now + REQUEST_RETRY_SEC, Math.min(wanted, begunAtUnix + WAIT_LIMIT_SEC - REQUEST_RETRY_SEC));
}

/** Down, busy or slow, and nothing bound: a request timeout (RFC 9110 §15.5.9), too many requests (RFC 6585 §4), 5xx (§15.6). */
const busy = (status: number): boolean => status === 408 || status === 429 || (status >= 500 && status <= 599);

/** Version 1 (wallet `0.1.0-alpha.12` and `.13`): a transaction naming its key, with no slot and no start. */
interface EntryV1 {
  readonly counterparty: string;
  readonly deferredEndpoint: string;
  readonly accessToken: string;
  readonly transactionId: string;
  readonly keyId: string;
  readonly intervalSec: number;
  readonly notBeforeUnix: number;
  readonly door: string;
  readonly rule: DsseEnvelope;
  readonly adoption: DsseEnvelope | null;
}

/**
 * An entry as stored, read as version 2; null for one this version does not read, which is left as it is. Version 1 is
 * a transaction that began when it is first read (its start was never kept), its key's slot found by the key's name.
 * A version-2 entry whose start is not a number, which no version of this code writes, is read the same way, so its
 * wait still ends (TM-29w's fresh read): `resume` keeps the start it was given.
 */
async function readEntry(core: WalletCore, value: unknown): Promise<Entry | null> {
  if (!isPlainObject(value)) return null;
  if (value.v === 2) {
    const begun = value.begunAtUnix;
    return (typeof begun === "number" && Number.isFinite(begun) ? value : { ...value, begunAtUnix: core.now() }) as unknown as Entry;
  }
  if (value.v !== undefined || typeof value.keyId !== "string" || typeof value.transactionId !== "string") return null;
  const v1 = value as unknown as EntryV1;
  const key = await core.keys.find(v1.keyId);
  return {
    v: 2,
    kind: "transaction",
    begunAtUnix: core.now(),
    keySlot: key?.slot ?? "",
    counterparty: v1.counterparty,
    door: v1.door,
    accessToken: v1.accessToken,
    intervalSec: v1.intervalSec,
    notBeforeUnix: v1.notBeforeUnix,
    rule: v1.rule,
    adoption: v1.adoption,
    deferredEndpoint: v1.deferredEndpoint,
    transactionId: v1.transactionId,
  };
}

/** The key an entry named, once made: null before it was made, or once it was cleared. */
const keyOf = (core: WalletCore, e: Entry) => (e.keySlot === "" ? Promise.resolve(null) : core.keys.atSlot(e.keySlot));

/**
 * What is live in this run of the app, per wallet: the entries whose copy is still being collected by a `send`, and the
 * keep choices handed to the app. A wallet opened again starts with none, which is how an entry an earlier run left is
 * known (ADR-0047 §4).
 */
const live = new WeakMap<WalletCore, Set<string>>();
function liveIn(core: WalletCore): Set<string> {
  let names = live.get(core);
  if (names === undefined) {
    names = new Set();
    live.set(core, names);
  }
  return names;
}

/** The words for an end, filled with the place's name and the number of days a copy is waited for. */
const END_WORDS: Readonly<Record<EndReason, keyof Copy>> = {
  "no-answer": "doorDecisionNoAnswer",
  "desk-ended": "doorDecisionEnded",
  "not-arrived": "doorDecisionNotArrived",
  "not-chosen": "doorDecisionNotChosen",
};
function ended(core: WalletCore, counterparty: string, reason: EndReason): ResumeResult {
  let name = counterparty;
  try {
    name = new URL(counterparty).host;
  } catch {
    /* an origin as stored: shown as it is */
  }
  return { status: "ended", counterparty, reason, words: fill(core.copy[END_WORDS[reason]], { name, days: String(WAIT_LIMIT_SEC / 86_400) }) };
}

/** Past its 30 days (`WAIT_LIMIT_SEC`) from the yes: whatever its kind, the entry ends when it is next read. */
const lapsed = (core: WalletCore, e: Entry): boolean => core.now() - e.begunAtUnix >= WAIT_LIMIT_SEC;

/** Redeem a door's reply for its decision copy. Never throws for the copy: the answer has already arrived. */
export async function redeemDoorDecision(core: WalletCore, reply: unknown, at: AskingDoor): Promise<DoorDecision> {
  const input = isPlainObject(reply) ? reply[DECISION_OFFER] : undefined;
  if (input === undefined || input === null) return { status: "none" };
  const origin = new URL(at.responseUri).origin;
  const named: Named = { name: null, slot: "" };
  try {
    const decided = await redeem(core, await doorOffer(core, input, origin), origin, at, named);
    // A keep choice stays live in this run, in the app's hands; any other end of a send no longer needs to be.
    if (named.name !== null && decided.status !== "needs-keep-choice") liveIn(core).delete(named.name);
    return decided;
  } catch (e) {
    if (named.name !== null) await clear(core, named.name, named.slot);
    if (e instanceof WalletError) return { status: "refused", counterparty: origin, code: e.code, detail: e.detail };
    return { status: "refused", counterparty: origin, code: "RECORD_REFUSED", detail: e instanceof Error ? e.message : String(e) };
  }
}

/** The entry a redemption wrote, once it has: what a refusal clears. */
interface Named {
  name: string | null;
  slot: string;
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

async function redeem(core: WalletCore, offer: CredentialOffer, origin: string, at: AskingDoor, named: Named): Promise<DoorDecision> {
  const grant = offer.grants[PRE_AUTH];
  if (!isPlainObject(grant) || typeof grant["pre-authorized_code"] !== "string") throw new WalletError("OFFER_INVALID", "a door's decision comes by a pre-authorized offer");
  if (grant.tx_code !== undefined) throw new WalletError("OFFER_INVALID", "a door's decision offer asks for no code: it came back to the wallet that answered");
  if (offer.credential_configuration_ids.length !== 1) throw new WalletError("OFFER_INVALID", "a door's decision offer is for its one copy");
  const issuer = offer.credential_issuer;
  const sameOrigin = (url: unknown): string => {
    if (httpsOrigin(url) !== origin) throw new WalletError("OFFER_ORIGIN", `endpoint ${said(url)} is not on ${origin}`);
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

  // Only now, with a live token: first the entry naming the slot the key will be made in, then the key, made in it —
  // so a refused answer or offer leaves nothing behind, and whatever stops the app, the key can be cleared later by
  // that name alone (TM-29w, ADR-0047 §4). The entry is live in this run from before it is written, so a resume that
  // lands while it is written never reads it as an earlier run's (TM-29y's fresh read). A write that fails is cleared
  // by the refusal below, the entry removed before it is unmarked.
  const slot = await core.vault.newSlot();
  const name = PREFIX.waiting + slot;
  named.name = name;
  named.slot = slot;
  const base = { v: 2, begunAtUnix: core.now(), keySlot: slot, counterparty: origin, door: at.door } as const;
  liveIn(core).add(name);
  await core.vault.put(name, { ...base, kind: "asking" } satisfies Asking);
  const key = await core.keys.create("copy", { slot });
  const asked = { ...base, accessToken, rule: at.rule.envelope, adoption: at.adoption?.envelope ?? null };
  // Collected later, if at all, from the deferred endpoint: on the door's origin too.
  const deferred = (): string | null => (meta.deferred_credential_endpoint === undefined ? null : sameOrigin(meta.deferred_credential_endpoint));
  // An answer that comes after its wait ended (30 days out, ADR-0047 §3) finds its entry and its key gone: nothing of
  // it is kept, and nothing is written again under that name.
  const stillWaited = async (): Promise<void> => {
    if ((await core.vault.get(name)) === null) throw new WalletError("RECORD_REFUSED", "the wait ended before the desk's answer came, and its key is gone");
  };
  // Down, busy or slow: nothing was bound, and the copy is asked for again later (ADR-0047 §5), the token, the endpoints
  // and the key kept, with the same 30 days from the yes.
  const later = async (res: JsonResponse): Promise<DoorDecision> => {
    const entry: Request = {
      ...asked,
      kind: "request",
      intervalSec: REQUEST_RETRY_SEC,
      notBeforeUnix: retryAt(core, base.begunAtUnix, res),
      issuer,
      credentialEndpoint,
      nonceEndpoint,
      configurationId: configId,
      deferredEndpoint: deferred(),
    };
    await core.vault.put(name, entry);
    return { status: "waiting", counterparty: origin, notBeforeUnix: entry.notBeforeUnix };
  };
  const nonceRes = await core.send({ url: nonceEndpoint, method: "POST", headers: {}, body: null }, []);
  // The nonce endpoint down, busy or slow at the yes is a wait too (TM-29y, ADR-0049 §6), as at an ask again: the key
  // was made and proved to no one, since the nonce request carries nothing of the wallet's (OpenID4VCI 1.0 §7.1).
  if (busy(nonceRes.status)) {
    await stillWaited();
    return later(nonceRes);
  }
  const cNonce = isPlainObject(nonceRes.json) ? nonceRes.json.c_nonce : undefined;
  if (nonceRes.status !== 200 || typeof cNonce !== "string") throw new WalletError("ISSUER_REFUSED", `nonce endpoint answered ${nonceRes.status}`);
  const res = await askCopy(core, { issuer, credentialEndpoint, configurationId: configId, accessToken }, key.keyId, cNonce);
  await stillWaited();
  if (res.status === 202) return wait(core, res, name, asked, deferred());
  if (busy(res.status)) return later(res);
  if (res.status !== 200 || !isPlainObject(res.json)) throw new WalletError("ISSUER_REFUSED", `credential endpoint answered ${res.status}`);
  const kept = await keepDecision(core, oneCopy(res.json, key.keyId), key.keyId, origin, at, retentionOf(res.json));
  if (kept.status === "stored") {
    // Kept: its entry goes. If clearing it fails, the next resume finds the copy held on its key and clears it then.
    await core.vault.remove(name).catch(() => undefined);
    return kept;
  }
  // From a desk the person's list does not name: the keep choice is theirs, in the app's hands. The entry stays, as a
  // choice, until `receive.keep` or `receive.discard` settles it — or the app closes first (ADR-0047 §4). The wallet
  // keeps its own text of the pending it hands out, and settles only that (TM-29x, ADR-0048 §4).
  await core.vault.put(name, { ...base, kind: "choice" } satisfies Choosing);
  handOut(core, kept.pending, name);
  return kept;
}

const retentionOf = (body: Readonly<Record<string, unknown>>): number | null => (typeof body.kash_retention_until === "number" ? body.kash_retention_until : null);

/** A positive number of seconds, rounded up — or null. */
const intervalOf = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.ceil(v) : null);

/**
 * One credential request for the door's one copy: a key proof by `keyId` (`openid4vci-proof+jwt`, the issuer as
 * audience, the desk's nonce, the key named by its public `jwk` — OpenID4VCI 1.0 F.1), under the access token, and
 * nothing else. The key's own encodings are let through the guard for this request alone.
 */
async function askCopy(
  core: WalletCore,
  to: { readonly issuer: string; readonly credentialEndpoint: string; readonly configurationId: string; readonly accessToken: string },
  keyId: string,
  cNonce: string,
): Promise<JsonResponse> {
  const proof = await core.keys.withSigner(keyId, (s) => signJws({ typ: PROOF_TYP, jwk: jwkOf(signerKey(s)) }, { aud: to.issuer, iat: core.now(), nonce: cNonce }, s));
  return core.postJson(to.credentialEndpoint, { credential_configuration_id: to.configurationId, proofs: { jwt: [proof] } }, await core.allowed([keyId]), { authorization: `Bearer ${to.accessToken}` });
}

/**
 * A person has still to decide (OpenID4VCI 1.0 §8.3): the entry becomes a transaction — what collects the copy later,
 * keeping when the wallet began — and the key proved for it stays.
 */
async function wait(
  core: WalletCore,
  res: JsonResponse,
  name: string,
  asked: Omit<Asked, "intervalSec" | "notBeforeUnix">,
  deferredEndpoint: string | null,
): Promise<{ readonly status: "waiting"; readonly counterparty: string; readonly notBeforeUnix: number }> {
  if (deferredEndpoint === null) throw new WalletError("ISSUER_REFUSED", "the desk deferred its decision, and names no deferred endpoint to collect it from");
  const transactionId = isPlainObject(res.json) ? res.json.transaction_id : undefined;
  const interval = intervalOf(isPlainObject(res.json) ? res.json.interval : undefined);
  if (typeof transactionId !== "string" || transactionId.length === 0 || interval === null) {
    throw new WalletError("ISSUER_REFUSED", "a deferred answer names its transaction and its interval (OpenID4VCI 1.0 §8.3)");
  }
  const entry: Transaction = {
    v: 2,
    kind: "transaction",
    begunAtUnix: asked.begunAtUnix,
    keySlot: asked.keySlot,
    counterparty: asked.counterparty,
    door: asked.door,
    deferredEndpoint,
    accessToken: asked.accessToken,
    transactionId,
    intervalSec: interval,
    notBeforeUnix: core.now() + interval,
    rule: asked.rule,
    adoption: asked.adoption,
  };
  await core.vault.put(name, entry);
  return { status: "waiting", counterparty: asked.counterparty, notBeforeUnix: entry.notBeforeUnix };
}

/** Every entry as version 2, with the key it named (null before the key was made, or once it was cleared). */
async function entries(core: WalletCore): Promise<readonly { readonly name: string; readonly stored: unknown; readonly entry: Entry; readonly keyId: string | null }[]> {
  const out: { name: string; stored: unknown; entry: Entry; keyId: string | null }[] = [];
  for (const { name, value } of await core.vault.all<unknown>(PREFIX.waiting)) {
    const entry = await readEntry(core, value);
    if (entry === null) continue;
    out.push({ name, stored: value, entry, keyId: (await keyOf(core, entry))?.keyId ?? null });
  }
  return out;
}

/**
 * An entry still waiting on its desk: a transaction, or a credential request, within its 30 days, whose key no held
 * copy is bound to (a kept copy's entry is not one; a lapsed one ends when it is next read).
 */
const isWait = (core: WalletCore, e: Entry, keyId: string | null, held: ReadonlyMap<string, string>): boolean =>
  (e.kind === "transaction" || e.kind === "request") && !lapsed(core, e) && !(keyId !== null && held.has(keyId));

/** How many doors' decisions are waiting — counted by an export, which never carries them. */
export async function waitingCount(core: WalletCore): Promise<number> {
  const held = await heldCopies(core);
  return (await entries(core)).filter((x) => isWait(core, x.entry, x.keyId, held)).length;
}

/**
 * The keys every entry names and no held copy is bound to — a request out, a wait, an open keep choice: bound to no
 * record, they are in no backup (ADR-0047 §2).
 */
export async function waitingKeys(core: WalletCore): Promise<ReadonlySet<string>> {
  const held = await heldCopies(core);
  return new Set((await entries(core)).flatMap((x) => (x.keyId !== null && !held.has(x.keyId) ? [x.keyId] : [])));
}

/**
 * The person made the keep choice on these keys (`receive.keep` or `receive.discard`): its entry goes, and on a discard
 * its key with it. Only an entry of kind `choice` whose key is one of these is touched.
 */
export async function settleChoice(core: WalletCore, copyKeys: readonly string[], kept: boolean): Promise<void> {
  const keys = new Set(copyKeys);
  for (const x of await entries(core)) {
    if (x.entry.kind !== "choice" || x.keyId === null || !keys.has(x.keyId)) continue;
    if (kept) {
      await core.vault.remove(x.name);
      liveIn(core).delete(x.name);
    } else {
      await clear(core, x.name, x.entry.keySlot);
    }
  }
}

/** Statuses below 500 that end no transaction: a request timeout, too early, too many requests. */
const NOT_AN_END: ReadonlySet<number> = new Set([408, 425, 429]);

/** The held copy each key is bound to, by its slot. A key binds one copy (Q4), and is never removed under it. */
async function heldCopies(core: WalletCore): Promise<ReadonlyMap<string, string>> {
  const out = new Map<string, string>();
  for (const e of await core.records.list()) if (e.local.boundKey !== null) out.set(e.local.boundKey, e.slot);
  return out;
}

/** Clear a key made for a copy that did not come, by the slot its entry named — never one a held copy is bound to. */
async function dropSlot(core: WalletCore, slot: string): Promise<void> {
  if (slot === "") return;
  const key = await core.keys.atSlot(slot);
  if (key !== null && (await heldCopies(core)).has(key.keyId)) return;
  await core.keys.removeSlot(slot);
}

/**
 * End an entry: its key first, then the entry, so a stop between the two leaves an entry that names nothing (the next
 * resume clears it), never a key nothing names.
 */
async function clear(core: WalletCore, name: string, slot: string): Promise<void> {
  await dropSlot(core, slot);
  await core.vault.remove(name);
  liveIn(core).delete(name);
  // A keep choice that ended is no longer open: `keep` and `discard` refuse it (TM-29x, ADR-0048 §4).
  forgetEntry(core, name);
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
  // A handoff an earlier run left, stopped before its records were held or with its keep choice open: its keys go, by
  // the slots its entry named, then the entry. Nothing is reported for it (TM-29y, ADR-0049 §5 B).
  await clearLeftHandoffs(core);
  const out: ResumeResult[] = [];
  const held = await heldCopies(core);
  // A record that does not open may be the copy an entry's key is bound to (KS-W1). While there is one, no entry an
  // earlier run left is ended and no key cleared: the entry stays, and is ended once the person removes that record.
  const unsure = (await core.records.unreadable()).length > 0;
  const liveNow = liveIn(core);
  for (const { name, stored, entry: w, keyId } of await entries(core)) {
    // A version-1 entry, or one whose start was not a number, is kept from now on as version 2 with a start, so the
    // time it was first read stays its start.
    if (!isPlainObject(stored) || stored.v !== 2 || stored.begunAtUnix !== w.begunAtUnix) await core.vault.put(name, w);
    const keptBefore = keyId === null ? undefined : held.get(keyId);
    if (keptBefore !== undefined) {
      // Its copy was kept, and the app stopped before the wait was cleared: it is cleared now, and the desk is not asked again.
      await core.vault.remove(name);
      liveNow.delete(name);
      out.push({ status: "stored", counterparty: w.counterparty, slots: [keptBefore] });
      continue;
    }
    if (unsure && keyId !== null && (lapsed(core, w) || ((w.kind === "asking" || w.kind === "choice") && !liveNow.has(name)))) continue;
    if ((w.kind === "asking" || w.kind === "choice") && !liveNow.has(name)) {
      // Left by an earlier run: the answer, or the choice, went with the app's memory. The key goes with its entry.
      await clear(core, name, w.keySlot);
      out.push(ended(core, w.counterparty, w.kind === "asking" ? "not-arrived" : "not-chosen"));
      continue;
    }
    if (lapsed(core, w)) {
      // 30 days from the yes (the founder's number): it ends before anything is asked — an interval of years, a desk
      // that answers 202 for ever, or a transaction the guard will not send all end here. The key and the sealed token
      // go with the entry, and no one is told but the person (ADR-0047 §3).
      await clear(core, name, w.keySlot);
      out.push(ended(core, w.counterparty, w.kind === "choice" ? "not-chosen" : "no-answer"));
      continue;
    }
    // Live in this run: the yes is still being sent, or the person is still choosing. Nothing is taken from them.
    if (w.kind === "asking" || w.kind === "choice") continue;
    if (keyId === null) {
      // A wait whose key is gone can bind nothing that comes: it ends.
      await clear(core, name, w.keySlot);
      out.push(ended(core, w.counterparty, "not-arrived"));
      continue;
    }
    const now = core.now();
    if (now < w.notBeforeUnix) {
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix });
      continue;
    }
    if (w.kind === "request") {
      out.push(await askAgain(core, name, w, keyId, unsure));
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
      const next: Transaction = { ...w, intervalSec: interval, notBeforeUnix: now + interval };
      await core.vault.put(name, next);
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: next.notBeforeUnix });
      continue;
    }
    if (res.status >= 500 || NOT_AN_END.has(res.status)) {
      // Down, busy, slow or asked too early: the transaction has not ended (§9.3), so it waits, unchanged but for when
      // the desk itself says to ask again (KS-W1).
      const next: Transaction = res.retryAfter === undefined ? w : { ...w, notBeforeUnix: retryAt(core, w.begunAtUnix, res) };
      if (next !== w) await core.vault.put(name, next);
      out.push({ status: "waiting", counterparty: w.counterparty, notBeforeUnix: next.notBeforeUnix });
      continue;
    }
    if (res.status !== 200) {
      // The desk will not issue it: unknown to it, or lapsed (§9.3). The key served nothing else; it goes.
      out.push(await endWait(core, name, w, unsure, ended(core, w.counterparty, "desk-ended")));
      continue;
    }
    out.push(await arrived(core, name, w, keyId, res, unsure));
  }
  return out;
}

/** End a wait its desk ended, its key first. While a record does not open (`unsure`) the key may be that record's, so it waits on. */
async function endWait(core: WalletCore, name: string, w: Request | Transaction, unsure: boolean, result: ResumeResult): Promise<ResumeResult> {
  if (unsure) return { status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix };
  await clear(core, name, w.keySlot);
  return result;
}

/** A refusal as `resume` reports it. */
const refusedBy = (counterparty: string, e: unknown): ResumeResult => ({
  status: "refused",
  counterparty,
  code: e instanceof WalletError ? e.code : "RECORD_REFUSED",
  detail: e instanceof WalletError ? e.detail : e instanceof Error ? e.message : String(e),
});

/**
 * Ask the credential endpoint again for the copy it was too busy to hand over (ADR-0047 §5): a fresh nonce (§7.1: the
 * nonce endpoint is not a protected resource), then a fresh proof by the same key under the same access token. The key
 * was proved to this desk alone, and the statuses that made the wait say it bound nothing (§8.3).
 */
async function askAgain(core: WalletCore, name: string, w: Request, keyId: string, unsure: boolean): Promise<ResumeResult> {
  const still: ResumeResult = { status: "waiting", counterparty: w.counterparty, notBeforeUnix: w.notBeforeUnix };
  const later = async (res: JsonResponse): Promise<ResumeResult> => {
    const next: Request = { ...w, notBeforeUnix: retryAt(core, w.begunAtUnix, res) };
    await core.vault.put(name, next);
    return { status: "waiting", counterparty: w.counterparty, notBeforeUnix: next.notBeforeUnix };
  };
  let res: JsonResponse;
  try {
    const nonceRes = await core.send({ url: w.nonceEndpoint, method: "POST", headers: {}, body: null }, []);
    if (busy(nonceRes.status)) return later(nonceRes);
    const cNonce = isPlainObject(nonceRes.json) ? nonceRes.json.c_nonce : undefined;
    if (nonceRes.status !== 200 || typeof cNonce !== "string") {
      return endWait(core, name, w, unsure, ended(core, w.counterparty, "desk-ended"));
    }
    res = await askCopy(core, w, keyId, cNonce);
  } catch (e) {
    // Offline, or the desk could not be reached: it waits, unchanged, as a transaction does.
    if (!(e instanceof WalletError)) throw e;
    return still;
  }
  if (res.status === 202) {
    // A person has still to decide after all: a transaction now, keeping when the wallet began.
    try {
      return await wait(core, res, name, w, w.deferredEndpoint);
    } catch (e) {
      return endWait(core, name, w, unsure, refusedBy(w.counterparty, e));
    }
  }
  if (busy(res.status)) return later(res);
  if (res.status !== 200) {
    // Refused (credential_request_denied is unrecoverable, §8.3.1.2), or a token the desk no longer takes: it ends.
    return endWait(core, name, w, unsure, ended(core, w.counterparty, "desk-ended"));
  }
  return arrived(core, name, w, keyId, res, unsure);
}

/** A copy came for an entry asked again: kept as at the yes, or the person's keep choice, or refused with its key. */
async function arrived(core: WalletCore, name: string, w: Request | Transaction, keyId: string, res: JsonResponse, unsure: boolean): Promise<ResumeResult> {
  let kept: Awaited<ReturnType<typeof keepDecision>>;
  try {
    const rule = await readRule(w.rule);
    const adoption = w.adoption === null ? null : await readAdoption(w.adoption, rule);
    const body = isPlainObject(res.json) ? res.json : {};
    kept = await keepDecision(core, oneCopy(body, keyId), keyId, w.counterparty, { door: w.door, rule, adoption }, retentionOf(body));
  } catch (e) {
    return endWait(core, name, w, unsure, refusedBy(w.counterparty, e));
  }
  if (kept.status === "stored") {
    // Kept. If clearing the wait fails, the next resume finds the copy held on its key and clears it then, asking nothing.
    await core.vault.remove(name).catch(() => undefined);
    return { status: "stored", counterparty: w.counterparty, slots: kept.slots };
  }
  // From a desk the person's list does not name: the entry becomes their keep choice, live in this run.
  await core.vault.put(name, { v: 2, kind: "choice", begunAtUnix: w.begunAtUnix, keySlot: w.keySlot, counterparty: w.counterparty, door: w.door } satisfies Choosing);
  liveIn(core).add(name);
  return { status: "needs-keep-choice", counterparty: w.counterparty, pending: handOut(core, kept.pending, name) };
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
