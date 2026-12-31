/**
 * A practice issuer that follows the contract a wallet will meet: OID4VCI 1.0
 * pre-authorized issuance (single-use offers, anonymous access, a nonce
 * endpoint, key proofs checked), issuing through attest's own functions.
 * Everything it signs says it is practice (d11), and its names ascribe no
 * identity to anyone.
 */

import { generateKeyPair, deriveDid, deriveDidForKey, signEvent, type KashKeyPair, parseDidKey, type KashPublicKey } from "@kashscript/identity-core";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { issuePredicateCredential, issueThankYou, PREDICATE_VCT, THANK_YOU_VCT } from "@kashscript/attest/exchange";
import {
  createStatusBitstring,
  encodeStatusList,
  setStatusBit,
  signStatusList,
  STATUS_LIST_FORMAT,
  type StatusListEntry,
} from "@kashscript/attest/holder";
import { decodeJws, keyOfJwk, verifyJws } from "@kashscript/attest/sd-jwt";
import { bytesToHex, sha256Hex, utf8 } from "../../crypto/bytes";
import type { Clock, HttpRequest, HttpResponse } from "../../platform";
import { rethrowIfOutOfRoom } from "../../runtimes-own";
import { formOf, json, jsonOf } from "./network";

const PRE_AUTH = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const DAY = 86_400;
export const PRACTICE_RECORD_DST = "kash-record-v1\n";

const rand = (n = 16): string => bytesToHex(crypto.getRandomValues(new Uint8Array(n)));

/**
 * The key a proof names, as OpenID4VCI 1.0 F.1 lets it: by `jwk`, the public key itself (the decision copy's proof,
 * TM-29w), or by `kid`, its `did:kash` (a handoff's) — never both, since F.1 says each "MUST NOT be present" with the
 * other. A `jwk` that carries a private member (`d`, RFC 8037 §2) is no public key, and is refused. The key's type,
 * Ed25519 or P-256 from a phone's secure chip, comes from the jwk or the did:kash.
 */
function provedKey(header: Readonly<Record<string, unknown>>): KashPublicKey | null {
  if (header.x5c !== undefined || (header.jwk !== undefined && header.kid !== undefined)) return null;
  if (header.jwk !== undefined) {
    const jwk = header.jwk;
    if (typeof jwk !== "object" || jwk === null || "d" in jwk) return null;
    return keyOfJwk(jwk);
  }
  try {
    return typeof header.kid === "string" ? parseDidKey(header.kid) : null;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}
const iso = (unix: number): string => new Date(unix * 1000).toISOString();

export type PracticeConfig = "practice-visit" | "practice-yes" | "practice-thank-you";

/**
 * A further SD-JWT a practice issuer can hand over — a door's receipts and its
 * decisions in the door tests. Issued in copies, one per key the wallet proves,
 * the same content in each; `context` is what the offer was minted with.
 */
export interface PracticeSdJwtConfig {
  readonly vct: string;
  /**
   * At most this many copies for one request, to the first keys proved; the rest get none (OpenID4VCI 1.0 §8.3: an
   * issuer may issue fewer credentials than keys, and each key binds at most one). Default: one per key. A door's
   * decision is one copy, for the door that asked (TM-29i).
   */
  readonly copies?: number;
  /**
   * The copy for this key, or `null` while it cannot be issued yet — a person has still to decide. Then the issuer
   * answers `202` with a transaction, collected later at its deferred endpoint (OpenID4VCI 1.0 §8.3, §9), to the
   * same key.
   */
  readonly issue: (args: {
    readonly holder: KashPublicKey;
    readonly now: number;
    readonly context: unknown;
    readonly signer: { readonly keyid: string; readonly did: string; readonly privateKey: Uint8Array; readonly publicKey: Uint8Array };
  }) => Promise<string | null>;
}

/** A deferred issuance: what was asked, for which keys, under which access token, and until when it can be collected. */
interface Deferred {
  readonly token: string;
  readonly config: string;
  readonly context: unknown;
  readonly holders: readonly KashPublicKey[];
  readonly until: number;
}

export class PracticeIssuer {
  readonly did: string;
  readonly statusUrl: string;
  /** Every key a wallet proved it held — for the assertion that none of them is shared. */
  readonly seenKeys: string[] = [];
  private readonly bits = createStatusBitstring();
  private readonly used = new Set<number>();
  private readonly codes = new Map<string, { configs: string[]; used: boolean; context: unknown }>();
  private readonly tokens = new Map<string, { configs: string[]; context: unknown }>();
  private readonly nonces = new Set<string>();
  private readonly deferred = new Map<string, Deferred>();

  private constructor(
    readonly origin: string,
    readonly name: string,
    private readonly key: KashKeyPair,
    private readonly now: Clock,
    readonly batchSize: number,
    /** Declared at the handoff as `kash_retention_until`, when set. */
    readonly retentionSec: number | null,
    private readonly extra: Readonly<Record<string, PracticeSdJwtConfig>>,
    /** How long a wallet waits between asks for a deferred copy (`interval`, OpenID4VCI 1.0 §8.3). */
    readonly deferredIntervalSec: number,
    /** How long a deferred copy can be collected before the issuer can no longer issue it. */
    readonly deferredLifetimeSec: number,
  ) {
    this.did = deriveDid(key.publicKey);
    this.statusUrl = `${origin}/status/1`;
  }

  static async create(opts: {
    origin: string;
    name: string;
    now: Clock;
    batchSize?: number;
    retentionSec?: number;
    /** Issue as this key — a desk issues its decisions as the organisation whose rule it applies. */
    key?: KashKeyPair;
    extra?: Readonly<Record<string, PracticeSdJwtConfig>>;
    /** Default 60 seconds. */
    deferredIntervalSec?: number;
    /** Default 30 days. */
    deferredLifetimeSec?: number;
  }): Promise<PracticeIssuer> {
    return new PracticeIssuer(
      opts.origin,
      opts.name,
      opts.key ?? (await generateKeyPair()),
      opts.now,
      opts.batchSize ?? 5,
      opts.retentionSec ?? null,
      opts.extra ?? {},
      opts.deferredIntervalSec ?? 60,
      opts.deferredLifetimeSec ?? 30 * DAY,
    );
  }

  private signer() {
    return { keyid: this.did, did: this.did, privateKey: this.key.privateKey, publicKey: this.key.publicKey };
  }

  /** A single-use offer, as the deep link a QR code would carry. */
  offer(configs: readonly (PracticeConfig | string)[], context: unknown = null): string {
    const code = rand();
    this.codes.set(code, { configs: [...configs], used: false, context });
    const offer = { credential_issuer: this.origin, credential_configuration_ids: configs, grants: { [PRE_AUTH]: { "pre-authorized_code": code } } };
    return `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;
  }

  /** A random index — never issue order — in a list of 131,072 entries. */
  private statusEntry(): StatusListEntry {
    let i: number;
    do i = crypto.getRandomValues(new Uint32Array(1))[0]! % 131_072;
    while (this.used.has(i));
    this.used.add(i);
    return { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: String(i), statusListCredential: this.statusUrl };
  }

  revoke(entry: StatusListEntry): void {
    setStatusBit(this.bits, Number(entry.statusListIndex), true);
  }

  async statusList(): Promise<DsseEnvelope> {
    return signStatusList(
      { format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: this.statusUrl, issuer: this.did, statusPurpose: "revocation", encodedList: await encodeStatusList(this.bits), issuedAtUnix: this.now(), validUntilUnix: null },
      this.signer(),
    );
  }

  readonly handler = async (req: HttpRequest): Promise<HttpResponse> => {
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && path === "/.well-known/openid-credential-issuer") {
      return json(200, {
        credential_issuer: this.origin,
        credential_endpoint: `${this.origin}/credential`,
        nonce_endpoint: `${this.origin}/nonce`,
        deferred_credential_endpoint: `${this.origin}/deferred`,
        batch_credential_issuance: { batch_size: this.batchSize },
        credential_configurations_supported: {
          "practice-visit": { format: "kash-artifact", dst: PRACTICE_RECORD_DST },
          "practice-yes": { format: "dc+sd-jwt", vct: PREDICATE_VCT },
          "practice-thank-you": { format: "dc+sd-jwt", vct: THANK_YOU_VCT },
          ...Object.fromEntries(Object.entries(this.extra).map(([id, c]) => [id, { format: "dc+sd-jwt", vct: c.vct }])),
        },
      });
    }
    if (req.method === "GET" && path === "/.well-known/oauth-authorization-server") {
      return json(200, { issuer: this.origin, token_endpoint: `${this.origin}/token`, "pre-authorized_grant_anonymous_access_supported": true });
    }
    if (req.method === "POST" && path === "/token") {
      const form = formOf(req);
      const grant = this.codes.get(form.get("pre-authorized_code") ?? "");
      if (form.get("grant_type") !== PRE_AUTH || grant === undefined || grant.used || form.has("client_id")) return json(400, { error: "invalid_grant" });
      grant.used = true;
      const token = rand();
      this.tokens.set(token, { configs: grant.configs, context: grant.context });
      return json(200, { access_token: token, token_type: "Bearer", expires_in: 300 });
    }
    if (req.method === "POST" && path === "/nonce") {
      const nonce = rand();
      this.nonces.add(nonce);
      return json(200, { c_nonce: nonce });
    }
    if (req.method === "POST" && path === "/credential") return this.credential(req);
    if (req.method === "POST" && path === "/deferred") return this.collect(req);
    if (req.method === "GET" && path === "/status/1") return json(200, await this.statusList());
    return json(404, { error: "not_found" });
  };

  private async credential(req: HttpRequest): Promise<HttpResponse> {
    const grant = this.tokens.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
    const body = jsonOf(req);
    const config = body?.credential_configuration_id as string | undefined;
    if (grant === undefined || config === undefined || !grant.configs.includes(config)) return json(401, { error: "invalid_token" });
    const proofs = (body?.proofs as { jwt?: unknown } | undefined)?.jwt;
    const max = config === "practice-yes" || this.extra[config] !== undefined ? this.batchSize : 1;
    if (!Array.isArray(proofs) || proofs.length === 0 || proofs.length > max) return json(400, { error: "invalid_proof" });

    const holders: KashPublicKey[] = [];
    for (const p of proofs) {
      const jws = typeof p === "string" ? decodeJws(p) : null;
      const pub = jws === null ? null : provedKey(jws.header);
      const nonce = jws?.payload.nonce;
      const fresh = typeof jws?.payload.iat === "number" && Math.abs(jws.payload.iat - this.now()) <= 300;
      if (jws === null || pub === null || jws.header.typ !== "openid4vci-proof+jwt" || jws.payload.aud !== this.origin || typeof nonce !== "string" || !this.nonces.has(nonce) || !fresh || !(await verifyJws(jws, pub))) {
        return json(400, { error: "invalid_proof" });
      }
      // Named by its did:kash whichever way the proof named it, so a test can compare it with a copy's bound key.
      this.seenKeys.push(deriveDidForKey(pub));
      holders.push(pub);
    }
    for (const p of proofs) this.nonces.delete(decodeJws(p as string)!.payload.nonce as string);

    const now = this.now();
    const extra = this.extra[config];
    if (extra !== undefined) {
      const kept = holders.slice(0, extra.copies ?? holders.length);
      const issued = await this.issueExtra(extra, kept, grant.context);
      if (issued === null) {
        // Not yet: a transaction, collected later by the same access token, for the same keys (OpenID4VCI 1.0 §8.3).
        const transaction = rand();
        const token = (req.headers.authorization ?? "").replace(/^Bearer /, "");
        this.deferred.set(transaction, { token, config, context: grant.context, holders: kept, until: now + this.deferredLifetimeSec });
        return json(202, { transaction_id: transaction, interval: this.deferredIntervalSec });
      }
      return json(200, { credentials: issued, ...this.retention(now) });
    }
    const credentials: { credential: unknown }[] = [];
    for (const holder of holders) credentials.push({ credential: await this.issue(config as PracticeConfig, holder, now) });
    return json(200, { credentials, ...this.retention(now) });
  }

  private retention(now: number): Record<string, number> {
    return this.retentionSec !== null ? { kash_retention_until: now + this.retentionSec } : {};
  }

  /** Every copy, or null while any cannot be issued yet. */
  private async issueExtra(extra: PracticeSdJwtConfig, holders: readonly KashPublicKey[], context: unknown): Promise<{ credential: string }[] | null> {
    const out: { credential: string }[] = [];
    for (const holder of holders) {
      const credential = await extra.issue({ holder, now: this.now(), context, signer: this.signer() });
      if (credential === null) return null;
      out.push({ credential });
    }
    return out;
  }

  /**
   * The deferred credential endpoint (OpenID4VCI 1.0 §9): the transaction, under the access token it was given to.
   * Still pending: `202` with the transaction and its interval. Ready: `200` with the copies, once — the transaction
   * then ends. Unknown, or under another token: `invalid_transaction_id`. Past its lifetime: `credential_request_denied`.
   */
  private async collect(req: HttpRequest): Promise<HttpResponse> {
    const body = jsonOf(req);
    const id = typeof body?.transaction_id === "string" ? body.transaction_id : "";
    const t = this.deferred.get(id);
    if (t === undefined || t.token !== (req.headers.authorization ?? "").replace(/^Bearer /, "")) return json(400, { error: "invalid_transaction_id" });
    const now = this.now();
    if (now > t.until) {
      this.deferred.delete(id);
      return json(400, { error: "credential_request_denied" });
    }
    const issued = await this.issueExtra(this.extra[t.config]!, t.holders, t.context);
    if (issued === null) return json(202, { transaction_id: id, interval: this.deferredIntervalSec });
    this.deferred.delete(id);
    return json(200, { credentials: issued, ...this.retention(now) });
  }

  private async issue(config: PracticeConfig, holder: KashPublicKey, now: number): Promise<unknown> {
    if (config === "practice-visit") {
      const header = { iss: this.did, typ: "practice-visit" };
      const body = { practice: true, what: "a practice visit record — not a real-world fact", atUnix: now, expiresAtUnix: now + 180 * DAY };
      const signature = await signEvent(header, body, this.key.privateKey, { kid: this.did });
      return { header, body, signature };
    }
    if (config === "practice-yes") {
      return issuePredicateCredential({
        issuer: this.signer(),
        holderPublicKey: holder,
        predicate: {
          kind: "practice-rule-followed",
          answer: true,
          rule: { id: "practice-rule-1", version: "1", hash: await sha256Hex(utf8("practice rule 1")) },
          window: { from: iso(now - 30 * DAY), to: iso(now - DAY) },
        },
        restsOn: [await sha256Hex(utf8(`practice record ${rand()}`))],
        credentialStatus: this.statusEntry(),
        iatUnix: now,
        expUnix: now + 365 * DAY,
      });
    }
    return issueThankYou({
      issuer: this.signer(),
      holderPublicKey: holder,
      for: { act: "confirmed-session", session: "practice-session" },
      value: "Practice: a free cup of tea on your next visit",
      redeemAt: `the counter of ${this.name}`,
      iatUnix: now,
      expUnix: now + 90 * DAY,
      credentialStatus: this.statusEntry(),
    });
  }
}
