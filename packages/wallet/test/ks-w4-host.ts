/**
 * KS-W4's stand-in of the engine's hand-over (its `platform/handoff.ts` and `booking-offer.ts`, read at `3cd8707`): one
 * web address, and each host on it an issuer of its own, at `<address>/api/issuance/<name>`.
 *
 * What it keeps of the engine, because the tests rest on it:
 *
 * - an offer names the issuer and the kind of record, never a person and never a key;
 * - a booking's receipt goes only to the key that stands as its acceptance, and every other key is told `invalid_proof`,
 *   before the token or the nonce is spent;
 * - the receipt comes as the host's book holds it, with an empty `withdrawal` member, which the wallet's own copy has not;
 * - the metadata says nothing of whose address it is, however it is asked for.
 *
 * `shows` is the one thing the engine does not do: what an issuer answers a wallet that asks for its metadata signed
 * (OpenID4VCI 1.0 §12.2.3). Every key is made in the test and written nowhere.
 */

import { COUNTERSIGN_BUNDLE_FORMAT, countersignRequestDigest, DST_COUNTERSIGN_WITHDRAWAL, type CountersignBundle } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { canonicalSignerOf } from "@kashscript/attest/signing";
import { selfCertifyingTypedKey } from "@kashscript/attest/holder";
import { decodeJws, signJws, verifyJws } from "@kashscript/attest/sd-jwt";
import { signEventWith } from "@kashscript/identity-core";
import type { HttpRequest, HttpResponse, Transport } from "../src/platform";
import { isWalletError } from "../src/errors";
import type { ReceiveResult } from "../src/index";
import { accepted, askFor, coreOf, DAY, T0, WORK, type Accepted, type Party, type Phone } from "./ks-w2-host";

type Members = Readonly<Record<string, unknown>>;

const PRE_AUTH = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const PATH = "/api/issuance/";
const answer = (status: number, body: unknown): HttpResponse => ({ status, text: JSON.stringify(body) });
const secret = (): string => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");

/** What one offer hands over, and the one key it goes to; null: to whoever proves a key, as a receipt nobody was named on. */
interface Offered {
  readonly to: string | null;
  readonly credentials: readonly unknown[];
}

/** One host's issuer at an address. */
export class Issuer {
  /** Its identifier: what an offer names. */
  readonly url: string;
  /** Every key a wallet proved here, by its one name, in order. */
  readonly saw: string[] = [];
  /** What is answered where the metadata is asked for as a JWT; null: the plain metadata again, as the engine answers today. */
  shows: (() => HttpResponse | Promise<HttpResponse>) | null = null;
  /** Until when it says that what it hands over is to be kept; null: it says nothing, as the engine does of a booking. */
  keptUntil: number | null = null;
  private readonly codes = new Map<string, Offered>();
  private readonly tokens = new Map<string, Offered>();
  private readonly nonces = new Set<string>();

  constructor(
    readonly address: string,
    readonly name: string,
    readonly host: Party,
  ) {
    this.url = `${address}${PATH}${name}`;
  }

  metadata(): Record<string, unknown> {
    return {
      credential_issuer: this.url,
      credential_endpoint: `${this.url}/credential`,
      nonce_endpoint: `${this.url}/nonce`,
      authorization_servers: [this.url],
      batch_credential_issuance: { batch_size: 5 },
      credential_configurations_supported: { "work-record": { format: "kash-artifact", dst: WORK } },
    };
  }

  /** The offer as a link. */
  offer(offered: Offered): string {
    const code = secret();
    this.codes.set(code, offered);
    const body = { credential_issuer: this.url, credential_configuration_ids: ["work-record"], grants: { [PRE_AUTH]: { "pre-authorized_code": code } } };
    return `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(body))}`;
  }

  /** The offer of a booking's receipt: it goes to the key that stands as the acceptance. */
  offerOf(bundle: CountersignBundle): string {
    return this.offer({ to: oneName(bundle.acceptances[0]!.body.countersignerDid), credentials: [bundle] });
  }

  async respond(req: HttpRequest): Promise<HttpResponse> {
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && path === `/.well-known/openid-credential-issuer${PATH}${this.name}`) {
      return this.shows !== null && (req.headers.accept ?? "").includes("application/jwt") ? this.shows() : answer(200, this.metadata());
    }
    if (req.method === "GET" && path === `/.well-known/oauth-authorization-server${PATH}${this.name}`) {
      return answer(200, { issuer: this.url, token_endpoint: `${this.url}/token`, "pre-authorized_grant_anonymous_access_supported": true });
    }
    if (req.method !== "POST") return answer(404, { error: "invalid_request" });
    if (path === `${PATH}${this.name}/token`) {
      const form = new URLSearchParams(req.body ?? "");
      const code = form.get("pre-authorized_code") ?? "";
      const offered = this.codes.get(code);
      if (form.get("grant_type") !== PRE_AUTH || offered === undefined || form.has("client_id")) return answer(400, { error: "invalid_grant" });
      this.codes.delete(code);
      const token = secret();
      this.tokens.set(token, offered);
      return answer(200, { access_token: token, token_type: "Bearer", expires_in: 300 });
    }
    if (path === `${PATH}${this.name}/nonce`) {
      const nonce = secret();
      this.nonces.add(nonce);
      return answer(200, { c_nonce: nonce });
    }
    return path === `${PATH}${this.name}/credential` ? this.credential(req) : answer(404, { error: "invalid_request" });
  }

  private async credential(req: HttpRequest): Promise<HttpResponse> {
    const token = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    const offered = this.tokens.get(token);
    if (offered === undefined) return answer(401, { error: "invalid_token" });
    const proofs = (JSON.parse(req.body ?? "null") as { readonly proofs?: { readonly jwt?: readonly string[] } } | null)?.proofs?.jwt ?? [];
    const jws = proofs.length === 1 ? decodeJws(proofs[0]!) : null;
    const kid = typeof jws?.header.kid === "string" ? jws.header.kid : "";
    const key = kid === "" ? null : selfCertifyingTypedKey(kid);
    if (jws === null || key === null || jws.header.typ !== "openid4vci-proof+jwt" || jws.payload.aud !== this.url || !(await verifyJws(jws, key))) return answer(400, { error: "invalid_proof" });
    this.saw.push(oneName(kid));
    if (offered.to !== null && offered.to !== oneName(kid)) return answer(400, { error: "invalid_proof" });
    if (!this.nonces.delete(String(jws.payload.nonce))) return answer(400, { error: "invalid_nonce" });
    this.tokens.delete(token);
    return answer(200, { credentials: offered.credentials.map((credential) => ({ credential })), ...(this.keptUntil === null ? {} : { kash_retention_until: this.keptUntil }) });
  }
}

const oneName = (did: string): string => canonicalSignerOf(did) ?? did;

/** A web address with hosts on it, each at a path of its own. */
export class Address {
  private readonly issuers: Issuer[] = [];

  constructor(readonly origin: string) {}

  issuer(name: string, host: Party): Issuer {
    const made = new Issuer(this.origin, name, host);
    this.issuers.push(made);
    return made;
  }

  async respond(req: HttpRequest): Promise<HttpResponse> {
    const path = new URL(req.url).pathname;
    const issuer = this.issuers.find((i) => path.includes(`${PATH}${i.name}/`) || path.endsWith(`${PATH}${i.name}`));
    return issuer === undefined ? answer(404, { error: "invalid_request" }) : issuer.respond(req);
  }
}

/** The web as a phone meets it: these addresses, and nothing else. */
export const web =
  (...addresses: readonly Address[]): Transport =>
  async (req) =>
    addresses.find((a) => a.origin === new URL(req.url).origin)?.respond(req) ?? { status: 404, text: "" };

/** An issuer's metadata signed, whole and good unless `over` says otherwise. A member set to `undefined` is left out. */
export function signedMetadata(of: Issuer, by: Party = of.host, over: { readonly header?: Members; readonly claims?: Members } = {}): Promise<string> {
  return signJws(
    { typ: "openidvci-issuer-metadata+jwt", kid: by.did, ...over.header },
    { ...of.metadata(), iss: by.did, sub: of.url, iat: T0 - 60, exp: T0 + DAY, ...over.claims },
    by.dsse,
  );
}

/** The issuer as the engine is to be: asked for its metadata signed, it answers with this statement, its host's own unless a test says otherwise. */
export function showsItself(of: Issuer, by: Party = of.host, over: Parameters<typeof signedMetadata>[2] = {}): Issuer {
  of.shows = async () => ({ status: 200, text: await signedMetadata(of, by, over) });
  return of;
}

/** A booking accepted here, under the name the wallet itself gives the place. */
export async function acceptedHere(p: Phone, by: Party, of: DsseEnvelope): Promise<Accepted> {
  const view = await p.wallet.countersign.open(await askFor(by, of), of);
  if (view.proof === "unset") await p.wallet.proof.set(view.counterparty, "on");
  return accepted(p, view);
}

/** The person's key for a place, or null where none was made. */
export const keyFor = async (p: Phone, place: string): Promise<string | null> => (await coreOf(p.wallet).relationships.find(place))?.keyId ?? null;

/** What the host's book makes of the acceptance it is sent, and hands over: the engine's own bundle, its empty member included. */
export const bookedAs = (body: Accepted["body"]): CountersignBundle => ({
  formatVersion: COUNTERSIGN_BUNDLE_FORMAT,
  subject: body.envelope,
  request: body.request,
  acceptances: [body.acceptance],
  withdrawal: null,
});

/** The same copy, with the request it answers withdrawn at this time, in the words and under the signature of whoever withdraws it. */
export async function withdrawnAt(bundle: CountersignBundle, atUnix: unknown, by: Party): Promise<CountersignBundle> {
  const header = { typ: "countersign-withdrawal", v: 1 };
  const { requestId } = bundle.request.body;
  const body = { act: "withdraw", requestId, requestDigestSha256: await countersignRequestDigest(bundle.request), withdrawnAtUnix: atUnix };
  return { ...bundle, withdrawal: { header, body, signature: await signEventWith(header, body, by.event, { dst: DST_COUNTERSIGN_WITHDRAWAL }) } } as unknown as CountersignBundle;
}

/**
 * The person opens an offer, says yes to the address if they never have, and keeps what comes, one no pinned list names
 * included. Answers what the wallet answers, and how often the person was asked, or the refusal's code.
 */
export async function collect(p: Phone, link: string): Promise<{ readonly status: ReceiveResult["status"] | string; readonly asked: readonly string[]; readonly slots: readonly string[] }> {
  const asked: string[] = [];
  try {
    let view = await p.wallet.receive.open(link);
    if (view.proof === "unset") {
      asked.push(`the address ${view.counterparty}`);
      await p.wallet.proof.set(view.counterparty, "on");
      view = await p.wallet.receive.open(link);
    }
    let got = await p.wallet.receive.accept(view);
    if (got.status === "needs-keep-choice") {
      asked.push("to keep a record of a sender no list names");
      got = await p.wallet.receive.keep(got.pending);
    }
    return { status: got.status, asked, slots: got.status === "stored" ? got.slots : [] };
  } catch (e) {
    if (!isWalletError(e)) throw e;
    return { status: e.code, asked, slots: [] };
  }
}
