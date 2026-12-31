/**
 * The packet — what the person sends a door, by choice: one OpenID4VP 1.0
 * `vp_token`, keyed by the rule's credential query ids (§8.1).
 *
 *   - an SD-JWT receipt or predicate: a copy that has been shown to this viewer
 *     or to no one (d62(d)3), disclosing only the claims the query reads, with a
 *     KB-JWT over this viewer's audience and nonce;
 *   - the person's own word: issued by the person to themselves under a fresh
 *     key for this viewer, then presented the same way;
 *   - a `kash-artifact` (a countersigned work record): `{artifact, kb}`, where
 *     `kb` binds the viewer's audience and nonce and the artifact's record id,
 *     signed by the key the record names as its holder (`artifactHolderOf`) — or,
 *     where the query says `holder: "countersigner"`, by the one key that
 *     countersigned it (KS-Q11).
 *
 * **What a `kash-artifact` entry does not protect:** a countersigned record
 * cannot be re-keyed per viewer, so two viewers who see the same one can tell
 * it is the same holder's (d62(d)3, until the tier-two circuit exists). An
 * organisation signs as itself (d62(d)2), so for an agency nothing is lost;
 * for a person it is a choice the wallet says out loud.
 *
 * A receipt is sent once, under one query, even when several criteria read it.
 *
 * `checkPacket` is the desk's free check, offline except for the status lists
 * the caller passes: signatures, key binding, audience, nonce, issuers, types,
 * expiry, status — then each verified receipt is matched against every
 * criterion's queries.
 */

import { decodeJws, issueSdJwt, jwkOf, parseSdJwt, presentSdJwt, signJws, verifyJws, type DecodedDisclosure, type JwsSigner } from "@kashscript/attest/sd-jwt";
import { bareArtifact, checkStatus, findListing, keyIdentityOf, recordIdOf, type StatusListReport } from "@kashscript/attest/holder";
import { ATTESTATION_DST, ATTESTATION_OUTCOMES, checkMandate, MANDATE_DST, payloadSha256, type AttestationOutcome, type MandateBody } from "@kashscript/attest/attestation";
import { base64ToBytes } from "@kashscript/attest/ed25519";
import { bareEnvelope, verifyEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { notJudged } from "@kashscript/attest/errors";
import { saltedRecordHash, verifyLogInclusion, type LogInclusionProof } from "@kashscript/attest/log";
import { canonicalSignerOf, resolveVerificationKey, typedKey, type VerifyKey } from "@kashscript/attest/signing";
import type { BitcoinHeader, Rfc3161SignatureCheck } from "@kashscript/attest/witness";
import { deriveDidForKey, isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import type { DcqlCredentialQuery } from "@kashscript/lexicons/extensions/door";
import { didOf, kindOf } from "@kashscript/lexicons/extensions/refs";
import { ABOUT_ID_PATTERN, type DecisionAbout } from "./decision-schema";
import { criterionOfQueryId, criterionQueries, matchQuery, OWN_WORD_SUFFIX, PREDICATE_SUFFIX, ruleToDcql, selectClaim } from "./dcql";
import { asOfSeconds, type MatchedReceipt } from "./criteria";
import { artifactKindOf, readReceipt, type ReadContext, type ReceiptView } from "./receipts";
import type { ReadRule, RuleRequest } from "./rule";
import { ARTIFACT_KB_TYP, DAY, KASH_ARTIFACT_FORMAT, OWN_WORD_VCT, SD_JWT_FORMAT } from "./constants";
import { utf8 } from "./utf8";

export interface ArtifactPresentation {
  readonly artifact: Readonly<Record<string, unknown>>;
  /** A compact JWS, `typ: kash-artifact-kb+jwt`, over `{aud, nonce, iat, artifact_sha256}`. */
  readonly kb: string;
  /**
   * TM-29f (4): the `kash.mandate` the record's signing key holds from its principal, presented beside it — a host's
   * book or seat key signing for the host (d91(a)). Self-authenticating (the principal signs it), so the binding need
   * not cover it. Read only where a rule's `about` needs the record's publisher.
   */
  readonly mandate?: DsseEnvelope;
  /**
   * TM-29g (N1): the record's witness, as the trust log hands it to the holder (`specs/trust-log.md` §3, §5): an
   * inclusion proof of the record's `attestation` entry and the salt that ties that entry to this record. Where it
   * gives a final witness's time, that time is held against a mandate's dates in place of the time the record states.
   */
  readonly witness?: RecordWitness;
}

/** What a record carries from the trust log: the inclusion proof of its entry, and the salt (32 bytes, hex) its issuer handed the holder. */
export interface RecordWitness {
  readonly inclusion: LogInclusionProof;
  /** `SHA-256("kash-log-salt-v1\n" ‖ salt ‖ the record's content id)` is the entry's `salted`. */
  readonly salt: string;
}

/**
 * TM-29g (N1): what the desk reads a carried witness with — the Bitcoin headers it holds for OpenTimestamps, and its
 * RFC 3161 signature check (its trust roots). A witness it cannot finish gives no time, and the record's stated time
 * is held instead, as when none is carried.
 */
export interface WitnessReading {
  readonly headers?: readonly BitcoinHeader[];
  readonly verifyRfc3161Signature?: Rfc3161SignatureCheck;
  /**
   * TM-29h (finding 1), ruled at the founder's delegation on 2026-12-12: the desk requires a witness. A record a seat
   * signed under a mandate then counts only at a witness's time — one carried beside it that checks and has a
   * witnessed time — and never at the time it states, which is its signer's word (d91: time comes from a witness).
   * Default off: a desk that does not set it reads the stated time where no witness is carried, as TM-29g left it.
   */
  readonly required?: boolean;
}

export type Presentation = string | ArtifactPresentation;
export type VpToken = Readonly<Record<string, readonly Presentation[]>>;

/** A signer that can also say which public key it holds (to put in `cnf`, or to check a binding). */
export type HolderSigner = JwsSigner;

export type PacketEntry =
  | {
      readonly kind: "sd-jwt";
      readonly queryId: string;
      /** The held copy — never one shown to another viewer. */
      readonly held: string;
      readonly signer: HolderSigner;
      /** Claim ids to disclose. Default: every claim the query names. */
      readonly disclose?: readonly string[];
    }
  | {
      readonly kind: "artifact";
      readonly queryId: string;
      readonly artifact: Readonly<Record<string, unknown>>;
      readonly signer: HolderSigner;
      readonly mandate?: DsseEnvelope;
      readonly witness?: RecordWitness;
    }
  | {
      readonly kind: "own-word";
      readonly queryId: string;
      readonly fields: Readonly<Record<string, unknown>>;
      /** A fresh key, made for this viewer alone. */
      readonly signer: HolderSigner & { readonly publicKey: Uint8Array };
      readonly keyType?: "Ed25519" | "P-256";
    };

export interface Packet {
  readonly vp_token: VpToken;
  /** The issuer-JWT hashes of the SD-JWT copies used, so the wallet marks them as this viewer's. */
  readonly copiesUsed: readonly string[];
}

export class PacketError extends Error {
  constructor(
    readonly code: "UNKNOWN_QUERY" | "ONE_ONLY" | "COPY_TWICE" | "WRONG_KIND" | "NOT_AN_SD_JWT",
    message: string,
  ) {
    super(message);
    this.name = "PacketError";
  }
}


async function sha256HexOf(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", utf8(s) as unknown as BufferSource);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** What a vp_token holds: itself, or what its text reads as. Null for a text that is no JSON: anyone may send one (KS-A1d). */
function tokenOf(vpToken: unknown): unknown {
  if (typeof vpToken !== "string") return vpToken;
  try {
    return JSON.parse(vpToken) as unknown;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return null;
  }
}

/** The top-level claim names (and array names) a set of claim paths touches. */
function topNames(query: DcqlCredentialQuery, ids: readonly string[] | undefined): Set<string> {
  const out = new Set<string>();
  for (const c of query.claims ?? []) {
    if (ids !== undefined && !ids.includes(c.id)) continue;
    const first = c.path[0];
    if (typeof first === "string") out.add(first);
  }
  return out;
}

/** Map each array element's digest to the array claim it sits in, from the issuer-signed payload. */
function arrayOfDigest(held: string): Map<string, string> {
  const out = new Map<string, string>();
  const p = parseSdJwt(held);
  const payload = p === null ? null : decodeJws(p.issuerJwt)?.payload ?? null;
  if (payload === null) return out;
  for (const [name, v] of Object.entries(payload)) {
    if (!Array.isArray(v)) continue;
    for (const el of v) if (isPlainObject(el) && typeof el["..."] === "string") out.set(el["..."], name);
  }
  return out;
}

const dayOf = (t: number): number => t - (t % DAY);
/** A witness with its proof's signed head as DSSE defines an envelope. One with no proof is the desk's to refuse, as it was. */
const bareWitness = (w: RecordWitness): RecordWitness => (isPlainObject(w.inclusion) ? { ...w, inclusion: { ...w.inclusion, checkpoint: bareEnvelope(w.inclusion.checkpoint) } } : w);

/** Build the person's packet. Throws `PacketError` before anything is signed if an entry does not fit the rule. */
export async function buildPacket(input: {
  readonly rule: ReadRule;
  readonly request: Pick<RuleRequest, "client_id" | "nonce">;
  readonly entries: readonly PacketEntry[];
  readonly iatUnix: number;
}): Promise<Packet> {
  const dcql = ruleToDcql(input.rule.body, input.rule.hash);
  const byId = new Map(dcql.credentials.map((q) => [q.id, q]));
  const counts = new Map<string, number>();
  const copies = new Set<string>();
  for (const e of input.entries) {
    const q = byId.get(e.queryId);
    if (q === undefined) throw new PacketError("UNKNOWN_QUERY", `the rule asks nothing under ${e.queryId}`);
    const n = (counts.get(e.queryId) ?? 0) + 1;
    if (n > 1 && q.multiple !== true) throw new PacketError("ONE_ONLY", `${e.queryId} takes one presentation`);
    counts.set(e.queryId, n);
    const wantKind = e.queryId.endsWith(OWN_WORD_SUFFIX) ? "own-word" : q.format === KASH_ARTIFACT_FORMAT ? "artifact" : "sd-jwt";
    if (e.kind !== wantKind) throw new PacketError("WRONG_KIND", `${e.queryId} is answered by ${wantKind}, not ${e.kind}`);
    if (e.kind === "sd-jwt") {
      const p = parseSdJwt(e.held);
      if (p === null) throw new PacketError("NOT_AN_SD_JWT", `${e.queryId}: not an SD-JWT`);
      const copy = await sha256HexOf(p.issuerJwt);
      if (copies.has(copy)) throw new PacketError("COPY_TWICE", "one copy cannot be shown twice — each answer takes its own");
      copies.add(copy);
    }
  }

  const kb = { aud: input.request.client_id, nonce: input.request.nonce, iatUnix: input.iatUnix };
  const vp: Record<string, Presentation[]> = {};
  for (const e of input.entries) {
    const q = byId.get(e.queryId)!;
    let pres: Presentation;
    if (e.kind === "sd-jwt") {
      const names = topNames(q, e.disclose);
      const arrays = arrayOfDigest(e.held);
      const choose = (d: DecodedDisclosure): boolean => (d.name !== null ? names.has(d.name) : names.has(arrays.get(d.digest) ?? ""));
      pres = await presentSdJwt(e.held, choose, e.signer, kb);
    } else if (e.kind === "own-word") {
      const c = criterionOfQueryId(input.rule.body, e.queryId)!;
      const key: VerifyKey = e.keyType === "P-256" ? { type: "P-256", publicKey: e.signer.publicKey } : e.signer.publicKey;
      const did = deriveDidForKey(key instanceof Uint8Array ? { type: "Ed25519", publicKey: key } : key);
      const fields = c.answer.by === "own-word" ? Object.fromEntries(Object.keys(c.answer.fields).filter((f) => f in e.fields).map((f) => [f, e.fields[f]])) : {};
      const held = await issueSdJwt({
        header: { kid: did },
        claims: {
          iss: did,
          iat: dayOf(input.iatUnix),
          exp: Math.floor(Date.parse(input.rule.body.dates.endsAt) / 1000),
          vct: OWN_WORD_VCT,
          cnf: { jwk: jwkOf(key) },
          word: { rule: { id: input.rule.body.id, version: input.rule.body.version, hash: input.rule.hash }, criterion: c.id, fields },
        },
        signer: e.signer,
      });
      pres = await presentSdJwt(held, () => true, e.signer, kb);
    } else {
      // Each envelope as DSSE defines one: what somebody wrote outside that is signed by nobody, and no door is told it (KS-A1b).
      const held = bareArtifact({ kind: artifactKindOf(e.artifact) ?? "dsse", value: e.artifact });
      pres = {
        artifact: held.value,
        kb: await signJws({ typ: ARTIFACT_KB_TYP }, { aud: kb.aud, nonce: kb.nonce, iat: kb.iatUnix, artifact_sha256: await recordIdOf(held) }, e.signer),
        ...(e.mandate !== undefined ? { mandate: bareEnvelope(e.mandate) } : {}),
        ...(e.witness !== undefined ? { witness: bareWitness(e.witness) } : {}),
      };
    }
    (vp[e.queryId] ??= []).push(pres);
  }
  return { vp_token: vp, copiesUsed: [...copies] };
}

/* ── the desk's check ──────────────────────────────────────────────────── */

export interface CheckedCriterion {
  readonly receipts: readonly MatchedReceipt[];
  readonly predicates: readonly MatchedReceipt[];
  /** The person's own word, when it checked: the fields they stated. */
  readonly word: Readonly<Record<string, unknown>> | null;
}

/**
 * What the packet's verified evidence says the decision is about (TM-29; ADR-0042) — derived
 * at the rule's `about` path from every verified receipt of its criterion, never typed:
 *
 *   none     — the rule declares no `about`.
 *   resolved — exactly one record, named by evidence its own publisher signed.
 *   missing  — no verified evidence names one.
 *   conflict — more than one distinct record, or an id the evidence cannot carry (malformed
 *              for the kind, or its signer does not publish it) — nothing is picked.
 */
export type PacketAbout =
  | { readonly state: "none" }
  | { readonly state: "resolved"; readonly about: DecisionAbout }
  | { readonly state: "missing"; readonly why: string }
  | { readonly state: "conflict"; readonly why: string };

export interface PacketCheck {
  readonly rule: { readonly id: string; readonly version: number; readonly hash: string };
  readonly byCriterion: Readonly<Record<string, CheckedCriterion>>;
  /** What did not check, by query id — never counted. */
  readonly problems: readonly { readonly queryId: string; readonly why: string }[];
  /** What the evidence says the decision is about (TM-29). `{ state: "none" }` when the rule declares no `about`. */
  readonly about: PacketAbout;
}

/**
 * The key a `kash-artifact` presentation is bound to — the one the desk checks the
 * binding against, the one a wallet must hold, and the one a decision receipt is
 * issued to. One function, so the three never disagree.
 *
 *   - `meta.holder: "countersigner"` (kash.rule@1.2.0, KS-Q11): the one countersigner
 *     attest verified in the bundle (`view.countersigners`, less the requester). None,
 *     or more than one, is no holder. Any other kind of artifact has none.
 *   - `meta.holder_path`: the key the signed payload names there (Client Sign-off:
 *     `actor.id`, the doer).
 *   - neither, for a countersign bundle: its signed request's `requesterDid`.
 *   - neither, otherwise: the issuer.
 */
export function artifactHolderOf(query: DcqlCredentialQuery, view: ReceiptView, artifact: Readonly<Record<string, unknown>>): string | null {
  if (query.meta?.holder === "countersigner") {
    return view.kind === "countersign-bundle" && view.countersigners.length === 1 ? view.countersigners[0]! : null;
  }
  const hp = query.meta?.holder_path;
  if (hp !== undefined) {
    const sel = selectClaim(view.claims, hp);
    return sel !== null && typeof sel.value === "string" ? sel.value : null;
  }
  if (view.kind === "countersign-bundle") {
    const req = artifact.request;
    return isPlainObject(req) && isPlainObject(req.body) && typeof req.body.requesterDid === "string" ? req.body.requesterDid : null;
  }
  return view.issuer;
}

/** A key binding further than this from `asOf`, either way, is stale unless the desk widens the window (AU-3, A7-08). */
export const DEFAULT_MAX_KB_AGE_SEC = 600;

/**
 * Check a packet against the rule and the request it answers. Offline except for
 * the status lists passed in.
 *
 * **Freshness (AU-3, A7-08).** Every binding — an SD-JWT's KB-JWT and a
 * `kash-artifact`'s KB — carries the moment it was made. One further than
 * `freshness.maxKbAgeSec` (default ten minutes) from `asOf`, either way, is
 * stale and does not count; a binding with no time does not count. This bounds
 * how long a captured packet stays valid. It is not the replay defence: that is
 * the caller's, who issues each nonce once and accepts it once.
 *
 * **One item that does not read never stops the rest (AU-3, A7-04):** it becomes
 * a problem line, and every other presentation is judged. What stops the whole check
 * is this runtime's own: an algorithm it cannot run (`ALG_UNAVAILABLE`) or room it
 * could not make. Nothing was judged then, and nothing is said of the packet.
 */
export async function checkPacket(input: {
  readonly rule: ReadRule;
  readonly request: Pick<RuleRequest, "client_id" | "nonce">;
  readonly vp_token: unknown;
  readonly ctx: Omit<ReadContext, "nowSec">;
  readonly asOf: string | number;
  readonly freshness?: { readonly maxKbAgeSec?: number };
  /** TM-29g (N1): how a witness carried beside a record is read. Without it, a carried witness gives no time. */
  readonly witness?: WitnessReading;
}): Promise<PacketCheck> {
  const nowSec = asOfSeconds(input.asOf);
  const ctx: ReadContext = { ...input.ctx, nowSec };
  const maxKbAgeSec = input.freshness?.maxKbAgeSec ?? DEFAULT_MAX_KB_AGE_SEC;
  const body = input.rule.body;
  const dcql = ruleToDcql(body, input.rule.hash);
  const byId = new Map(dcql.credentials.map((q) => [q.id, q]));
  const problems: { queryId: string; why: string }[] = [];
  const by: Record<string, { receipts: MatchedReceipt[]; predicates: MatchedReceipt[]; word: Record<string, unknown> | null }> = {};
  for (const c of body.criteria) by[c.id] = { receipts: [], predicates: [], word: null };
  const token = tokenOf(input.vp_token);
  if (!isPlainObject(token)) {
    const problem = [{ queryId: "", why: "the vp_token is not an object" }];
    return { rule: { id: body.id, version: body.version, hash: input.rule.hash }, byCriterion: by, problems: problem, about: derived(await deriveAbout(body, input.rule.hash, by, problem, new Map(), ctx, input.witness ?? {}), input.rule.hash, []) };
  }

  // 1. Verify each presentation once, under the query it was sent for.
  const verified: { queryId: string; view: ReceiptView }[] = [];
  const shownKeys: (string | null)[] = [];
  const seen = new Set<string>();
  /** TM-29f (4): a mandate presented beside a kash-artifact record, by the record's content id — and TM-29g (N1) the witness beside it, unread until a mandate needs the record's time. */
  const mandates = new Map<string, Beside>();
  const pendingMandate = new Map<ReceiptView, Beside>();
  for (const [queryId, list] of Object.entries(token)) {
    const q = byId.get(queryId);
    if (q === undefined || criterionOfQueryId(body, queryId) === null) {
      problems.push({ queryId, why: "the rule asks nothing under this id" });
      continue;
    }
    const items = Array.isArray(list) ? list : [list];
    if (items.length > 1 && q.multiple !== true) {
      problems.push({ queryId, why: "one presentation is asked for here; none of these were counted" });
      continue;
    }
    for (const [i, item] of items.entries()) {
      const ref = `${queryId}#${i}`;
      let view: ReceiptView | null = null;
      // TM-29h (the fresh read): every key a presentation shows is remembered, whether or not it counts.
      const show = (v: ReceiptView | null, binding: string | null = null): void => {
        if (v !== null) shownKeys.push(v.issuer, v.holder, ...(v.kind === "countersign-bundle" ? v.countersigners : []), binding);
      };
      try {
        if (q.format === SD_JWT_FORMAT) {
          if (typeof item !== "string") {
            problems.push({ queryId, why: "not an SD-JWT presentation" });
            continue;
          }
          view = await readReceipt({ ref, value: item }, ctx, { presentedTo: { audience: input.request.client_id, nonce: input.request.nonce }, maxKbAgeSec });
          show(view);
          // A credential that does not check says why below; only one that checks and still
          // carries no binding is "not bound" (a forged issuer, for one, is named as such).
          if (view !== null && view.counts && view.sdJwt !== null && !view.sdJwt.keyBinding.present) {
            problems.push({ queryId, why: "not bound to this viewer" });
            continue;
          }
        } else {
          if (!isPlainObject(item) || !isPlainObject(item.artifact) || typeof item.kb !== "string") {
            problems.push({ queryId, why: "a kash-artifact presentation is {artifact, kb}" });
            continue;
          }
          view = await readReceipt({ ref, value: item.artifact }, ctx);
          show(view, view === null ? null : artifactHolderOf(q, view, item.artifact));
          if (view !== null && isPlainObject(item.mandate)) pendingMandate.set(view, { mandate: item.mandate as unknown as DsseEnvelope, ...(item.witness !== undefined ? { witness: item.witness } : {}) });
          if (view !== null) {
            const why = await artifactBindingProblem(q, view, item.artifact, item.kb, input.request, nowSec, maxKbAgeSec);
            if (why !== null) {
              problems.push({ queryId, why });
              continue;
            }
          }
        }
      } catch (err) {
        rethrowIfOutOfRoom(err);
        // An item anyone could have mangled is a problem line; the rest are still judged (AU-3, A7-04).
        if (isAlgorithmUnsupported(err)) throw err;
        problems.push({ queryId, why: "does not read" });
        continue;
      }
      if (view === null) {
        problems.push({ queryId, why: "not a receipt this version reads" });
        continue;
      }
      if (!view.counts) {
        problems.push({ queryId, why: view.problems.join("; ") || "does not count" });
        continue;
      }
      // One record, one count — by what was signed, not by how it was wrapped (AU-3, A7-03).
      if (seen.has(view.contentId)) {
        problems.push({ queryId, why: "the same receipt twice — it was counted once" });
        continue;
      }
      seen.add(view.contentId);
      const m = pendingMandate.get(view);
      if (m !== undefined) mandates.set(view.contentId, m);
      verified.push({ queryId, view });
    }
  }

  // 2. Match every verified receipt against every criterion's queries: one receipt
  //    may answer several criteria (a CPD record counts toward hours and structured
  //    hours), so the person sends it once. A predicate and an own word answer only
  //    the query they were sent under, whose claims pin rule, version and criterion.
  const matchCtx = { trustLists: ctx.trustLists ?? [], nowSec };
  for (const c of body.criteria) {
    for (const q of criterionQueries(body, input.rule.hash, c).queries) {
      const special = q.id.endsWith(OWN_WORD_SUFFIX) || q.id.endsWith(PREDICATE_SUFFIX);
      for (const v of verified) {
        if (special && v.queryId !== q.id) continue;
        if (!special && (v.queryId.endsWith(OWN_WORD_SUFFIX) || v.queryId.endsWith(PREDICATE_SUFFIX))) continue;
        const m = matchQuery(q, v.view, matchCtx);
        if (!m.ok) {
          if (v.queryId === q.id) problems.push({ queryId: q.id, why: m.why });
          continue;
        }
        const entry: MatchedReceipt = { queryId: q.id, view: v.view, values: m.values };
        const slot = by[c.id]!;
        if (q.id.endsWith(OWN_WORD_SUFFIX)) {
          if (v.view.issuer === null || v.view.holder === null || v.view.issuer.split("#")[0] !== v.view.holder) {
            problems.push({ queryId: q.id, why: "an own-word statement is issued by the person to themselves" });
            continue;
          }
          const claims = v.view.claims;
          const fields = isPlainObject(claims) && isPlainObject(claims.word) && isPlainObject(claims.word.fields) ? claims.word.fields : {};
          slot.word = { ...fields };
          slot.receipts.push(entry);
        } else if (q.id.endsWith(PREDICATE_SUFFIX)) {
          slot.predicates.push(entry);
        } else if (!slot.receipts.some((r) => r.view.contentId === v.view.contentId)) {
          slot.receipts.push(entry);
        }
      }
    }
  }
  // TM-29h (5): every key the packet showed — each record's issuer, holder and countersigners, and an artifact's binding
  // key, whether or not the record counted — stays beside the derivation, so the copy of a decision made on it binds none.
  return { rule: { id: body.id, version: body.version, hash: input.rule.hash }, byCriterion: by, problems, about: derived(await deriveAbout(body, input.rule.hash, by, problems, mandates, ctx, input.witness ?? {}), input.rule.hash, shownKeys) };
}

/**
 * TM-29g (1): the derivations `checkPacket` made, and only those — a module-private brand, so an object a caller builds
 * with the same fields is never one. Each is frozen, its record too, so nothing can swap the record after the check.
 */
const DERIVED = new WeakMap<object, DerivationFacts>();

/** TM-29h (5): what a brand remembers of its packet — the rule's hash it was checked under, and each key the packet showed. */
interface DerivationFacts {
  readonly ruleHash: string;
  readonly shown: ReadonlySet<string>;
}

/** One spelling per public key, whatever DID or bytes carried it — a P-256 key compressed or not (attest's `keyIdentityOf`, AU-3). */
const keyMark = (k: VerifyKey): string => keyIdentityOf(typedKey(k));

function derived(pa: PacketAbout, ruleHash: string, shownBy: readonly (string | null)[]): PacketAbout {
  if (pa.state === "resolved") Object.freeze(pa.about);
  const shown = new Set<string>();
  for (const s of shownBy) {
    const k = s === null ? null : resolveVerificationKey(s.split("#")[0]!);
    if (k !== null) shown.add(keyMark(k));
  }
  DERIVED.set(Object.freeze(pa), { ruleHash, shown });
  return pa;
}

/** Whether `checkPacket` made this derivation (TM-29g (1)). `issueDecision` and `decidePerson` sign beside no other. */
export function isPacketDerivation(pa: unknown): pa is PacketAbout {
  return typeof pa === "object" && pa !== null && DERIVED.has(pa);
}

/**
 * TM-29h (5), ruled at the founder's delegation on 2026-12-12: why a decision may not be signed beside this derivation,
 * or null. It was made under the rule whose hash is `ruleHash`, and — when `holderKey` is given — the copy's holder key
 * is one the packet did not show: a copy shown at a door binds a fresh key made for that door, never the key the person
 * presented with (d62(d)3), so the door cannot join the copy to the packet's records.
 */
export function derivationProblem(pa: PacketAbout, use: { readonly ruleHash: string; readonly holderKey?: VerifyKey }): string | null {
  const f = typeof pa === "object" && pa !== null ? DERIVED.get(pa) : undefined;
  if (f === undefined) return "it was not made by checkPacket";
  if (f.ruleHash !== use.ruleHash) return "it was made under another rule than the decision's — check the packet under this rule";
  if (use.holderKey !== undefined && f.shown.has(keyMark(use.holderKey))) return "the copy's holder key is one the packet showed — bind a fresh key made for this door (d62(d)3)";
  return null;
}

/** What a kash-artifact presentation carried beside its record: the mandate its signing key holds, and the record's witness, unread (TM-29f (4), TM-29g (N1)). */
interface Beside {
  readonly mandate: DsseEnvelope;
  readonly witness?: unknown;
}

/**
 * Two spellings of one self-certifying key are one publisher (RW-19 B; A7-02's rule); otherwise the exact identifier — a `did:web` is its domain.
 * The one test of "the same party" for the derivation (publisher equals issuer) and for `readDecision`'s issuer binding (TM-29f (3)).
 */
export function samePublisher(publisher: string, issuer: string): boolean {
  const cp = canonicalSignerOf(publisher);
  const ci = canonicalSignerOf(issuer);
  if (cp !== null || ci !== null) return cp !== null && cp === ci;
  return publisher === issuer;
}

/**
 * TM-29 (ADR-0042): derive what the packet says the decision is about — from verified evidence
 * alone, at the rule's `about` path, so a desk never types it. Each verified receipt of the
 * rule's criterion must name a record **its own signer publishes** (publisher equals issuer):
 * a host's booking receipt can name the host's listing, never another's. One distinct record
 * resolves; none is missing; more than one, or an id the evidence cannot carry, is a conflict —
 * nothing here picks one, and the route answers `not-yet`, never a yes (Option R2).
 */
/** The time a record's signer states — `claimedAt`, a work record's `timestamp`, or an SD-JWT's `iat` — held against a mandate's dates. */
function claimedSecOf(claims: unknown): number | null {
  if (!isPlainObject(claims)) return null;
  for (const k of ["claimedAt", "timestamp"]) {
    const v = claims[k];
    if (typeof v === "string") {
      const ms = Date.parse(v);
      if (Number.isFinite(ms)) return Math.floor(ms / 1000);
    }
  }
  return typeof claims.iat === "number" && Number.isFinite(claims.iat) ? claims.iat : null;
}

const HEX64 = /^[0-9a-f]{64}$/;

/** TM-29g (N2): the bounds of `kash.mandate`'s scope this check reads — every one the format has today (a test holds them equal). */
const SCOPE_FIELDS_READ: readonly string[] = ["kinds", "outcomes", "dsts", "profiles", "references"];

/** A record's outcome in d91's words: a `kash.attestation`'s `outcome`, or a work record's `shape` (`accepted`). Null when it states none of the four. */
function outcomeOf(claims: Readonly<Record<string, unknown>>): AttestationOutcome | null {
  for (const k of ["outcome", "shape"]) {
    const v = claims[k];
    if (typeof v === "string" && (ATTESTATION_OUTCOMES as readonly string[]).includes(v)) return v as AttestationOutcome;
  }
  return null;
}

/**
 * TM-29g (N1): the time a record is held to against a mandate's dates — a final public witness's where the record
 * carries one that checks (d91(a): time comes from a witness, never the signer), else the time the record states. A
 * carried witness that does not check, or is of another record, is a problem: nothing beside a record is ignored.
 * One that checks and gives no final time (pending, or a token this desk cannot finish) leaves the stated time.
 */
async function recordTimeOf(view: ReceiptView, carried: unknown, reading: WitnessReading): Promise<{ readonly at: number; readonly by: string } | { readonly problem: string }> {
  const stated = claimedSecOf(view.claims);
  const unwitnessed = { problem: "this desk requires a witness's time for a record signed under a mandate, and none was carried beside it" };
  const statedTime = reading.required === true ? unwitnessed : stated === null ? { problem: "the record states no time to hold against the mandate's dates" } : { at: stated, by: "the record's stated time" };
  if (carried === undefined) return statedTime;
  if (!isPlainObject(carried) || typeof carried.salt !== "string" || !HEX64.test(carried.salt)) return { problem: "the witness beside it is not {inclusion, salt}" };
  const r = await verifyLogInclusion(carried.inclusion, reading);
  if (r.reason === "RUNTIME_CANNOT_CHECK") throw notJudged(); // the log's own key was not run, so nothing is said of the witness (KS-B3)
  if (!r.ok || r.entry === null) return { problem: `the witness beside it does not check (${r.reason ?? "unread"})` };
  if (r.entry.kind !== "attestation" || !HEX64.test(view.contentId) || r.entry.salted !== (await saltedRecordHash(carried.salt, view.contentId))) {
    return { problem: "the witness beside it is of another record" };
  }
  if (r.time !== null && r.time.state === "attested" && r.time.attestedAtUnix !== null) return { at: r.time.attestedAtUnix, by: "its witness's time" };
  return reading.required === true ? { problem: "this desk requires a witness's time for a record signed under a mandate, and the witness beside it has none yet" } : statedTime;
}

/**
 * TM-29f (4): whether a mandate presented beside a record makes its signer speak for `publisher` (d91(a)): a
 * `kash.mandate` that checks, whose principal is the publisher and signed it, to the very key that signed the
 * record, covering receipts (and the record's tag and profile, where its scope names them). A citation the record
 * itself carries (`mandate`, as `kash.attestation` writes it) must be this mandate exactly. Null when it does; else why not.
 *
 * TM-29g (N1): **in force at the desk's own time** (`nowSec`), and the record's time inside its dates too — a
 * witness's where the record carries one, else the time it states (never, at a desk that requires a witness: TM-29h). A mandate counts only while its principal's own
 * current status list, carried by the desk, shows its bit clear: no list of the principal's at its address, a list
 * past its cache time, or a bit set, and it does not count — the route then answers *not yet*, never a yes.
 */
async function mandateProblem(beside: Beside, publisher: string, signer: string, view: ReceiptView, statusLists: readonly StatusListReport[], nowSec: number, reading: WitnessReading): Promise<string | null> {
  const envelope = beside.mandate;
  if (envelope.payloadType !== MANDATE_DST) return `the mandate beside it is not a ${MANDATE_DST} envelope`;
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder().decode(base64ToBytes(envelope.payload)));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return "the mandate beside it does not read";
  }
  const m = checkMandate(json);
  if (!m.ok || m.body === null) return `the mandate beside it does not check (${m.faults.map((f) => f.code).join(", ")})`;
  const mb: MandateBody = m.body;
  if (!samePublisher(publisher, mb.principal)) return `the mandate beside it is not ${publisher}'s`;
  let v: Awaited<ReturnType<typeof verifyEnvelope>>;
  try {
    v = await verifyEnvelope(envelope, resolveVerificationKey);
  } catch (err) {
    rethrowIfOutOfRoom(err);
    // It throws for an envelope it cannot read, and whoever presents the record writes this one (KS-A1d). An engine that cannot run the key's algorithm has judged nothing.
    if (isAlgorithmUnsupported(err)) throw err;
    return "the mandate beside it does not read";
  }
  if (!v.verifiedKeyids.some((k) => samePublisher(mb.principal, k.split("#")[0]!))) return "the mandate's principal did not sign it";
  if (!samePublisher(mb.delegate.key, signer)) return "the mandate is to another key than the one that signed the record";
  // TM-29g (N2): every bound the scope names holds, as attest's own scope check reads a kash.attestation. A bound this
  // check does not know (a field a later format adds) covers nothing here: the mandate does not count.
  const s = mb.scope;
  const unread = Object.keys(s).filter((k) => !SCOPE_FIELDS_READ.includes(k));
  if (unread.length > 0) return `the mandate's scope names ${unread.join(", ")}, which this check does not read — so it covers nothing here`;
  const c = isPlainObject(view.claims) ? view.claims : {};
  // TM-29h (finding 2), ruled at the founder's delegation on 2026-12-12: the kinds are read against the record's own kind,
  // as attest's scope check reads a kash.attestation's — the kind it states, or a receipt where it states none.
  // The fresh read of TM-29h: only a kash.attestation's own kind is read, which attest holds to its outcome
  // (OUTCOME_FOR_KIND). Any other record is a receipt, and one that states another kind — which nothing holds it to —
  // is covered by no mandate.
  if (s.kinds !== undefined) {
    const stated = c.kind;
    if (view.type !== ATTESTATION_DST && stated !== undefined && stated !== "receipt") return "the record states a kind this check cannot hold it to — no mandate covers it";
    const kind = view.type === ATTESTATION_DST && typeof stated === "string" ? stated : "receipt";
    if (!(s.kinds as readonly string[]).includes(kind)) return `the mandate's scope does not cover ${kind === "receipt" ? "receipts" : kind}`;
  }
  if (s.outcomes !== undefined) {
    const o = outcomeOf(c);
    if (o === null || !s.outcomes.includes(o)) return o === null ? "the record states no outcome its mandate's scope could cover" : `the mandate's scope does not cover ${o}`;
  }
  if (s.dsts !== undefined && (view.type === null || !s.dsts.includes(view.type))) return "the mandate's scope does not cover this record's tag";
  if (s.profiles !== undefined) {
    const profile = typeof c.profile === "string" ? c.profile : isPlainObject(c.meta) && typeof c.meta.profile === "string" ? c.meta.profile : null;
    if (profile === null || !s.profiles.includes(profile)) return "the mandate's scope does not cover this record's profile";
  }
  if (s.references !== undefined) {
    const ref = isPlainObject(c.reference) ? c.reference : null;
    if (ref === null || !s.references.some((r) => r.kind === ref.kind && r.sha256 === ref.sha256)) return "the mandate's scope does not cover this record's reference";
  }
  const from = Date.parse(mb.dates.from) / 1000;
  const until = Date.parse(mb.dates.until) / 1000;
  if (!(nowSec >= from && nowSec < until)) return "the mandate is not in force at this desk's time";
  const t = await recordTimeOf(view, beside.witness, reading);
  if ("problem" in t) return t.problem;
  if (!(t.at >= from && t.at < until)) return `${t.by} is outside the mandate's dates`;
  const principals = statusLists.filter((l) => l.issuer !== null && samePublisher(mb.principal, l.issuer.split("#")[0]!));
  const st = checkStatus(mb.credentialStatus, principals, { nowSec });
  if (st.state === "unknown" || st.state === "no-status-entry") return "no current status list of its principal's for the mandate was carried — whether it was revoked cannot be read, so it does not count";
  if (st.state !== "not-revoked") return `the mandate is ${st.state} on its principal's status list`;
  if (st.stale) return "its principal's status list for the mandate is past its cache time — a newer one may say it was revoked";
  const cited = isPlainObject(view.claims) ? view.claims.mandate : undefined;
  if (cited !== undefined && (!isPlainObject(cited) || cited.id !== mb.id || cited.hash !== (await payloadSha256(envelope)))) return "the record cites another mandate than the one beside it";
  return null;
}

async function deriveAbout(
  body: ReadRule["body"],
  ruleHash: string,
  by: Readonly<Record<string, CheckedCriterion>>,
  problems: { queryId: string; why: string }[],
  mandates: ReadonlyMap<string, Beside>,
  ctx: ReadContext,
  reading: WitnessReading,
): Promise<PacketAbout> {
  const a = body.about;
  if (a === undefined) return { state: "none" };
  // TM-29h (the fresh read): a listing scoped to other rules does not count at this door.
  const listingFor = { reference: { id: body.id, hash: ruleHash } };
  const slot = by[a.criterion];
  const found = new Map<string, DecisionAbout>();
  let fault = false;
  // Receipts only (own words land there too): an issuer's predicate carries no record id, and
  // validateRule refuses a predicate on the about criterion (ABOUT_INVALID).
  for (const m of slot?.receipts ?? []) {
    const sel = selectClaim(m.view.claims, a.path);
    if (sel === null) continue; // carries nothing at the path — on a valid 1.5.0 rule this cannot match, so it contributes nothing
    const v = sel.value;
    if (typeof v !== "string" || !ABOUT_ID_PATTERN.test(v) || kindOf(v) !== a.kind) {
      problems.push({ queryId: m.queryId, why: `names no ${a.kind} at the rule's about path — not a public ${a.kind} id` });
      fault = true;
      continue;
    }
    const issuer = m.view.issuer === null ? null : m.view.issuer.split("#")[0]!;
    if (issuer === null || issuer === "") {
      problems.push({ queryId: m.queryId, why: `names a ${a.kind}, and no signer answers for it` });
      fault = true;
      continue;
    }
    // TM-29g (8), the founder's ruling of 2026-12-12: an own word is signed and presented by one key, which anyone can
    // mint, so "its signer publishes the record" proves nothing by itself. It names a record only when the desk
    // recognises that signer: listed for own words on a pinned trust list it carries — the host's book key under
    // Choice 1. A person's key made for one door is never listed, so a person's own word names nothing.
    if (m.queryId.endsWith(OWN_WORD_SUFFIX)) {
      const hit = findListing(issuer, OWN_WORD_VCT, ctx.trustLists ?? [], ctx.nowSec, listingFor);
      if (hit === null || !hit.pinned) {
        problems.push({ queryId: m.queryId, why: `names a ${a.kind} on its own word, and its signer is not listed for its own word on a trust list this desk pinned — an own word names a record only for an organisation the desk recognises` });
        fault = true;
        continue;
      }
    }
    // TM-29h (finding 4), ruled at the founder's delegation on 2026-12-12, as (8) was for own words: any key can be minted
    // for a packet, and a minted host's receipt naming its own listing proves nothing. A record names a record only when
    // the desk recognises its publisher — listed for this record's type on a trust list it pinned. The key that speaks for
    // the publisher is looked up: the signer when it is the publisher, else the publisher itself (its mandate is then read
    // below). A query's trusted issuers cannot say this: they check the signing key, which under a mandate is the seat's.
    const publisher = didOf(v);
    const speaker = samePublisher(publisher, issuer) ? (m.view.issuer as string) : publisher;
    const recognised = m.view.type === null ? null : findListing(speaker, m.view.type, ctx.trustLists ?? [], ctx.nowSec, listingFor);
    if (recognised === null || !recognised.pinned) {
      problems.push({ queryId: m.queryId, why: `names a ${a.kind} of ${publisher}, which no trust list this desk pinned lists for ${m.view.type ?? "this record's type"} — a record names a ${a.kind} only for a publisher the desk recognises` });
      fault = true;
      continue;
    }
    if (!samePublisher(publisher, issuer)) {
      // TM-29f (4): a key the publisher mandated speaks for it — the host's book or seat key (d91(a)).
      const beside = mandates.get(m.view.contentId);
      const why = beside === undefined ? "and no mandate from it was presented beside the record" : await mandateProblem(beside, didOf(v), issuer, m.view, ctx.statusLists ?? [], ctx.nowSec, reading);
      if (why !== null) {
        problems.push({ queryId: m.queryId, why: `names a ${a.kind} of ${didOf(v)}, which its own signer does not publish — a record speaks only for its publisher, ${why}` });
        fault = true;
        continue;
      }
    }
    found.set(v, { id: v });
  }
  if (fault) return { state: "conflict", why: "the packet names a record its evidence cannot carry — nothing was derived, and nothing automatic grants" };
  if (found.size === 0) return { state: "missing", why: `no verified evidence for ${a.criterion} names the ${a.kind} this decision would be about` };
  if (found.size > 1) return { state: "conflict", why: `the packet names ${found.size} ${a.kind}s — a decision is about one record, so send one per packet` };
  return { state: "resolved", about: [...found.values()][0]! };
}

async function artifactBindingProblem(
  q: DcqlCredentialQuery,
  view: ReceiptView,
  artifact: Readonly<Record<string, unknown>>,
  kb: string,
  request: Pick<RuleRequest, "client_id" | "nonce">,
  nowSec: number,
  maxKbAgeSec: number,
): Promise<string | null> {
  const jws = decodeJws(kb);
  if (jws === null || jws.header.typ !== ARTIFACT_KB_TYP) return "its binding does not read";
  const p = jws.payload;
  if (p.aud !== request.client_id) return "bound to another viewer";
  if (p.nonce !== request.nonce) return "bound to another request";
  if (p.artifact_sha256 !== view.id) return "its binding is for another record";
  // The binding's age is bounded (AU-3, A7-08): no time, or a time outside the window, does not count.
  if (typeof p.iat !== "number" || !Number.isFinite(p.iat)) return "its binding carries no time";
  if (Math.abs(nowSec - p.iat) > maxKbAgeSec) return "its binding is stale — made outside the window this desk accepts";
  const holder = artifactHolderOf(q, view, artifact);
  if (holder === null && q.meta?.holder === "countersigner") return "the record names no single countersigner to check its binding";
  const key = holder === null ? null : resolveVerificationKey(holder);
  if (key === null) return "the record names no holder key to check its binding";
  return (await verifyJws(jws, key)) ? null : "its binding is not signed by the record's holder";
}
