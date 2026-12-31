/**
 * A practice desk — a door, in a practice run. It publishes a rule signed with
 * its own key, sends the rule's request with a fresh nonce, checks what comes
 * back with `@kashscript/predicate` (offline, against its own pinned lists),
 * routes it, and hands its decision back as a receipt by OpenID4VCI: every
 * answered packet gets one single-use offer in the reply (`decision_offer`),
 * for the asking door's one copy, issued beside the packet's derivation to the
 * key the wallet proves at its credential endpoint (TM-29i). An automatic
 * decision is issued at once. A route to a person is answered `202` until a
 * person decides (`decide`), and the copy is then collected at the deferred
 * endpoint, to the same key. **Practice only.** It records only what a real
 * desk would see: a packet arrives; a no never does.
 *
 * A desk either publishes its own rule, or **adopts** another author's with its
 * own values within the rule's bounds (d85(b) rule 8): then it is the anchor —
 * its request carries the adoption, it routes under the adopted values, and
 * the decision is its own standing decision, issued by it (d85(d)).
 *
 * **It signs its requests (TM-29r, ADR-0046):** an OpenID4VP request object by
 * value under `decentralized_identifier:` with its own key's `did:key`, so
 * the package's tests run the real path. Its door is that full client
 * identifier (`clientId`), and it checks each answer against the claims it
 * signed. `unsignedRequest()` gives the form a door sent before, which the
 * engine's desk and Indusland's doors send until their own blocks.
 */

import { deriveDidKey, generateKeyPair, deriveDid, type KashKeyPair } from "@kashscript/identity-core";
import type { StatusListReport, TrustListReport } from "@kashscript/attest/holder";
import {
  artifactHolderOf,
  checkPacket,
  criterionQueries,
  KASH_ARTIFACT_FORMAT,
  decidePerson,
  decisionFromRoute,
  DECISION_VCT,
  DID_CLIENT_PREFIX,
  issueDecision,
  readAdoption,
  readRule,
  route,
  ruleRequest,
  signAdoption,
  signRule,
  signRuleRequest,
  type AdoptionBody,
  type DecisionBody,
  type PacketCheck,
  type ReadAdoption,
  type ReadRule,
  type RouteResult,
  type RuleBody,
  type RuleRequest,
  type SignedRuleRequest,
} from "@kashscript/predicate";
import { bytesToHex } from "../../crypto/bytes";
import type { Clock, HttpRequest, HttpResponse } from "../../platform";
import { PracticeIssuer } from "./issuer";
import { rethrowIfOutOfRoom } from "../../runtimes-own";
import { formOf, json } from "./network";

const DAY = 86_400;
/** How long a request this desk signs stands (its `exp`): an hour. */
const REQUEST_LIFE_SEC = 3_600;
const rand = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
const isoOf = (sec: number): string => new Date(sec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

export interface DeskReceived {
  readonly route: RouteResult;
  readonly check: PacketCheck;
  /** Every holder key the packet showed — for the assertion that two desks never see the same one. */
  readonly holderKeys: readonly string[];
}

/**
 * What the desk keeps of one answered packet for its offer: the check its copy is issued beside, the route, and the
 * decision — made at once when it is automatic, and by a person (`decide`) when the route goes to one.
 */
interface Ticket {
  readonly check: PacketCheck;
  readonly routed: RouteResult;
  readonly rule: ReadRule;
  readonly adoption: ReadAdoption | null;
  body: DecisionBody | null;
}

export class PracticeDesk {
  readonly did: string;
  /** Its door: `decentralized_identifier:` + its key's `did:key` — what a signed request names, and every copy is bound to (OpenID4VP §14.8). */
  readonly clientId: string;
  readonly received: DeskReceived[] = [];
  trustLists: readonly TrustListReport[] = [];
  statusLists: readonly StatusListReport[] = [];
  private rule: ReadRule | null = null;
  private adoption: ReadAdoption | null = null;
  private readonly pending = new Map<string, RuleRequest>();
  /** One per answered packet, in the order of `received`. */
  private readonly tickets: Ticket[] = [];

  private constructor(
    readonly origin: string,
    readonly name: string,
    private readonly key: KashKeyPair,
    private readonly now: Clock,
    private readonly issuer: PracticeIssuer,
    /** The deciding seat's own key: a person's decision names the seat's role, never the person. */
    private readonly seat: KashKeyPair,
  ) {
    this.did = deriveDid(key.publicKey);
    this.clientId = `${DID_CLIENT_PREFIX}${deriveDidKey({ type: "Ed25519", publicKey: key.publicKey })}`;
  }

  /** `deferredLifetimeSec`: how long a decision waiting on a person can still be collected (the issuer's default: 30 days). */
  static async create(opts: { origin: string; name: string; now: Clock; deferredLifetimeSec?: number }): Promise<PracticeDesk> {
    const key = await generateKeyPair();
    const seat = await generateKeyPair();
    const issuer = await PracticeIssuer.create({
      origin: opts.origin,
      name: opts.name,
      now: opts.now,
      key,
      ...(opts.deferredLifetimeSec !== undefined ? { deferredLifetimeSec: opts.deferredLifetimeSec } : {}),
      extra: {
        decision: {
          vct: DECISION_VCT,
          // One copy per answered packet: the asking door's (ADR-0044, Q3 and Q4).
          copies: 1,
          issue: async ({ holder, now, context, signer }) => {
            const t = context as Ticket;
            // A person has still to decide: the copy waits, and is collected at the deferred endpoint to the same key.
            if (t.body === null) return null;
            // Beside the packet's own derivation (TM-29f (1)), to the key the wallet proved here, which issueDecision
            // refuses if the packet showed it (TM-29h (5)); the asking door's copy, the one that names the record (TM-29h (6)).
            return issueDecision({
              body: t.body,
              rule: t.rule,
              ...(t.adoption !== null ? { adoption: t.adoption } : {}),
              issuer: signer,
              holderPublicKey: holder,
              iatUnix: now,
              expUnix: now + 365 * DAY,
              packetAbout: t.check.about,
              forAskingDoor: true,
            });
          },
        },
      },
    });
    return new PracticeDesk(opts.origin, opts.name, key, opts.now, issuer, seat);
  }

  private get signer() {
    return { keyid: this.did, privateKey: this.key.privateKey, publicKey: this.key.publicKey };
  }

  /** Every key a wallet proved it held at this desk's credential endpoint — for the assertion that each was made for its copy. */
  get provedKeys(): readonly string[] {
    return [...this.issuer.seenKeys];
  }

  /** Publish the door's rule — its author is this desk. */
  async publish(body: RuleBody): Promise<ReadRule> {
    this.rule = await readRule(await signRule(body, this.signer));
    this.adoption = null;
    return this.rule;
  }

  /**
   * Adopt another author's rule with this desk's own values, inside the rule's
   * bounds — signed by this desk as the anchor. Adopted now, reviewed within a
   * year, and ending no later than the rule.
   */
  async adopt(rule: ReadRule, slug: string, parameters: AdoptionBody["parameters"]): Promise<ReadAdoption> {
    const now = this.now();
    const renewBy = Math.min(now + 365 * DAY, Date.parse(rule.body.dates.renewBy) / 1000);
    const body: AdoptionBody = {
      id: `${this.did}/adoption/${slug}`,
      anchor: this.did,
      rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash },
      parameters,
      dates: { adopted: isoOf(now), renewBy: isoOf(renewBy), endsAt: rule.body.dates.endsAt },
      practice: true,
    };
    this.adoption = await readAdoption(await signAdoption(body, rule, this.signer), rule);
    this.rule = rule;
    return this.adoption;
  }

  /**
   * The rule's request, signed by this desk's own key (TM-29r): `{client_id, request}`, a request object by value with a
   * fresh nonce and state, standing an hour — from this desk as the anchor when it adopted the rule. It keeps the claims it
   * signed, to check the answer against.
   */
  async request(): Promise<SignedRuleRequest> {
    if (this.rule === null) throw new Error("publish or adopt a rule first");
    const now = this.now();
    const { request, claims } = await signRuleRequest(
      this.rule,
      { nonce: rand(), responseUri: `${this.origin}/door`, state: rand(), iatUnix: now, expUnix: now + REQUEST_LIFE_SEC, ...(this.adoption !== null ? { adoption: this.adoption } : {}) },
      this.signer,
    );
    this.pending.set(claims.state!, claims);
    return request;
  }

  /**
   * The rule's request unsigned, as a door sent it before TM-29r and as the engine's desk and Indusland's doors send it
   * until their own blocks: its `client_id` is the bare DID, and nothing ties its `response_uri` to the door (ADR-0046 §5).
   */
  unsignedRequest(): RuleRequest {
    if (this.rule === null) throw new Error("publish or adopt a rule first");
    const req = ruleRequest(this.rule, { nonce: rand(), responseUri: `${this.origin}/door`, state: rand(), ...(this.adoption !== null ? { adoption: this.adoption } : {}) });
    this.pending.set(req.state!, req);
    return req;
  }

  /**
   * Every holder key the packet showed: an SD-JWT's `cnf`, and a countersigned
   * record's holder as the query names it — read with predicate's
   * `artifactHolderOf`, the key its binding was checked against (KS-Q11).
   */
  private holderKeysOf(check: PacketCheck, vp: unknown): string[] {
    const rule = this.rule!;
    const token = typeof vp === "object" && vp !== null ? (vp as Record<string, unknown>) : {};
    const out: string[] = [];
    for (const c of rule.body.criteria) {
      const by = check.byCriterion[c.id];
      for (const m of by === undefined ? [] : [...by.receipts, ...by.predicates]) {
        if (m.view.holder !== null) {
          out.push(m.view.holder);
          continue;
        }
        if (m.view.format !== KASH_ARTIFACT_FORMAT) continue;
        const q = criterionQueries(rule.body, rule.hash, c).queries.find((x) => x.id === m.queryId);
        const list = token[m.queryId];
        const item = (Array.isArray(list) ? list : [list])[Number(m.view.ref.split("#")[1] ?? 0)] as { artifact?: Record<string, unknown> } | undefined;
        const holder = q === undefined || item?.artifact === undefined ? null : artifactHolderOf(q, m.view, item.artifact);
        if (holder !== null && !out.includes(holder)) out.push(holder);
      }
    }
    return out;
  }

  readonly handler = async (req: HttpRequest): Promise<HttpResponse> => {
    if (req.method === "POST" && new URL(req.url).pathname === "/door") return this.answer(req);
    return this.issuer.handler(req);
  };

  private async answer(req: HttpRequest): Promise<HttpResponse> {
    const form = formOf(req);
    const pending = this.pending.get(form.get("state") ?? "");
    if (pending === undefined || this.rule === null) return json(400, { error: "invalid_request" });
    this.pending.delete(form.get("state")!);
    let vp: unknown;
    try {
      vp = JSON.parse(form.get("vp_token") ?? "null");
    } catch (e) {
      rethrowIfOutOfRoom(e);
      return json(400, { error: "invalid_request" });
    }
    const now = this.now();
    const check = await checkPacket({ rule: this.rule, request: pending, vp_token: vp, ctx: { trustLists: this.trustLists, statusLists: this.statusLists }, asOf: now });
    const routed = await route(this.rule, check, { asOf: now, ...(this.adoption !== null ? { adoption: this.adoption } : {}) });
    const holderKeys = this.holderKeysOf(check, vp);
    this.received.push({ route: routed, check, holderKeys });
    const out: Record<string, unknown> = { route: routed.route, missing: routed.missing.map((m) => m.criterion), told: routed.told };
    // Every answered packet gets one single-use offer for its decision's one copy — at once when automatic, later when a person decides.
    const body = routed.route === "to-a-person" ? null : decisionFromRoute(routed, this.rule, { decidedAt: new Date(now * 1000).toISOString() });
    const ticket: Ticket = { check, routed, rule: this.rule, adoption: this.adoption, body };
    this.tickets.push(ticket);
    out.decision_offer = this.issuer.offer(["decision"], ticket);
    return json(200, out);
  }

  /**
   * A person at the desk decides the packet `received[index]` went to them with: a yes, or a no naming the criteria it
   * found unmet (by default, those the route found missing, else the first). Signed by the desk's seat and validated
   * like any other; its copy is then collected at the deferred endpoint, to the key the wallet proved when it answered.
   */
  async decide(index: number, outcome: "yes" | "no", opts: { readonly unmet?: readonly string[] } = {}): Promise<DecisionBody> {
    const t = this.tickets[index];
    if (t === undefined) throw new Error(`no packet ${index} at this desk`);
    if (t.body !== null) throw new Error("this packet is decided");
    const reason = t.rule.body.reasons.find((r) => r.outcome === outcome);
    if (reason === undefined) throw new Error(`this rule gives no reason for ${outcome}`);
    const missing = t.routed.missing.map((m) => m.criterion);
    const unmet = opts.unmet ?? (missing.length > 0 ? missing : [t.rule.body.criteria[0]!.id]);
    const seatDid = deriveDid(this.seat.publicKey);
    t.body = await decidePerson({
      rule: t.rule,
      ...(t.adoption !== null ? { adoption: t.adoption } : {}),
      outcome,
      reasons: [reason.code],
      fired: t.routed.fired,
      missing: outcome === "yes" ? [] : missing,
      reliedOn: t.routed.reliedOn,
      packetAbout: t.check.about,
      ...(outcome === "no" ? { refusal: { unmet, receiptsRead: true as const } } : {}),
      seat: { role: t.rule.body.decider.role, did: seatDid, signer: { privateKey: this.seat.privateKey, publicKey: this.seat.publicKey } },
      decidedAt: isoOf(this.now()),
    });
    return t.body;
  }
}
