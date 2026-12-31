/**
 * The decision receipt — `kash.decision@1.3.0` (its shape: `./decision-schema`)
 * — what comes back to the person (ECOSYSTEM d84(a): every decision is itself
 * a receipt the person keeps, naming the rule's version and its reasons).
 *
 * It is signed by the deciding organisation as itself (d62(d)2) — the rule's
 * author at its own door, or the anchor at a door it runs under its adoption
 * (d85(d)) — as an SD-JWT VC to the person's key for that desk. Visible: the
 * rule, the adoption if any, what the decision is about if its rule declares
 * one (TM-29), the outcome, and whether it was automatic. Selectively
 * disclosable: the reasons, the rows, the receipt hashes, who decided and when
 * — so the next door can read "yes, under rule X version 3" and nothing more.
 *
 * **Validation refuses** (P3, node rules 10–11):
 *   - an automatic `no` or `partial` — only a person refuses;
 *   - an automatic `yes` on a rule that binds, touches sensitive data, or keeps
 *     its yes for a person;
 *   - a refusal that names no unmet criterion, or whose decider did not confirm
 *     reading the receipts (the desk never pre-fills a refusal);
 *   - a reason not in the rule; a mismatched rule; anything but hashes in
 *     `reliedOn` — the closed schema has no room for a receipt's content;
 *   - an `about` the packet's verified evidence did not resolve, a yes or a
 *     partial without one under a rule that declares it, any `about` on a no
 *     or a not-yet (TM-29h (7): a refusal names no record), or any `about`
 *     under a rule that does not (`ABOUT_MISMATCH`, TM-29): the desk never
 *     types what a decision is about.
 */

import { canonicalize, isAlgorithmUnsupported, rethrowIfOutOfRoom } from "@kashscript/identity-core";
import { base64ToBytes, bytesToBase64Url } from "@kashscript/attest/ed25519";
import { verifyEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { notJudged } from "@kashscript/attest/errors";
import { checkMandate, MANDATE_DST, payloadSha256 } from "@kashscript/attest/attestation";
import { decodeJws, issueSdJwt, jwkOf, parseSdJwt, signJws, verifySdJwt, verifyJws, type JwsSigner } from "@kashscript/attest/sd-jwt";
import { makeKeyResolver, type KeyResolver } from "@kashscript/attest/holder";
import { resolveVerificationKey, type VerifyKey } from "@kashscript/attest/signing";
import { validate } from "@kashscript/lexicons/schema";
import type { DecisionOutcome } from "@kashscript/lexicons/extensions/door";
import { kindOf } from "@kashscript/lexicons/extensions/refs";
import type { ReadAdoption } from "./adoption";
import { KASH_DECISION_1_3_BODY_SCHEMA, KASH_DECISION_HEAD_SCHEMA, type DecisionAbout, type DecisionBody, type MandateCitation } from "./decision-schema";
import { derivationProblem, isPacketDerivation, samePublisher, type PacketAbout } from "./packet";
import type { ReadRule } from "./rule";
import type { RouteResult } from "./route";
import { DAY, DECISION_VCT } from "./constants";
import { utf8 } from "./utf8";

export type { DecisionOutcome } from "@kashscript/lexicons/extensions/door";
export {
  KASH_DECISION_BODY_SCHEMA,
  KASH_DECISION_ID,
  KASH_DECISION_LEXICON,
  KASH_DECISION_NSID,
  KASH_DECISION_1_2_BODY_SCHEMA,
  KASH_DECISION_1_2_ID,
  KASH_DECISION_1_2_LEXICON,
  KASH_DECISION_1_3_BODY_SCHEMA,
  KASH_DECISION_1_3_ID,
  KASH_DECISION_1_3_LEXICON,
  KASH_DECISION_HEAD_SCHEMA,
  ABOUT_ID_PATTERN,
  DECISION_ABOUT_SCHEMA,
  MANDATE_ID_PATTERN,
  type DecidedBy,
  type DecisionAbout,
  type DecisionBody,
  type MandateCitation,
} from "./decision-schema";

export type DecisionRefusalCode =
  | "SHAPE"
  | "RULE_MISMATCH"
  | "ADOPTION_MISMATCH"
  | "AUTOMATIC_REFUSAL"
  | "AUTOMATIC_YES_ON_BINDING"
  | "AUTOMATIC_YES_ON_SENSITIVE"
  | "AUTOMATIC_YES_NOT_STANDING"
  | "STANDING_MISMATCH"
  | "SEAT_SIGNATURE"
  | "REFUSAL_UNEXPLAINED"
  | "REASON_NOT_IN_RULE"
  | "NOT_YET_NAMES_NOTHING"
  | "ROWS"
  | "CONTEST_WINDOW"
  | "MANDATE_MISMATCH"
  | "ABOUT_MISMATCH";

export interface DecisionValidation {
  readonly ok: boolean;
  readonly refusals: readonly { readonly code: DecisionRefusalCode; readonly message: string }[];
  /** What could not be checked without more in hand — never a pass by silence (1.2.0: a cited mandate not presented). */
  readonly notChecked?: readonly string[];
}

/** A decision's outcome in d91's words, as a mandate's scope names outcomes. */
const OUTCOME_IN_D91: Readonly<Record<DecisionOutcome, "accepted" | "not-yet" | "refused">> = { yes: "accepted", "not-yet": "not-yet", no: "refused", partial: "refused" };

/** A cited mandate, presented beside the decision: the deciding organisation's, to this seat, covering this decision (d91(a), (f)). */
async function mandateProblems(envelope: DsseEnvelope, d: DecisionBody, decider: string): Promise<string[]> {
  const db = d.decidedBy;
  if (db.kind !== "person" || db.mandate === undefined) return ["a mandate is cited only by a person's decision"];
  const out: string[] = [];
  if (envelope?.payloadType !== MANDATE_DST) out.push(`it is not a ${MANDATE_DST} envelope`);
  let json: unknown = null;
  try {
    json = JSON.parse(new TextDecoder().decode(base64ToBytes(envelope.payload)));
  } catch (err) {
    rethrowIfOutOfRoom(err);
    return [...out, "its payload is not JSON"];
  }
  const m = checkMandate(json);
  if (!m.ok || m.body === null) return [...out, `it does not check: ${m.faults.map((f) => f.code).join(", ")}`];
  const mb = m.body;
  if (mb.id !== db.mandate.id || (await payloadSha256(envelope)) !== db.mandate.hash) out.push("it is not the mandate the decision cites — its id or its hash differs");
  if (mb.principal !== decider) out.push(`its principal is not the deciding organisation, ${decider}`);
  let signers: readonly string[] = [];
  try {
    signers = (await verifyEnvelope(envelope, resolveVerificationKey)).verifiedKeyids;
  } catch (err) {
    rethrowIfOutOfRoom(err);
    // An envelope that does not read carries nobody's signature (KS-A1d). An engine that cannot run the key's algorithm has judged nothing.
    if (isAlgorithmUnsupported(err)) throw err;
  }
  if (!signers.some((k) => k.split("#")[0] === decider)) out.push("the deciding organisation's signature on it does not check");
  if (mb.delegate.key !== db.seat) out.push("its delegate is not the deciding seat");
  if (mb.delegate.kind !== "seat") out.push("a decision is a person's: its mandate is a seat's (d91(f): a refusal carries a person-role signature, never a machine mandate)");
  if (mb.scope.kinds !== undefined && !mb.scope.kinds.includes("decision")) out.push("its scope does not cover decisions");
  if (mb.scope.outcomes !== undefined && !mb.scope.outcomes.includes(OUTCOME_IN_D91[d.outcome])) out.push(`its scope does not cover ${OUTCOME_IN_D91[d.outcome]}`);
  const at = Date.parse(d.decidedAt);
  if (!(at >= Date.parse(mb.dates.from) && at < Date.parse(mb.dates.until))) out.push("the decision's time is outside its dates");
  return out;
}

export const SEAT_JWS_TYP = "kash-decision-seat+jwt" as const;

/**
 * Every decision copy's `_sd` holds this many digests, real or decoy (RW-15; `specs/attestation/README.md` §3
 * G1): a refusal hides one claim more than a yes (`refusal`), and the array's length must not say which.
 */
export const DECISION_SD_SLOTS = 8;

/** The bytes a seat signs: the body, with the signature itself left out, in JCS. A cited mandate (1.2.0) is signed with it; without one the bytes are 1.1.0's. */
function seatPayload(body: DecisionBody): Record<string, unknown> {
  const db = body.decidedBy;
  const unsigned = { ...body, decidedBy: db.kind === "person" ? { kind: db.kind, role: db.role, seat: db.seat, ...(db.mandate !== undefined ? { mandate: db.mandate } : {}) } : db };
  return JSON.parse(canonicalize(unsigned)) as Record<string, unknown>;
}

async function seatSignatureOk(body: DecisionBody): Promise<boolean> {
  const db = body.decidedBy;
  if (db.kind !== "person") return false;
  const [h, empty, s] = db.signature.split(".");
  if (h === undefined || empty !== "" || s === undefined) return false;
  const p = bytesToBase64Url(utf8(JSON.stringify(seatPayload(body))));
  const jws = decodeJws(`${h}.${p}.${s}`);
  if (jws === null || jws.header.typ !== SEAT_JWS_TYP || jws.header.kid !== db.seat) return false;
  const key = resolveVerificationKey(db.seat);
  return key !== null && (await verifyJws(jws, key));
}

/**
 * Validate a decision against the rule it names — and, at an anchor's door, the
 * adoption it was made under: then the anchor is the one who decided, and an
 * automatic outcome is the anchor's standing decision (d85(d)).
 */
export async function validateDecision(
  body: unknown,
  rule: ReadRule,
  adoption?: ReadAdoption,
  opts: { readonly mandate?: DsseEnvelope; readonly about?: PacketAbout } = {},
): Promise<DecisionValidation> {
  const refusals: { code: DecisionRefusalCode; message: string }[] = [];
  const refuse = (code: DecisionRefusalCode, message: string): void => {
    refusals.push({ code, message });
  };
  // 1.3.0's shape: every 1.1.0 and 1.2.0 body is a 1.3.0 body, so all three validate here.
  const shape = validate<DecisionBody>(KASH_DECISION_1_3_BODY_SCHEMA, body);
  if (!shape.ok) {
    for (const e of shape.errors) refuse("SHAPE", `$.${e.path.join(".")}: ${e.message}`);
    return { ok: false, refusals };
  }
  const d = shape.value;
  const r = rule.body;
  if (d.rule.id !== r.id || d.rule.version !== r.version || d.rule.hash !== rule.hash) refuse("RULE_MISMATCH", "a decision names the exact rule, version and hash it was made under (node rule 11)");
  if (adoption === undefined && d.adoption !== undefined) refuse("ADOPTION_MISMATCH", "the decision names an adoption — check it against that adoption");
  if (adoption !== undefined && (d.adoption?.id !== adoption.body.id || d.adoption.hash !== adoption.hash)) refuse("ADOPTION_MISMATCH", "a decision at an anchor's door names the adoption it was made under, exactly");

  const standing = `standing:${adoption?.body.anchor ?? r.author}`;
  if (d.automatic) {
    if (d.outcome === "no" || d.outcome === "partial") refuse("AUTOMATIC_REFUSAL", "only a named person refuses or grants in part — a rule may say yes or not yet, never no (P3)");
    if (d.outcome === "yes" && r.outcome.binds) refuse("AUTOMATIC_YES_ON_BINDING", "a yes that binds the person is a named person's decision (P3)");
    if (d.outcome === "yes" && r.outcome.sensitive) refuse("AUTOMATIC_YES_ON_SENSITIVE", "a yes touching sensitive data is a named person's decision (P3)");
    if (d.outcome === "yes" && !r.outcome.automaticYes) refuse("AUTOMATIC_YES_NOT_STANDING", "the rule's author keeps the yes for a person — there is no standing yes to sign");
    if (d.decidedBy.kind !== "standing" || d.decidedBy.standing !== standing) refuse("STANDING_MISMATCH", `an automatic decision is signed as ${standing}`);
  } else {
    if (d.decidedBy.kind !== "person") refuse("STANDING_MISMATCH", "a decision a person made names their role and their seat's signature");
    else if (!(await seatSignatureOk(d))) refuse("SEAT_SIGNATURE", "the deciding seat's signature does not check");
  }
  // d91(a): a signature that is not the principal's own cites its mandate. The principal here is the
  // deciding organisation, so a cited mandate's id is under that DID. With the mandate presented beside the
  // decision, it is checked whole: the organisation's, to this seat, a seat's, covering this outcome, in force.
  // Without it, only the id is checked, and the result says so.
  const notChecked: string[] = [];
  const mandate = d.decidedBy.kind === "person" ? d.decidedBy.mandate : undefined;
  const decider = adoption?.body.anchor ?? r.author;
  if (mandate !== undefined && !mandate.id.startsWith(`${decider}/mandate/`)) refuse("MANDATE_MISMATCH", `a cited mandate is one the deciding organisation granted — its id is under ${decider}`);
  else if (mandate !== undefined && opts.mandate === undefined) notChecked.push("the cited mandate — not presented, so its delegate, scope and dates were not read");
  else if (mandate !== undefined && opts.mandate !== undefined) for (const p of await mandateProblems(opts.mandate, d, decider)) refuse("MANDATE_MISMATCH", `the cited mandate: ${p}`);

  // TM-29 (ADR-0042): what the decision is about. The rule declares it; the packet's verified
  // evidence derives it (`checkPacket`); the desk never types it. With the packet's derivation in
  // hand it is checked exactly; without it, what can be checked structurally is, and the result
  // says the rest was not (never a pass by silence).
  const ra = r.about;
  const ba = d.about;
  if (ra === undefined) {
    if (ba !== undefined) refuse("ABOUT_MISMATCH", "this rule declares no about (kash.rule@1.5.0) — its decisions name no record");
  } else {
    if (ba !== undefined && kindOf(ba.id) !== ra.kind) refuse("ABOUT_MISMATCH", `the decision names a record of another kind than the rule's ${ra.kind}`);
    if (ba !== undefined && ba.hash !== undefined) refuse("ABOUT_MISMATCH", "kash.rule@1.5.0 derives no record hash — a decision under it carries about.id alone");
    const grants = d.outcome === "yes" || d.outcome === "partial";
    if (ba === undefined && grants) {
      refuse("ABOUT_MISMATCH", `a yes or a partial under this rule names the ${ra.kind} it is about — the packet's own, never one typed in`);
    }
    // TM-29h (7), ruled at the founder's delegation on 2026-12-12: a refusal names no record (rule.md §1.3, d49). Only
    // what grants says which record it is about; a no or a not-yet names none, whatever the packet resolved.
    if (ba !== undefined && !grants) refuse("ABOUT_MISMATCH", `a ${d.outcome} names no record — only a yes or a partial says which ${ra.kind} it is about (d49)`);
    const pa = opts.about;
    if (pa === undefined) {
      if (grants) notChecked.push("about — the packet's derivation was not presented, so whether the evidence names this record was not checked");
    } else if (pa.state === "resolved") {
      if (grants && (ba === undefined || ba.id !== pa.about.id || ba.hash !== pa.about.hash)) {
        refuse("ABOUT_MISMATCH", `the packet's verified evidence resolved ${pa.about.id} — a yes or a partial on it names that record exactly`);
      }
    } else if (ba !== undefined) {
      // missing or conflict (or a derivation made against another rule): nothing resolved, so no decision names a record.
      refuse("ABOUT_MISMATCH", "the packet resolved no record, so no decision on it names one — a desk never types what the evidence did not say");
    }
  }

  if (d.outcome === "no" || d.outcome === "partial") {
    if (d.refusal === undefined || d.refusal.unmet.length === 0) refuse("REFUSAL_UNEXPLAINED", "a refusal or a partial grant names the criterion that was not met");
    if (d.refusal !== undefined && !d.refusal.unmet.every((u) => r.criteria.some((c) => c.id === u))) refuse("ROWS", "a refusal names criteria of this rule");
  } else if (d.refusal !== undefined) {
    refuse("ROWS", "only a refusal or a partial grant carries refusal");
  }

  for (const code of d.reasons) {
    const reason = r.reasons.find((x) => x.code === code);
    if (reason === undefined) refuse("REASON_NOT_IN_RULE", `${code} is not a reason this rule may give (node rule 11)`);
    else if (reason.outcome !== d.outcome) refuse("REASON_NOT_IN_RULE", `${code} is a reason for ${reason.outcome}, not ${d.outcome}`);
  }
  const known = new Set(r.criteria.map((c) => c.id));
  if (![...d.rows.fired, ...d.rows.missing].every((id) => known.has(id))) refuse("ROWS", "rows name criteria of this rule");
  if (d.outcome === "not-yet" && d.rows.missing.length === 0) refuse("NOT_YET_NAMES_NOTHING", "a not yet says what is missing");

  const window = Date.parse(d.contestUntil) - Date.parse(d.decidedAt);
  if (!(window >= r.contest.windowDays * DAY * 1000)) refuse("CONTEST_WINDOW", `the contest window is at least the rule's ${r.contest.windowDays} days`);
  return { ok: refusals.length === 0, refusals, ...(notChecked.length > 0 ? { notChecked } : {}) };
}

const isoOf = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** Draft the receipt for an automatic outcome. A route to a person has none — a person decides with `decidePerson`. */
export function decisionFromRoute(r: RouteResult, rule: ReadRule, opts: { readonly decidedAt: string }): DecisionBody {
  if (r.route === "to-a-person") throw new Error("a person decides this one — see decidePerson");
  // TM-29: the about is the route's, which is the packet's — never typed here. A route that says
  // automatic-yes while resolving none under a rule that declares about did not come from `route`
  // (Option R2 reads that criterion as unmet), so nothing is drafted on it.
  // TM-29h (7): only the yes names it — a not-yet names no record, even when the packet resolved one.
  const about = r.route === "automatic-yes" ? (r.about ?? null) : null;
  if (r.route === "automatic-yes" && rule.body.about !== undefined && about === null) {
    throw new Error("this rule's automatic yes names the record it is about, and this route resolved none — route the checked packet again");
  }
  const at = Date.parse(opts.decidedAt);
  return {
    rule: { id: rule.body.id, version: rule.body.version, hash: rule.hash },
    ...(r.adoption !== null ? { adoption: { id: r.adoption.id, hash: r.adoption.hash } } : {}),
    ...(about !== null ? { about } : {}),
    outcome: r.route === "automatic-yes" ? "yes" : "not-yet",
    reasons: [...r.reasons],
    rows: { fired: [...r.fired], missing: r.missing.map((m) => m.criterion) },
    reliedOn: [...r.reliedOn],
    decidedBy: { kind: "standing", standing: `standing:${r.adoption?.anchor ?? rule.body.author}` },
    automatic: true,
    decidedAt: isoOf(at),
    contestUntil: isoOf(at + rule.body.contest.windowDays * DAY * 1000),
    ...(rule.body.practice === true ? { practice: true } : {}),
  };
}

export interface PersonDecisionInput {
  readonly rule: ReadRule;
  /** The anchor's adoption, at a door it runs. */
  readonly adoption?: ReadAdoption;
  readonly outcome: DecisionOutcome;
  readonly reasons: readonly string[];
  readonly fired: readonly string[];
  readonly missing: readonly string[];
  readonly reliedOn: readonly string[];
  /**
   * TM-29f (1): the packet's derivation — `checkPacket`'s `about`, the object itself (TM-29g (1): one rebuilt from the route or from JSON is refused) — under a rule that
   * declares about. A yes or a partial copies its resolved record from here and from nowhere else; there is no
   * field for a typed about, and one passed is refused.
   */
  readonly packetAbout?: PacketAbout;
  /** For `no` and `partial`: the unmet criteria the decider chose, and their confirmation that they read the receipts. */
  readonly refusal?: { readonly unmet: readonly string[]; readonly receiptsRead: true };
  /** The deciding seat: its role and its own key. The receipt names the role, never the person. */
  readonly seat: { readonly role: string; readonly did: string; readonly signer: JwsSigner; readonly mandate?: MandateCitation };
  readonly decidedAt: string;
}

/** A named person's decision, signed by their seat's key. It is then validated like any other. */
export async function decidePerson(input: PersonDecisionInput): Promise<DecisionBody> {
  // TM-29: a person's decision carries the about their rule declares and the route resolved — never on
  // a rule without one, and a yes or a partial never without it. A no or a not-yet names none (TM-29h (7):
  // refusing names no record, d49), and validateDecision refuses one that does.
  // TM-29f (1): the record comes from the packet's derivation alone — a typed one is never signed.
  if ((input as { readonly about?: unknown }).about !== undefined) {
    throw new Error("a person's decision never takes a typed about — pass the packet's derivation (packetAbout), and the record it resolved is copied");
  }
  const ra = input.rule.body.about;
  const pa = input.packetAbout;
  // TM-29g (1): only the derivation checkPacket made — an object with the same fields, built by hand, is never one.
  if (pa !== undefined && !isPacketDerivation(pa)) throw new Error("a person's decision takes the derivation checkPacket made (packetAbout), never one built by hand — check the packet again");
  // TM-29h (5): and one made under this rule — a derivation checked under another names what that rule's evidence said.
  const under = pa === undefined ? null : derivationProblem(pa, { ruleHash: input.rule.hash });
  if (under !== null) throw new Error(`a person's decision takes the derivation checkPacket made under its own rule: ${under}`);
  if (ra === undefined && pa !== undefined && pa.state !== "none") throw new Error("this rule declares no about (kash.rule@1.5.0) — its decisions name no record");
  let about: DecisionAbout | undefined;
  if (ra !== undefined && (input.outcome === "yes" || input.outcome === "partial")) {
    if (pa === undefined || pa.state !== "resolved") {
      throw new Error(`a yes or a partial under this rule names the ${ra.kind} it is about — pass the packet's derivation, which must have resolved one record`);
    }
    about = pa.about.hash !== undefined ? { id: pa.about.id, hash: pa.about.hash } : { id: pa.about.id };
  }
  const at = Date.parse(input.decidedAt);
  const draft: DecisionBody = {
    rule: { id: input.rule.body.id, version: input.rule.body.version, hash: input.rule.hash },
    ...(input.adoption !== undefined ? { adoption: { id: input.adoption.body.id, hash: input.adoption.hash } } : {}),
    ...(about !== undefined ? { about } : {}),
    outcome: input.outcome,
    reasons: [...input.reasons],
    rows: { fired: [...input.fired], missing: [...input.missing] },
    reliedOn: [...input.reliedOn],
    decidedBy: { kind: "person", role: input.seat.role, seat: input.seat.did, signature: "", ...(input.seat.mandate !== undefined ? { mandate: input.seat.mandate } : {}) },
    automatic: false,
    ...(input.refusal !== undefined ? { refusal: { unmet: [...input.refusal.unmet], receiptsRead: input.refusal.receiptsRead } } : {}),
    decidedAt: isoOf(at),
    contestUntil: isoOf(at + input.rule.body.contest.windowDays * DAY * 1000),
    ...(input.rule.body.practice === true ? { practice: true } : {}),
  };
  const compact = await signJws({ typ: SEAT_JWS_TYP, kid: input.seat.did }, seatPayload(draft), input.seat.signer);
  const [h, , s] = compact.split(".");
  return { ...draft, decidedBy: { kind: "person", role: input.seat.role, seat: input.seat.did, signature: `${h}..${s}`, ...(input.seat.mandate !== undefined ? { mandate: input.seat.mandate } : {}) } };
}

export class DecisionError extends Error {
  constructor(
    message: string,
    readonly refusals: DecisionValidation["refusals"] = [],
  ) {
    super(message);
    this.name = "DecisionError";
  }
}

/**
 * Issue a valid decision to the person, as the deciding organisation — the
 * rule's author, or the anchor whose adoption the door ran. One copy per call;
 * ask for as many as the person needs.
 */
export async function issueDecision(input: {
  readonly body: DecisionBody;
  readonly rule: ReadRule;
  readonly adoption?: ReadAdoption;
  readonly issuer: JwsSigner & { readonly did: string };
  /**
   * The person's key for this copy. TM-29h (5): beside a packet's derivation, a fresh key made for the door the copy is
   * shown at — never one the packet showed, which is refused (d62(d)3).
   */
  readonly holderPublicKey: VerifyKey;
  readonly iatUnix: number;
  readonly expUnix: number;
  /**
   * TM-29f (1): the packet's derivation (`checkPacket`'s `about`). Required whenever the body names an about:
   * the decision is checked against it exactly, so a desk can sign only the record the evidence resolved.
   */
  readonly packetAbout?: PacketAbout;
  /**
   * TM-29h (6), ruled at the founder's delegation on 2026-12-12: the copy for the door that asked — the one whose rule
   * names the record — and only it carries the decision's `about`, in its visible head. Every other copy is made without
   * it (d91: a door reads one copy, made for it alone; d27: predicates, not data), so no other door learns which record
   * the person's yes was about. That copy's `decidedBy` names the seat's role and key without its signature, which covers
   * the record and would let a door test each listing against it.
   */
  readonly forAskingDoor?: boolean;
  /** Default: `_sd` padded to {@link DECISION_SD_SLOTS} digests, so a yes and a no have one shape (RW-15). */
  readonly decoys?: number;
}): Promise<string> {
  // TM-29g (1): a derivation is checkPacket's own, or it is refused — one built by hand would let a desk type the record.
  if (input.packetAbout !== undefined && !isPacketDerivation(input.packetAbout)) {
    throw new DecisionError("the derivation beside the decision is not one checkPacket made — a desk never builds what a decision is about", [
      { code: "ABOUT_MISMATCH", message: "packetAbout was not made by checkPacket" },
    ]);
  }
  // TM-29h (5): made under this decision's rule, and the copy binds a key the packet did not show.
  const misuse = input.packetAbout === undefined ? null : derivationProblem(input.packetAbout, { ruleHash: input.rule.hash, holderKey: input.holderPublicKey });
  if (misuse !== null) {
    throw new DecisionError(`the derivation beside the decision cannot carry this copy: ${misuse}`, [{ code: "ABOUT_MISMATCH", message: misuse }]);
  }
  const named = typeof input.body === "object" && input.body !== null && (input.body as { readonly about?: unknown }).about !== undefined;
  if (named && input.packetAbout === undefined) {
    throw new DecisionError("an about is signed only beside the packet's derivation it came from (packetAbout) — a desk never types what a decision is about", [
      { code: "ABOUT_MISMATCH", message: "the packet's derivation was not presented to the issuer" },
    ]);
  }
  const v = await validateDecision(input.body, input.rule, input.adoption, input.packetAbout !== undefined ? { about: input.packetAbout } : {});
  if (!v.ok) throw new DecisionError(`the decision does not validate: ${v.refusals.map((r) => r.code).join(", ")}`, v.refusals);
  const decider = input.adoption?.body.anchor ?? input.rule.body.author;
  if (input.issuer.did !== decider) {
    throw new DecisionError(input.adoption === undefined ? "a decision is signed by the organisation whose rule it applies" : "a decision under an adoption is signed by the anchor that adopted the rule");
  }
  // TM-29f (10): both dates are days — `exp = now + N` would otherwise carry the exact second of issue, which a host
  // could match to a delivery. A copy that would not outlive the day it is issued is not made.
  const iat = input.iatUnix - (input.iatUnix % DAY);
  const exp = input.expUnix - (input.expUnix % DAY);
  if (!(exp > iat)) throw new DecisionError("a decision copy lives at least to the end of the day it is issued — its exp is floored to the day, as its iat is");
  const b = input.body;
  // TM-29h (6), closed after the fresh read: a person's seat signs the body with its `about`, so a copy that withholds the
  // record must withhold the signature too — or the door it is shown at could try each listing until one checks. That
  // copy names the seat's role and key; only the asking door's copy can re-check the signature.
  const withheld = b.about !== undefined && input.forAskingDoor !== true;
  const decidedBy =
    withheld && b.decidedBy.kind === "person"
      ? { kind: b.decidedBy.kind, role: b.decidedBy.role, seat: b.decidedBy.seat, ...(b.decidedBy.mandate !== undefined ? { mandate: b.decidedBy.mandate } : {}) }
      : b.decidedBy;
  const sdProperties = {
    reasons: b.reasons,
    rows: b.rows,
    reliedOn: b.reliedOn,
    decidedBy,
    decidedAt: b.decidedAt,
    contestUntil: b.contestUntil,
    ...(b.refusal !== undefined ? { refusal: b.refusal } : {}),
  };
  return issueSdJwt({
    header: { kid: input.issuer.did },
    claims: {
      iss: input.issuer.did,
      iat,
      exp,
      vct: DECISION_VCT,
      cnf: { jwk: jwkOf(input.holderPublicKey) },
      // The visible head (RW-15's shape): since 1.3.0 the about rides it too, so no presentation can strip what the decision is about —
      // in the asking door's copy alone (TM-29h (6)).
      decision: {
        rule: b.rule,
        ...(b.adoption !== undefined ? { adoption: b.adoption } : {}),
        ...(b.about !== undefined && input.forAskingDoor === true ? { about: b.about } : {}),
        outcome: b.outcome,
        automatic: b.automatic,
        ...(b.practice === true ? { practice: true } : {}),
      },
    },
    sdProperties,
    decoys: input.decoys ?? Math.max(1, DECISION_SD_SLOTS - Object.keys(sdProperties).length),
    signer: input.issuer,
  });
}

export interface ReadDecision {
  readonly ok: boolean;
  readonly issuer: string | null;
  readonly holder: string | null;
  /** Always the rule, the adoption if any, the about if any (1.3.0), the outcome and `automatic`; the rest only as far as the holder disclosed it. */
  readonly decision: Partial<DecisionBody> & Pick<DecisionBody, "rule" | "outcome" | "automatic">;
  readonly disclosed: readonly string[];
  readonly notes: readonly string[];
}

/** The visible head's keys (RW-15's shape; `about` since 1.3.0). A disclosure under one of these names never shadows the head (TM-29). */
const HEAD_KEYS: ReadonlySet<string> = new Set(["rule", "adoption", "about", "outcome", "automatic", "practice"]);

/**
 * What binds the copy's issuer to the rule its head names (TM-29f (3)): the head names exactly this rule (and
 * this adoption, at an anchor's door), the issuer is the deciding organisation — the anchor, or the rule's
 * author — under any spelling of its key, and an `about` is of the rule's declared kind, only under a rule
 * that declares one, and only on a yes or a partial (TM-29h (7)). Empty when it binds.
 */
function bindingProblems(head: Record<string, unknown>, issuer: string | null, rule: ReadRule, adoption: ReadAdoption | undefined): string[] {
  const out: string[] = [];
  const h = head as unknown as Pick<DecisionBody, "rule" | "adoption" | "about">;
  if (h.rule.id !== rule.body.id || h.rule.version !== rule.body.version || h.rule.hash !== rule.hash) out.push("its head names another rule, version or hash than the one it was read against");
  if (adoption === undefined && h.adoption !== undefined) out.push("its head names an adoption — read it against that adoption");
  if (adoption !== undefined && (h.adoption?.id !== adoption.body.id || h.adoption.hash !== adoption.hash)) out.push("its head does not name the adoption it was read against");
  if (adoption !== undefined && (adoption.body.rule.id !== rule.body.id || adoption.body.rule.version !== rule.body.version || adoption.body.rule.hash !== rule.hash)) out.push("the adoption is of another rule");
  const decider = adoption?.body.anchor ?? rule.body.author;
  if (issuer === null || !samePublisher(decider, issuer.split("#")[0]!)) out.push(`its issuer is not the deciding organisation, ${decider} — anyone's key can sign a head naming a rule`);
  const ra = rule.body.about;
  if (h.about !== undefined && ra === undefined) out.push("its head names a record, under a rule that declares no about");
  if (h.about !== undefined && ra !== undefined && kindOf(h.about.id) !== ra.kind) out.push(`its head names a record of another kind than the rule's ${ra.kind}`);
  // TM-29h (7): a refusal names no record — a head that names one on a no or a not-yet is not a conforming issuer's.
  const o = (head as { readonly outcome?: unknown }).outcome;
  if (h.about !== undefined && (o === "no" || o === "not-yet")) out.push(`its head names a record on a ${o} — only a yes or a partial says which record it is about`);
  return out;
}

/**
 * Read a decision receipt — held or presented — offline.
 *
 * **Bound, or not ok (TM-29f (3)).** A copy reads `ok` only when its signature checks, its head is in the closed
 * shape ({@link KASH_DECISION_HEAD_SCHEMA}), and the caller bound it to the rule it names — `rule`, and `adoption`
 * at an anchor's door — so that its issuer is the deciding organisation. Without `rule`, the copy is still read
 * for what it shows, and `ok` is false: a head naming a rule is something any key can sign.
 *
 * Null is what is no decision at all. Two things come through as errors, for a runtime that judged nothing:
 * identity-core's `ALG_UNAVAILABLE`, where it cannot run a key's algorithm (KS-B3), and its own failure to make room
 * (KS-B2). A caller that holds the only copy keeps it on either.
 */
export async function readDecision(
  sdJwt: string,
  opts: {
    readonly nowSec: number;
    readonly resolveKey?: KeyResolver;
    readonly presentedTo?: { readonly audience: string; readonly nonce: string };
    /** The rule the head names — the issuer is bound to its author, or to the adoption's anchor. */
    readonly rule?: ReadRule;
    readonly adoption?: ReadAdoption;
  },
): Promise<ReadDecision | null> {
  const resolveKey = opts.resolveKey ?? makeKeyResolver(new Map(), new Map());
  // Presented: bound to this verifier's audience and nonce, fresh (attest 0.3.0, KS-Q4). Held: as held.
  const sd =
    opts.presentedTo !== undefined
      ? await verifySdJwt(sdJwt, { resolveKey, requireKeyBinding: true, nowSec: opts.nowSec, audience: opts.presentedTo.audience, nonce: opts.presentedTo.nonce })
      : await verifySdJwt(sdJwt, { resolveKey, requireKeyBinding: false, nowSec: opts.nowSec });
  if (sd.reason === "RUNTIME_CANNOT_CHECK") throw notJudged(); // not read, so not said to be no decision
  const c = sd.claims;
  const head = c?.decision as Pick<DecisionBody, "rule" | "outcome" | "automatic"> | undefined;
  if (sd.vct !== DECISION_VCT || c === null || head === undefined) return null;
  // TM-29f (9): attest expands disclosures recursively, so a non-conforming issuer could hide a head key behind a
  // `_sd` nested inside the `decision` claim — past HEAD_KEYS, which reads top-level names — and a holder could then
  // strip it. The head is the issuer's floor: nothing inside it is ever a disclosure.
  const inHead = sd.disclosed.filter((d) => d.path[0] === "decision");
  const disclosed = sd.disclosed.filter((d) => d.path[0] !== "decision").map((d) => String(d.path[0]));
  const decision: Record<string, unknown> = { ...head };
  const notes = [...sd.notes];
  for (const d of inHead) notes.push(`a disclosure sits inside the visible head (${d.path.join(".")}) — the head is never selectively disclosable, so this copy is not a conforming issuer's`);
  // Withheld, a nested disclosure leaves no trace in the expanded claims (attest drops `_sd` at every level): read
  // the issuer-signed head itself for one.
  const signedHead = (() => {
    const p = parseSdJwt(sdJwt);
    const j = p === null ? null : decodeJws(p.issuerJwt);
    return j === null ? null : j.payload.decision;
  })();
  const digestsInHead = typeof signedHead === "object" && signedHead !== null && JSON.stringify(signedHead).match(/"(?:_sd|\.\.\.)":/) !== null;
  if (digestsInHead && inHead.length === 0) notes.push("the issuer-signed head carries selective-disclosure digests inside it — the head is never selectively disclosable, so this copy is not a conforming issuer's");
  for (const k of disclosed) {
    // The visible head is the issuer's floor (RW-15): a disclosure never shadows it (TM-29) — an honest
    // issuer writes no disclosure under these names, so one here is someone else's forgery.
    if (HEAD_KEYS.has(k)) {
      notes.push(`a disclosure is named ${k}, which is the visible head's — not read`);
      continue;
    }
    decision[k] = c[k];
  }
  let bound = inHead.length === 0 && !digestsInHead;
  const shape = validate(KASH_DECISION_HEAD_SCHEMA, head);
  if (!shape.ok) {
    bound = false;
    for (const e of shape.errors) notes.push(`its head is outside the closed shape — $.decision.${e.path.join(".")}: ${e.message}`);
  } else if (opts.rule === undefined) {
    bound = false;
    notes.push("not bound to a rule — pass the rule it names (and the adoption, at an anchor's door): a head naming a rule is something any key can sign");
  } else {
    for (const p of bindingProblems(head as unknown as Record<string, unknown>, sd.issuer, opts.rule, opts.adoption)) {
      bound = false;
      notes.push(p);
    }
  }
  return { ok: sd.ok && bound, issuer: sd.issuer, holder: sd.holder, decision: decision as ReadDecision["decision"], disclosed, notes };
}
