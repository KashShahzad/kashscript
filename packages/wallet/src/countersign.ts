/**
 * Accepting a receipt — the person's own half of a record two sides sign (KS-W2; d26, d41: two signatures or it is not
 * proof). An issuer signs a record and asks; the person reads what is asked and signs with their key for that issuer and
 * no other. attest defines both halves and is what a stranger checks them with, with no wallet.
 *
 * - **open** — reads a request and the record it is about, checks both, and answers a view: who asks, the words, the
 *   record, until when. It signs nothing, writes nothing and reaches no network. Every refusal has its own word.
 * - **accept** — the person's yes, to a view this wallet made and nobody changed. Their choice about the place comes
 *   first: unanswered or off, nothing is signed and nothing is left behind. Then every check again, and two signatures
 *   with the key for that one place: over the exact bytes the issuer signed, and over an acceptance bound to its
 *   request. One record is signed once. attest reads the whole as signed by both before anyone is handed it, and it is
 *   kept: the log's line first, then the record, bare.
 * - **signed** — what this wallet accepted for a request, found again after a restart. It only reads.
 * - **send** — posts what is kept to the address its own request names, on the place's own origin, or nowhere. One that
 *   may not have arrived says so, and can be sent again byte for byte.
 *
 * There is no call for declining: declining is not signing, and nothing says that a view was opened (d49).
 */

import {
  COUNTERSIGN_BUNDLE_FORMAT,
  countersignRequestDigest,
  DST_COUNTERSIGN_ACCEPTANCE,
  verifyCountersignBundle,
  type CountersignAcceptanceBody,
  type CountersignBundle,
  type SignedCountersignAcceptance,
  type SignedCountersignRequest,
} from "@kashscript/attest/countersign";
import { pae, verifyEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { lookupListing } from "@kashscript/attest/holder";
import { signBytes } from "@kashscript/attest/signing";
import { canonicalize, isAlgorithmUnsupported, signEventWith } from "@kashscript/identity-core";
import { checkArtifact, isPractice, practiceWords, senderWords } from "./check";
import { readIfItCan, type JsonResponse, type WalletCore } from "./core";
import { acceptorOf, addressNamed, besideKey, COUNTERSIGNABLE_PAYLOAD_TYPES, nameOf, plainWords, readRecord, readRequest, saysOneOf, type ReadRecord } from "./countersign-read";
import { bytesToBase64 } from "./crypto/bytes";
import { isWalletError, WalletError } from "./errors";
import { oneNameOf } from "./keys";
import { again, agreed, sure } from "./readings";
import type { HeldEntry } from "./records";
import { namedBy, type ProofChoice, type Relationship } from "./relationships";
import { mustBeJudged, rethrowIfOutOfRoom } from "./runtimes-own";

/** What a request to accept a record says, checked, in the wallet's own copy. */
export interface CountersignView {
  /** Who asks: the key that signed the request and the record, by its one name. */
  readonly requester: string;
  /** What `proof.set` takes for this place: the wallet's own name for it, or the requester's where there is none yet. */
  readonly counterparty: string;
  /** The place as the wallet knows it, or null: the wallet has nothing with this party yet. */
  readonly relationship: { readonly counterparty: string; readonly label: string } | null;
  /** Whether a list the person pinned names the requester for this kind of record. */
  readonly listed: boolean;
  /** What the person would sign for, word for word. */
  readonly statement: string;
  /** The lines the requester signed beside it, to be read before signing. */
  readonly lines: readonly { readonly label: string; readonly value: string }[];
  readonly context: string;
  /** The rest of what the request signs, which no one reads as words: its id, its nonce, and its own spelling of the requester. */
  readonly request: { readonly id: string; readonly nonce: string; readonly requesterDid: string; readonly digestSha256: string };
  readonly record: {
    readonly payloadType: string;
    readonly digestSha256: string;
    /** Who signed it already, as it names them. */
    readonly signers: readonly string[];
    /** The record as it was signed, and what it says: the two say the same (`readJsonText`). */
    readonly text: string;
    readonly payload: Readonly<Record<string, unknown>>;
  };
  /** When it may be signed, both ends counted in. */
  readonly window: { readonly fromUnix: number; readonly untilUnix: number };
  /** The person's choice about keeping records with this place. `unset`: ask it before `accept`. */
  readonly proof: ProofChoice;
  /** Where `send` would post the acceptance: the address the request signs. Null: it goes nowhere from here, and the app hands it over. */
  readonly sendsTo: string | null;
  /** Where the requester says it publishes withdrawals. Named, never fetched. */
  readonly withdrawalFeed: string | null;
  /**
   * What would be signed here is practice, not a real-world fact: the record says so, a pinned list puts the requester's
   * key at grade 0, or this wallet's own keys are practice keys. `words` says so too.
   */
  readonly practice: boolean;
  /** Sentences to show with it: whether they are on the person's list, and practice when it is. */
  readonly words: readonly string[];
  /** What a signature here does not show. Always present. */
  readonly notProven: string;
}

export type CountersignResult =
  /** The person has not chosen whether to keep records with this place: ask, `proof.set`, and call again with the same view. */
  | { readonly status: "needs-choice"; readonly counterparty: string }
  /** They chose not to. Nothing was signed. */
  | { readonly status: "off" }
  | {
      readonly status: "signed";
      /** The slot of the record kept here, signed by both (`records.get`). */
      readonly slot: string;
      /** What the issuer takes: its request as it signed it, the acceptance, and the record with both signatures. */
      readonly body: { readonly request: SignedCountersignRequest; readonly acceptance: SignedCountersignAcceptance; readonly envelope: DsseEnvelope };
      /** The key that signed: the only name the requester knows the person by. */
      readonly countersignerDid: string;
      readonly counterparty: string;
      /** Practice, as `check` marks the record kept. */
      readonly practice: boolean;
      /** Where `send` posts it, or null: nowhere from here. */
      readonly sendsTo: string | null;
      /** `unconfirmed` once `send` let it go, `confirmed` once they answered with a yes, or null: this wallet has not sent it. */
      readonly sent: "unconfirmed" | "confirmed" | null;
    };

export type CountersignSendResult =
  | { readonly status: "needs-choice"; readonly counterparty: string }
  | { readonly status: "off" }
  /** They answered with a yes: that it arrived, never that they admitted it. `answer` is theirs, read as JSON, or null where it is none, or this device had no memory to read it. */
  | { readonly status: "sent"; readonly answer: unknown };

type Accepted = Extract<CountersignResult, { readonly status: "signed" }>;

/** The log's word for a request to accept a record, where an ask has its key. */
export const COUNTERSIGN_ASK = "countersign-request";

/** Everything the checks found, from the wallet's own copy. */
interface Checked {
  readonly request: SignedCountersignRequest;
  readonly record: ReadRecord;
  readonly requestDigest: string;
  readonly requester: string;
  readonly place: Relationship | null;
}

/** A view this wallet made: what it said then, and the wallet's own copy of what it was made from, each as a text. */
interface Made {
  readonly said: string;
  readonly requester: string;
  readonly counterparty: string;
  readonly request: string;
  readonly requestDigest: string;
  readonly record: string;
  readonly recordDigest: string;
}

/** What a person signed for one request and this wallet has still to keep: as a text, as it is kept. */
interface Unkept {
  readonly bundle: string;
  readonly requester: string;
  readonly keyId: string;
  readonly counterparty: string;
}

/** A record kept here that this wallet accepted, which of its acceptances is this wallet's, and whether it was sent. */
interface Kept extends Pick<HeldEntry, "slot"> {
  readonly bundle: CountersignBundle;
  readonly mine: SignedCountersignAcceptance;
  readonly sent: "unconfirmed" | "confirmed" | null;
}

/** What a view says, as one text, or null when it cannot be written down: such a view is not as the wallet made it. */
function saidOf(view: CountersignView): string | null {
  try {
    return JSON.stringify(view);
  } catch {
    return null;
  }
}

/** What must still be so when the person signs: all a view says, but for their own choice and the name they gave the place. */
const standing = (view: CountersignView): string => JSON.stringify({ ...view, proof: null, relationship: null });

/** What the person's choice about a place answers, or null when they keep records with it. */
function unlessOn(place: Relationship | null, counterparty: string): Exclude<CountersignResult, Accepted> | null {
  if (place?.proof === "on") return null;
  return place?.proof === "off" ? { status: "off" } : { status: "needs-choice", counterparty };
}

/** Where a request's acceptance goes from here: the address it names, on the place's own origin where the wallet knows the place by one. */
function sendsTo(request: SignedCountersignRequest, place: Relationship | null): string | null {
  const address = addressNamed(request);
  const elsewhere = place !== null && place.counterparty.startsWith("https://") && place.counterparty !== address?.origin;
  return address === null || elsewhere ? null : address.href;
}

/** What the issuer takes, read from what is kept. */
const bodyFor = ({ bundle: { request, subject }, mine }: Kept): Accepted["body"] => ({ request, acceptance: mine, envelope: subject });

/** A request outside its window, both ends counted in, is refused by its own word. */
function holdToWindow({ body }: SignedCountersignRequest, now: number): number {
  if (now < body.issuedAtUnix) throw new WalletError("REQUEST_NOT_YET_VALID");
  if (now > body.expiresAtUnix) throw new WalletError("REQUEST_EXPIRED");
  return now;
}

/** The slot an app's result names, whatever it handed over. */
function slotOf(result: unknown): string | null {
  try {
    const { slot } = result as { readonly slot?: unknown };
    return typeof slot === "string" ? slot : null;
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
}

/**
 * Whether an acceptance in a kept record was made by the key it names, over that record and for its request. An attest
 * before `0.3.0-alpha.14` answered with a bundle's first fault alone, so a phone may hold one that was withdrawn with
 * anything behind its first acceptance: a name anyone could write there, with no signature of theirs. So this one is
 * read alone, whatever the bundle's own answer is. One withdrawn before it was made was still made.
 */
async function wasMade({ bundle, mine }: Kept): Promise<boolean> {
  const { ok, reason, notes } = await verifyCountersignBundle({ ...bundle, acceptances: [mine] });
  mustBeJudged([reason], notes[0]);
  return ok || reason === "WITHDRAWN_BEFORE_SIGNING";
}

const openAgain = (why: string): WalletError => new WalletError("REQUEST_INVALID", `${why}: open the request again`);

export class Countersign {
  /** Every view this wallet made. Only one unchanged since is signed for, never an app's own copy. */
  private readonly made = new WeakMap<CountersignView, Made>();
  /**
   * What was signed and is not kept yet, by the digest of the request it answers: a store may refuse the keeping, and
   * the next `accept` finishes with this, so one request never gets a second, different acceptance.
   */
  private readonly unkept = new Map<string, Unkept>();
  /** The last of the acceptances under way for each record, by its digest: in memory, so it ends with the run. */
  private readonly underWay = new Map<string, Promise<unknown>>();

  constructor(private readonly core: WalletCore) {}

  /** Read a request to accept a record, and check it. Signs nothing, writes nothing and sends nothing. */
  async open(request: unknown, subject: unknown): Promise<CountersignView> {
    const { checked, view } = await sure(async () => {
      const checked = await this.check(request, subject);
      return { checked, view: await this.viewOf(checked) };
    });
    this.made.set(view, {
      said: JSON.stringify(view),
      requester: checked.requester,
      counterparty: view.counterparty,
      request: JSON.stringify(checked.request),
      requestDigest: checked.requestDigest,
      record: JSON.stringify(checked.record.envelope),
      recordDigest: checked.record.digestSha256,
    });
    return view;
  }

  /**
   * Accept what a view says: the person's own two signatures, with their key for that place, and the record kept here.
   * It reaches no network. Calling it again for a request already accepted answers with what was signed then, and signs
   * nothing.
   */
  async accept(view: CountersignView): Promise<CountersignResult> {
    const made = this.made.get(view);
    if (made === undefined || (saidOf(view) ?? again(() => saidOf(view))) !== made.said) throw openAgain("this is not the view the wallet made of the request");
    return this.alone(made.recordDigest, async () => {
      const found = await sure(() => this.asItStands(made));
      const answer = found === null || "status" in found ? found : await this.sign(found, made.counterparty);
      return answer ?? this.keep(made.requestDigest);
    });
  }

  /**
   * How a view stands before the person is asked to sign: their choice about the place, or what they accepted then,
   * either of which is the answer; null, where it is signed and still to be kept; or all of it checked again, to sign.
   */
  private async asItStands(made: Made): Promise<CountersignResult | Checked | null> {
    const place = await this.placeOf(JSON.parse(made.request) as SignedCountersignRequest);
    if ((place?.counterparty ?? made.requester) !== made.counterparty) throw openAgain("the wallet knows this place by another name now");
    const asked = unlessOn(place, made.counterparty);
    if (asked !== null) return asked;
    const before = await this.keptFor(made.requestDigest);
    if (before !== null) return this.answer(before);
    if (this.unkept.has(made.requestDigest)) return null;
    // Everything again, from the wallet's own copy and by the clock as it is now.
    const checked = await this.check(JSON.parse(made.request), JSON.parse(made.record));
    if (standing(await this.viewOf(checked)) !== standing(JSON.parse(made.said) as CountersignView)) throw openAgain("what it said is no longer so");
    return checked;
  }

  /** What this wallet accepted for this very request, as `accept` answered then, or null. It reads only. */
  async signed(request: unknown): Promise<Accepted | null> {
    return sure(async () => {
      const kept = await this.keptFor(await countersignRequestDigest(readRequest(request)));
      return kept === null ? null : this.answer(kept);
    });
  }

  /**
   * Post a kept acceptance to its issuer. Nothing of `result` is used but its slot: the address is the one the kept
   * request names, and the bytes are the kept ones. From the moment the transport has it, it is marked `unconfirmed`;
   * lost, or answered with anything but a yes, it is refused as `ACCEPTANCE_UNCONFIRMED`, stays kept, and can be sent
   * again. One refused before it leaves is not marked.
   */
  async send(result: Pick<Accepted, "slot">): Promise<CountersignSendResult> {
    const slot = slotOf(result);
    const kept = await this.keptWhere((k) => k.slot === slot);
    if (kept === null) throw new WalletError("NOT_FOUND", "no acceptance of this wallet's is kept there");
    const requester = nameOf(kept.bundle.request.body.requesterDid);
    const place = await this.placeOf(kept.bundle.request);
    const asked = unlessOn(place, place?.counterparty ?? requester);
    if (asked !== null) return asked;
    const url = sendsTo(kept.bundle.request, place);
    if (url === null) throw new WalletError("NOWHERE_TO_SEND");
    const allow = [...(await this.core.allowed([kept.mine.body.countersignerDid], place)), requester];
    // Canonical, so it is the same bytes each time, on a phone the record was brought to as well.
    const body = canonicalize(bodyFor(kept));
    let res: JsonResponse;
    try {
      res = await this.core.send(
        { url, method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body },
        allow,
        () => this.mark(kept.slot, "unconfirmed"),
      );
    } catch (e) {
      if (isWalletError(e, "SEND_FAILED")) throw new WalletError("ACCEPTANCE_UNCONFIRMED", e.detail);
      throw e;
    }
    if (res.status < 200 || res.status >= 300) throw new WalletError("ACCEPTANCE_UNCONFIRMED", `they answered ${res.status}`);
    // They have it. A store that refuses this mark leaves the earlier one, which says less and is still true.
    await this.mark(kept.slot, "confirmed").catch(() => undefined);
    return { status: "sent", answer: readIfItCan(res) };
  }

  /** Note on a kept acceptance that it was sent. Once they have answered, it stays so. */
  private mark(slot: string, sent: "unconfirmed" | "confirmed"): Promise<void> {
    return this.core.oneAtATime(async () => {
      const entry = await this.core.records.get(slot);
      if (entry !== null && entry.local.sent !== "confirmed") await this.core.records.updateLocal(slot, { ...entry.local, sent });
    });
  }

  /** Run `step` after the one before it for the same record, whatever that one's outcome. */
  private alone<T>(record: string, step: () => Promise<T>): Promise<T> {
    const run = (this.underWay.get(record) ?? Promise.resolve()).then(step, step);
    const over = (): void => {
      if (this.underWay.get(record) === run) this.underWay.delete(record);
    };
    this.underWay.set(record, run);
    run.then(over, over);
    return run;
  }

  /* ── the two signatures ──────────────────────────────────────────────── */

  /** Sign what was just checked, with the key for this one place: null, and it is there to keep. Or what the person's choice says, turned meanwhile. */
  private async sign({ request, requestDigest, record, requester }: Checked, counterparty: string): Promise<CountersignResult | null> {
    const { keys, relationships } = this.core;
    const place = await relationships.find(counterparty);
    const turned = unlessOn(place, counterparty);
    if (turned !== null || place === null) return turned ?? { status: "needs-choice", counterparty };
    const { keyId, proof } = await relationships.ensureKey(place);
    if (proof !== "on") return { status: "off" };
    // Each signature may put a prompt before the person, and it may stand a while. After each, their choice as it is now, and the clock.
    const meanwhile = async (): Promise<CountersignResult | null> => unlessOn(await relationships.find(counterparty), counterparty);

    // The exact bytes the first signer signed.
    const { payloadType, payload, signatures } = record.envelope;
    const second = await keys.withSigner(keyId, (s) => signBytes(s, pae(payloadType, record.bytes), "der"));
    const envelope: DsseEnvelope = { payloadType, payload, signatures: [...signatures, { keyid: keyId, sig: bytesToBase64(second) }] };
    const afterFirst = await meanwhile();
    if (afterFirst !== null) return afterFirst;

    // What binds them to this request, and when.
    const header = { typ: "countersign", v: 1 } as const;
    const body: CountersignAcceptanceBody = {
      act: "countersign",
      requestId: request.body.requestId,
      requestDigestSha256: requestDigest,
      subjectPayloadType: payloadType,
      subjectDigestSha256: record.digestSha256,
      countersignerDid: keyId,
      keyCustody: "subject-generated",
      signedAtUnix: holdToWindow(request, this.core.now()),
    };
    const signature = await keys.withEventSigner(keyId, (s) => signEventWith(header, body, s, { dst: DST_COUNTERSIGN_ACCEPTANCE }));
    const afterSecond = await meanwhile();
    if (afterSecond !== null) return afterSecond;
    // A file brought in while they were asked may hold their earlier yes: one record is signed once.
    if (await this.signedBefore(record, requestDigest)) throw new WalletError("ALREADY_COUNTERSIGNED");
    holdToWindow(request, this.core.now());
    const bundle: CountersignBundle = { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: envelope, request, acceptances: [{ header, body, signature }] };

    await sure(() => this.mustBeBoth(bundle, requester, keyId));
    this.unkept.set(requestDigest, { bundle: JSON.stringify(bundle), requester, keyId, counterparty });
    return null;
  }

  /** attest's own reading of the whole, before anyone is handed it: signed by both, and the second is this key. */
  private async mustBeBoth(bundle: CountersignBundle, requester: string, keyId: string): Promise<void> {
    const report = await verifyCountersignBundle(bundle);
    const [mine, ...more] = report.acceptances;
    const both = report.ok && report.twoSignatureProof && report.requesterSignedSubject && report.requesterDid === requester;
    if (both && mine !== undefined && more.length === 0 && mine.independent && mine.countersignerDid === nameOf(keyId)) return;
    throw new WalletError(report.reason === "RUNTIME_CANNOT_CHECK" ? "RUNTIME_UNSUPPORTED" : "RECORD_REFUSED", report.reason ?? "it does not read as signed by both sides");
  }

  /**
   * Keep what was signed: the log's line first, then the record, as every line comes before what it says (ADR-0049 §2).
   * Run again after a store refused one of the two, it writes what is missing and doubles nothing.
   */
  private async keep(requestDigest: string): Promise<Accepted> {
    const { bundle, requester, keyId, counterparty } = this.unkept.get(requestDigest)!;
    const value = JSON.parse(bundle) as CountersignBundle;
    const built = await sure(async () => {
      const read = await this.core.records.build({ kind: "countersign-bundle", value }, { relationship: keyId, declaredRetention: null, keepUnlisted: true });
      if (read.status !== "ready") throw new WalletError("RECORD_REFUSED", read.status === "refused" ? read.reasons.join(", ") : "not ready");
      return read;
    });
    if (!(await this.logged(requestDigest))) {
      await this.core.log.appendUnderPlaceKey({
        kind: "presentation",
        atUnix: value.acceptances[0]!.body.signedAtUnix,
        verifier: requester,
        relationship: keyId,
        ask: { key: COUNTERSIGN_ASK, version: 1, sha256: requestDigest },
        credentials: [],
        disclosed: [],
        attachedRecordIds: [built.record.manifest.recordId],
      });
    }
    const slot = await this.core.records.hold(built.record, { counterparty, boundKey: keyId, copyGroup: null, assignedVerifier: null });
    this.unkept.delete(requestDigest);
    return this.answer({ slot, bundle: value, mine: value.acceptances[0]!, sent: null });
  }

  private async answer(kept: Kept): Promise<Accepted> {
    const { request } = kept.bundle;
    const requester = nameOf(request.body.requesterDid);
    const place = await this.placeOf(request);
    return {
      status: "signed",
      slot: kept.slot,
      body: bodyFor(kept),
      countersignerDid: nameOf(kept.mine.body.countersignerDid),
      counterparty: place?.counterparty ?? requester,
      practice: (await checkArtifact(this.core, kept.bundle)).practice,
      sendsTo: sendsTo(request, place),
      sent: kept.sent,
    };
  }

  /* ── the checks, each refused by its own word ────────────────────────── */

  private async check(given: unknown, about: unknown): Promise<Checked> {
    const request = readRequest(given);
    const record = await readRecord(about);
    if (!COUNTERSIGNABLE_PAYLOAD_TYPES.includes(record.envelope.payloadType)) throw new WalletError("SIGN_REFUSED", "this kind of record is not one a person accepts here");
    plainWords(request);
    const requester = await this.signedByThem(request, record);
    holdToWindow(request, this.core.now());
    const place = await this.placeOf(request);
    await this.mayBeSigned(request, record, requester, place);
    const requestDigest = await countersignRequestDigest(request);
    if (await this.signedBefore(record, requestDigest)) throw new WalletError("ALREADY_COUNTERSIGNED");
    return { request, record, requestDigest, requester, place };
  }

  /**
   * attest's own reading of the pair, with no acceptance yet: who signed the request, that they signed the record, that
   * the request names this record, and that its window is no longer than any may be. Answers the requester's one name.
   */
  private async signedByThem(request: SignedCountersignRequest, record: ReadRecord): Promise<string> {
    const report = await verifyCountersignBundle({ formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: record.envelope, request, acceptances: [] });
    mustBeJudged([report.reason], report.notes[0]);
    if (!report.requestSignatureOk || report.requesterDid === null) throw new WalletError("REQUEST_SIGNATURE_INVALID");
    // Every signature on it, not only theirs: what is signed here is handed on with each name beside the person's.
    const resolve = await this.core.trust.resolver();
    for (const signature of record.envelope.signatures) {
      let ok = false;
      try {
        ok = (await verifyEnvelope({ ...record.envelope, signatures: [signature] }, resolve)).ok;
      } catch (e) {
        rethrowIfOutOfRoom(e);
        if (isAlgorithmUnsupported(e)) throw new WalletError("RUNTIME_UNSUPPORTED", "this runtime cannot check a signature on the record");
      }
      if (!ok) throw new WalletError("SUBJECT_SIGNATURE_INVALID");
    }
    if (!report.requesterSignedSubject) throw new WalletError("SUBJECT_NOT_THEIRS");
    switch (report.reason) {
      case "NOT_COUNTERSIGNED": // the last thing attest looks for: all before it holds, and no one has accepted yet
        return report.requesterDid;
      case "SUBJECT_TYPE_MISMATCH":
      case "SUBJECT_DIGEST_MISMATCH":
        throw new WalletError("SUBJECT_MISMATCH", report.reason);
      case "REQUEST_WINDOW_TOO_LONG":
        throw new WalletError("REQUEST_WINDOW_TOO_LONG");
      default:
        throw new WalletError("REQUEST_INVALID", report.reason);
    }
  }

  /**
   * The place that asks, as the wallet knows it: named by the requester's identifier, in either spelling, or else the
   * one whose sessions are signed with this key, the first the wallet met where there are two. A session shows less than
   * a name does: one key may sign for two places, and a place can hand on a line another place signed. So where the
   * address the request signs is on a place the person knows, it is that one that asks or, where this key signed none
   * of its sessions, none the wallet knows yet: another place's key never signs for it.
   */
  private async placeOf(request: SignedCountersignRequest): Promise<Relationship | null> {
    const requester = nameOf(request.body.requesterDid);
    const met = await this.core.relationships.inOrder();
    const named = namedBy(met, requester);
    if (named !== null) return named;
    const origin = addressNamed(request)?.origin;
    const at = met.find((r) => r.counterparty === origin);
    return (at === undefined ? met : [at]).find((r) => r.theirDid !== null && nameOf(r.theirDid) === requester) ?? null;
  }

  /**
   * What only this wallet can tell: nothing in the request or the record names the person as another place knows them
   * (their signature under it would join the two, d41), which a request signed with a key of their own does too, and the
   * record can be kept. No signature covers the words a signer puts beside its key's name, and they are looked through
   * as well: they are kept, handed over and sent with the rest.
   */
  private async mayBeSigned(request: SignedCountersignRequest, record: ReadRecord, requester: string, place: Relationship | null): Promise<void> {
    const theirs = new Set([requester, ...(await this.core.allowed(place === null || place.keyId === null ? [] : [place.keyId], place))]);
    const others = (await this.core.identifiers()).all.filter((id) => id.length >= 16 && !theirs.has(id));
    const beside = record.envelope.signatures.map((s) => besideKey(s.keyid));
    if (saysOneOf(JSON.stringify([request, record.payload, beside]), others)) throw new WalletError("SIGN_REFUSED", "it names the person as another place knows them");
    const built = await this.core.records.build({ kind: "dsse", value: record.envelope }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status === "refused") throw new WalletError("SIGN_REFUSED", `the record could not be kept: ${built.reasons.join(", ")}`);
  }

  /** Whether this wallet signed the record, or accepted this very request: by the record's signatures, what is kept, or the log. */
  private async signedBefore(record: ReadRecord, requestDigest: string): Promise<boolean> {
    if (this.unkept.has(requestDigest)) return false; // signed for this very request, and still to be kept: `accept` finishes it
    const aboutIt = ({ request: { body } }: CountersignBundle): boolean => body.subjectDigestSha256 === record.digestSha256 && body.subjectPayloadType === record.envelope.payloadType;
    for (const s of record.envelope.signatures) if ((await this.core.keys.named(s.keyid)) !== null) return true;
    for (const { bundle } of this.unkept.values()) if (aboutIt(JSON.parse(bundle) as CountersignBundle)) return true;
    if ((await this.keptWhere(({ bundle }) => aboutIt(bundle))) !== null) return true;
    return this.logged(requestDigest);
  }

  /** Whether the log says this very request was accepted here: true after the record is gone, too. */
  private async logged(requestDigest: string): Promise<boolean> {
    return (await this.core.log.list()).some((e) => e.kind === "presentation" && e.ask?.key === COUNTERSIGN_ASK && e.ask.sha256 === requestDigest);
  }

  /**
   * The first acceptance of this wallet's among the records kept here that is the one looked for, made by this call or by
   * an app that built one itself. The key may have stayed in a lost phone's chip: the manifest still names it as the
   * person's own. A name alone proves nothing, so the one looked for is then checked by its signature.
   */
  private async keptWhere(lookedFor: (kept: Kept) => boolean): Promise<Kept | null> {
    const own = new Set((await this.core.keys.list()).map(oneNameOf));
    for (const { slot, artifact, manifest, local } of await this.core.records.list()) {
      if (artifact.kind !== "countersign-bundle") continue;
      const bundle = artifact.value as CountersignBundle;
      const heldAs = manifest.relationship === null ? null : nameOf(manifest.relationship);
      for (const mine of bundle.acceptances) {
        const by = acceptorOf(mine);
        if (by === null || !(own.has(by) || by === heldAs)) continue;
        const kept: Kept = { slot, bundle, mine, sent: local.sent ?? null };
        // A no is asked for again, as `sure` does: one that was the runtime's would have a record signed a second time.
        if (lookedFor(kept) && ((await wasMade(kept)) || (await again(() => wasMade(kept))))) return kept;
      }
    }
    return null;
  }

  private keptFor(requestDigest: string): Promise<Kept | null> {
    return this.keptWhere((k) => k.mine.body.requestDigestSha256 === requestDigest);
  }

  /* ── what the person is shown ────────────────────────────────────────── */

  private async viewOf({ request, requestDigest, record, requester, place }: Checked): Promise<CountersignView> {
    const { copy, keys, trust, relationships } = this.core;
    const { listing, refused } = await agreed(async () => lookupListing(requester, record.envelope.payloadType, await trust.trustReports(), this.core.now()));
    const listed = listing?.pinned === true;
    const counterparty = place?.counterparty ?? requester;
    const grade = listed ? listing.grade : null;
    const words = senderWords(copy, { listed, name: listing?.label ?? requester, signer: requester, refused: refused?.why ?? null, issuerClass: listed ? listing.class : null, grade });
    const practice = practiceWords(copy, { saysSo: isPractice({ kind: "dsse", value: record.envelope }, record.payload), grade, ownKeys: keys.practice() });
    const { body } = request;
    return {
      requester,
      counterparty,
      relationship: place === null ? null : { counterparty: place.counterparty, label: place.label },
      listed,
      statement: body.statement,
      lines: body.disclosures.map(({ label, value }) => ({ label, value })),
      context: body.relationshipContext,
      request: { id: body.requestId, nonce: body.nonceB64, requesterDid: body.requesterDid, digestSha256: requestDigest },
      record: {
        payloadType: record.envelope.payloadType,
        digestSha256: record.digestSha256,
        signers: record.envelope.signatures.map((s) => s.keyid),
        text: record.text,
        payload: record.payload,
      },
      window: { fromUnix: body.issuedAtUnix, untilUnix: body.expiresAtUnix },
      proof: await relationships.proof(counterparty),
      sendsTo: sendsTo(request, place),
      withdrawalFeed: body.withdrawalFeed ?? null,
      practice: practice.length > 0,
      words: [...words, ...practice],
      notProven: copy.notProvenAccept,
    };
  }
}
