/**
 * The checker's plain layer — design language §5.6 and law 9, "a tick is never alone".
 *
 * Every verdict the CLI prints is followed by three plain statements, so a stranger with a file can read the result
 * without reading the report: who signed, what was checked, and what this does not prove. They are CLI text only —
 * derived from the reports the verifiers already return, never a new field on one, and never a different pass or
 * fail. They go immediately before the `RESULT:` line, so every line the CLI printed before still prints, byte for
 * byte, and `RESULT:` stays last.
 *
 * Wording rules, from the tests and consumers that read this output:
 *  - never the word "trusted" — a record is "listed" only by a list the reader pinned (holder-cli.test.ts);
 *  - none of "reason", "fault" or "FAIL" — Indorania's simulation filters stdout on them;
 *  - a `did:kash` is a key, not a person, and the layer says so wherever a signer is named.
 */
import type { AuditBundleVerifyReport } from "../bundle";
import { DSSE_PAYLOAD_TYPES_MODEL_RECEIPT } from "../dsse";
import type { DuedaleReportVerifyReport } from "../compat/duedale-report";
import type { IndusVerifyResult } from "../compat/indus-token";
import type { CountersignVerifyReport } from "../countersign";
import type { HolderExportReport, StatusListReport, TrustListReport } from "../holder";
import type { SdJwtReport } from "../sd-jwt";
import type { PageView } from "../attestation/copies";
import type { RecordCheck } from "../attestation/forms";
import type { DeclaredDecisionCheck } from "../attestation/declared";
import type { PredicatePresentationReport, SessionReceiptReport, ThankYouReport } from "../exchange";
import type { CohortRecordReport } from "../profiles";
import type { CheckpointReport, LogAuditReport, LogConsistencyReport, LogInclusionReport } from "../log";

/** The three statements. `signed` is who put their name to it, in the file's own words (keys, not people). */
export interface PlainLayer {
  readonly signed: readonly string[];
  readonly checked: string;
  readonly notProven: string;
}

const PAD = 19;
const line = (label: string, value: string): string => `  ${label.padEnd(PAD)}: ${value}`;
const uniq = (xs: readonly (string | null | undefined)[]): string[] => [...new Set(xs.filter((x): x is string => typeof x === "string" && x.length > 0))];

/**
 * The three lines for a result. When the check did not pass, "who signed" becomes "claims signed by": the names are
 * what the file says, not something it showed.
 */
export function plainLines(layer: PlainLayer, ok: boolean): string[] {
  const who = layer.signed.length === 0 ? "nobody — no signature on it checks" : layer.signed.join(", ");
  return [
    line(ok ? "who signed" : "claims signed by", who),
    line("what was checked", layer.checked),
    line("does not prove", layer.notProven),
  ];
}

const KEY_NOT_PERSON = "who holds a key, or whether what it signed is true";

export function plainCountersign(r: CountersignVerifyReport): PlainLayer {
  return {
    signed: uniq([r.requesterDid, ...r.acceptances.map((a) => a.countersignerDid)]),
    checked: "the request signature; each acceptance — its signature, its binding to the request, its time window; two keys over the same bytes",
    notProven: `${KEY_NOT_PERSON}; that nobody has withdrawn (checked offline); the signing times, which are the signers' own claims`,
  };
}

export function plainCohort(r: CohortRecordReport): PlainLayer {
  return {
    signed: r.ok
      ? uniq([r.teacherOrgDid, r.stationDid])
      : uniq([r.countersign.requesterDid, ...r.countersign.acceptances.map((a) => a.countersignerDid)]),
    checked: "both organisations' signatures over the same bytes, each bound to the request and its window; that the record follows the cohort profile — finished, under a syllabus named by version and hash, with no grade, score, rank or payer; its expiry",
    notProven: `how well anyone learned — there is no grade, score or rank, and no skill level; ${KEY_NOT_PERSON}; that these keys are that teacher's organisation and that station — a charter, or a trust list you pinned, says so; who paid; that nobody has withdrawn (checked offline)`,
  };
}

export function plainHolderExport(r: HolderExportReport): PlainLayer {
  return {
    signed: uniq(r.records.map((rec) => rec.issuer)),
    checked: "each record's signature and manifest; every trust-list and status-list signature; key succession; whether the file's bytes are canonical",
    notProven: "that a record is true; that an issuer is who it says unless a list you pinned names it; revocation unless a status list came with it (--status-list, or --check-status)",
  };
}

export function plainPredicate(r: PredicatePresentationReport): PlainLayer {
  const holder = r.sdJwt.keyBinding.present ? `the holder's relationship key${r.sdJwt.holder ? ` (${r.sdJwt.holder})` : ""}` : null;
  return {
    signed: uniq([r.issuer, holder]),
    checked: "the issuer's signature; the holder's binding, audience and nonce where given; the rule version and window; status where a list was presented",
    notProven: "the records behind the answer (only hashes are disclosed); that the rule is a good one; who the holder is",
  };
}

export function plainThankYou(r: ThankYouReport, presented: boolean): PlainLayer {
  return {
    signed: uniq([r.issuer]),
    checked: presented
      ? "the issuer's signature; the holder's binding; that it went to its own issuer; the nonce where given; status"
      : "the issuer's signature; status where a list was presented",
    notProven: "that the promise will be kept; that the giver was free to give it — it is a promise, not a balance",
  };
}

/** An attestation copy (RW-14, RW-15): the issuer's word, and — with an artefact handed in — the page's rule. */
export function plainAttestationCopy(r: SdJwtReport, page: PageView | null): PlainLayer {
  return {
    signed: uniq([r.issuer]),
    checked:
      "the issuer's signature; every disclosure against a digest the issuer signed; the holder's binding where one is present" +
      (page === null ? "" : "; the disclosed record against the artefact handed in"),
    notProven:
      "that the other side exists or is independent — a copy is the issuer's word, and the record of truth with both signatures is the proof; who holds it, unless a holder binding was presented" +
      (page !== null && page.shown !== null ? "" : "; what the artefact says — it is shown only to the holder of the disclosure"),
  };
}

/** An attestation record of truth (RW-14), and a batch it accepts on a sample (PY-5). */
export function plainAttestationRecord(r: RecordCheck, items: { readonly ok: boolean } | null): PlainLayer {
  const b = r.body;
  const batch = b?.batch !== undefined ? r.batch : undefined;
  return {
    signed: uniq([b?.issuer, b?.counterparty]),
    checked:
      (b?.counterparty === undefined ? "the issuer's signature over a canonical body, and its rules" : "the issuer's and the other side's signatures over one canonical body, and its rules") +
      (batch === undefined
        ? ""
        : batch.census
          ? "; the seal against the receipt's reference; the plan and the count found, exactly"
          : "; the seal against the receipt's reference; the stamp and the block headers; the draw block's height, from its first transaction; the draw, recomputed from them; the plan and the bound, exactly") +
      (items === null ? "" : "; every item against the seal's root"),
    notProven:
      `${KEY_NOT_PERSON}; when it was made — the times in it are the signers' own` +
      (batch === undefined
        ? ""
        : (batch.census ? "" : "; that the headers are Bitcoin's own chain; that the asker sealed only this version, and put it to the approver before its draw was public") +
          "; that the items are good — only what the approver saw in the ones checked" +
          (items === null ? "; the items themselves — hand in their file with --batch" : "")),
  };
}

/** A declared decision (KS-A1): one organisation's own word on one receipt. */
export function plainDeclaredDecision(r: DeclaredDecisionCheck): PlainLayer {
  // The command line reads one only when its payload reads, so with no content address the text was not one envelope (KS-A1b).
  if (r.contentId === null) {
    return { signed: [], checked: "whether the text is one envelope — it is not, so nothing in it was read", notProven: "anything: no name, word or signature in it was read" };
  }
  const keysGivenFor = uniq([r.declarerShownBy === "did:web" ? r.body?.issuer : null, r.receiptIssuer]).filter((did) => did.startsWith("did:web:"));
  return {
    signed: uniq([r.body?.issuer]),
    checked:
      "the declarer's signature over a canonical body, and its rules: one organisation's own word on one receipt, with no other party, no codes and the pinned words" +
      (r.receiptIssuer === null ? "" : "; the receipt handed in: the one it names, a record of truth that checks"),
    notProven:
      `${KEY_NOT_PERSON}; that the decision was made as declared; whether the declarer and the receipt's producer are one party; when it was made — the times in it are the declarer's own` +
      (keysGivenFor.length === 0 ? "" : `; that ${keysGivenFor.length === 1 ? "the" : "each"} key given is the one its domain publishes`),
  };
}

export function plainSdJwt(r: SdJwtReport): PlainLayer {
  return {
    signed: uniq([r.issuer]),
    checked: "the issuer's signature; the holder's binding where one is present",
    notProven: "what the disclosed claims mean; who holds it, unless a holder binding was presented",
  };
}

export function plainSession(r: SessionReceiptReport): PlainLayer {
  // The parties are named by key; a line's `signers` are only the roles that signed it, so they stand in when no parties are named.
  const signers = r.parties !== null ? uniq([r.parties.establishment, r.parties.person]) : uniq(r.events.flatMap((e) => e.signers));
  return {
    signed: signers,
    checked: "both parties' signatures on every line; the total against its hashed line items; the anchor where there is one"
      + (r.anchor?.inclusion !== undefined ? ", and its place in its batch by its own path to the root the anchor names" : ""),
    notProven: (r.state === "complete"
      ? "what was bought (the line items are hashes); that the goods or service arrived"
      : "anything yet — it is pending, so it is not proof; and not what was bought, or that it arrived")
      + (r.anchor === null
        ? ""
        : r.anchor.backend === "none"
          ? "; that any public log saw the anchor — it is recorded only"
          : "; that a public log holds the anchor (rekor-cli, ots verify)"),
  };
}

export function plainAsk(): PlainLayer {
  return {
    signed: [],
    checked: "the eight rules for an ask, and the forbidden needs",
    notProven: "who is asking; that the need is lawful where you are; that answering is wise",
  };
}

export function plainBundle(r: AuditBundleVerifyReport): PlainLayer {
  return {
    signed: uniq([...r.dsseVerifiedKeyids]),
    checked: "the envelope signature; the required signer; that any name written as a did:kash or did:key is that very key; the hash chain row by row; the anchor where there is one",
    notProven: `${KEY_NOT_PERSON}; that the actions were right — only that the log was not changed after it was signed; public-log inclusion (rekor-cli, ots verify)${r.reason === "SIGNER_MISNAMED" ? "; who made it — a name in it written as a did:kash or did:key does not match its key" : ""}${(DSSE_PAYLOAD_TYPES_MODEL_RECEIPT as readonly string[]).includes(r.payloadType) ? "; that anything happened outside the model — it is a receipt of a session in Indorania's practice country" : ""}${r.reason === "PAYLOAD_TYPE_MISMATCH" ? "; that it was signed as an audit export, since the type its signer signed is another" : ""}${r.selfAsserted ? "; the signer's key came from the file itself, so confirm it out of band" : ""}`,
  };
}

export function plainReport(r: DuedaleReportVerifyReport, keyGiven: boolean): PlainLayer {
  return {
    signed: [`operator key ${r.operatorPublicKeyHex.slice(0, 16)}…`],
    checked: "the envelope signature; the hash chain of transitions",
    notProven: `who the operator is; that the figures are right — only that they were not changed after signing${keyGiven ? "" : "; the key came from the file itself, so confirm it out of band"}`,
  };
}

export function plainIndus(r: IndusVerifyResult): PlainLayer {
  return {
    signed: r.reason === "signer-misnamed" ? [] : uniq([r.kid]),
    checked: `the signature against the key you gave; the time window${r.certIdOk !== null ? "; the certificate id derivation" : ""}`,
    notProven: "who holds the token; that the key belongs to the issuer it names — you supplied the key, so that is your check",
  };
}

export function plainTrustList(r: TrustListReport): PlainLayer {
  return {
    signed: uniq([r.publisher]),
    checked: "the list's signature; its validity window; whether you pinned its publisher",
    notProven: "that the issuers it lists deserve to be; that no newer list exists",
  };
}

export function plainStatusList(r: StatusListReport): PlainLayer {
  return {
    signed: uniq([r.issuer]),
    checked: "the list's signature, against the key inside its issuer's did:kash",
    notProven: "that a record's status is current — a newer list may exist; who the issuer is",
  };
}

const LOG_HOLDS = "the log holds lists and hashes, never a record, so it cannot show what a record says";
const NO_GOSSIP = "that no other view of the log was shown to someone else — mirrors do not compare notes yet";

const logKey = (key: string | null | undefined): string | null => (typeof key === "string" ? `the log's key (${key})` : null);

export function plainCheckpoint(r: CheckpointReport): PlainLayer {
  return {
    signed: uniq([logKey(r.key)]),
    checked: "the head's signature, by the key inside its log id and no other; its shape",
    notProven: `when it was made — its time is the log's own claim until a public witness stamps it; ${NO_GOSSIP}`,
  };
}

export function plainLogInclusion(r: LogInclusionReport): PlainLayer {
  const witnesses = r.witnesses.filter((w) => w.state === "final" && w.digestOk).map((w) => w.by);
  return {
    signed: uniq([logKey(r.checkpoint?.key), ...witnesses]),
    checked: "the entry against the log's own rules; its path to the root the log's key signed; each witness over that head; the entry's claimed time against the earliest witness",
    notProven: `that what the entry names is true — ${LOG_HOLDS}; who holds the record; ${NO_GOSSIP}`,
  };
}

export function plainLogConsistency(r: LogConsistencyReport): PlainLayer {
  return {
    signed: uniq([logKey(r.first?.key), logKey(r.second?.key)]),
    checked: "both heads' signatures by the log's key; that the later head keeps every entry of the earlier one, in order (RFC 9162)",
    notProven: `that the entries are true; when either head was made, unless a witness stamped it; ${NO_GOSSIP}`,
  };
}

export function plainLogAudit(r: LogAuditReport): PlainLayer {
  return {
    signed: uniq([logKey(r.key)]),
    checked: "every head rebuilt from the entries alone: its signature, its root, the head before it, its time order, that each head extends the last; each witness file's digest; every entry's claimed time against its first head's witness",
    notProven: `that the entries are true — ${LOG_HOLDS}; ${NO_GOSSIP}`,
  };
}

/** The tamper path stops before any report exists, so what it can say is what the check was. */
export function plainTamper(): PlainLayer {
  return {
    signed: ["unknown — the check stopped at the first break"],
    checked: "the envelope signature and the hash chain, in order, until the first break",
    notProven: "who changed it, or when; only that it is no longer what was signed",
  };
}
