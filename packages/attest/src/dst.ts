/**
 * The canonical Domain-Separation-Tag (DST) registry.
 *
 * Every signed artifact in the ecosystem binds a DST (Kash-Event / Indus token
 * families) or a DSSE `payloadType` (DSSE family) so a signature over one
 * context cannot be replayed in another. This registry is the single source of
 * truth: **new DSTs are added here first, by rule** (ROADMAP M1.2).
 *
 * The live tags below were harvested from the three seeds (Oreoasis / Duedale /
 * Indusland) plus identity-core, and reserved slots for the protocol layer.
 */

import { AttestError } from "./errors";

export type DstFamily =
  /** `Ed25519( DST\n ‖ JCS({header,body}) )` via identity-core. Tag ends with `\n`. */
  | "kash-event"
  /** DSSE `payloadType` — separation is the media type itself (no prefix). */
  | "dsse-type"
  /** `Ed25519( DST ‖ 0x00 ‖ headerB64u ‖ "." ‖ bodyB64u )`. Tag has no `\n`. */
  | "indus"
  /** SD-JWT VC (`typ: dc+sd-jwt`) — separation is the `vct` claim inside the
   *  issuer-signed JWT. The tag IS the `vct` string. */
  | "sd-jwt-vct"
  /** An RFC 6962 leaf: `SHA-256( 0x00 ‖ tag ‖ data )`, `data` fixed-length per
   *  tag. Nothing signs a leaf — a witness signs the tree's root; the tag keeps
   *  a leaf of one kind from being read as another. Tag ends with `\n`. */
  | "merkle-leaf"
  /** A tagged hash: `SHA-256( tag ‖ JCS(value) )`, a hash that something else
   *  signs or lists. As with a leaf, nothing signs the tag alone: it keeps a
   *  hash of one kind from being read as another. Tag ends with `\n`
   *  (OS-11 (2/2), ADR-0041). */
  | "tagged-hash";

export interface DstEntry {
  /** The exact tag string (Kash-Event tags include the trailing `\n`). */
  readonly tag: string;
  /** Owning package / venture (and its Manifestation destination). */
  readonly owner: string;
  readonly family: DstFamily;
  /** Human description of what this DST scopes. */
  readonly kind: string;
  /** True for reserved-but-not-yet-live tags. */
  readonly reserved?: boolean;
}

const ENTRIES: DstEntry[] = [
  // identity-core
  { tag: "kash-record-v1\n", owner: "@kashscript/identity-core", family: "kash-event", kind: "default Kash-Event record" },
  // Duedale (→ @kashscript/whiffin)
  { tag: "kash-grant-v1\n", owner: "duedale → @kashscript/whiffin", family: "kash-event", kind: "purpose-bound grant (grant→deliver→redeem)" },
  { tag: "kash-report-v1\n", owner: "duedale → @kashscript/whiffin", family: "kash-event", kind: "every-rupee reconciliation report" },
  // Oreoasis (→ @kashscript/hudhud)
  { tag: "oreoasis-ledger-v1\n", owner: "oreoasis → @kashscript/hudhud", family: "kash-event", kind: "signed action-ledger row" },
  { tag: "oreoasis-attestation-v1\n", owner: "oreoasis → @kashscript/hudhud", family: "kash-event", kind: "compile-SOP attestation" },
  { tag: "application/vnd.oreoasis.audit-bundle+json", owner: "oreoasis → @kashscript/hudhud", family: "dsse-type", kind: "DSSE audit-bundle payloadType" },
  { tag: "application/vnd.oreoasis.agent-receipt+json", owner: "oreoasis → @oreoasis/sdk", family: "dsse-type", kind: "DSSE Agent Receipt payloadType — one signed AI-agent action" },
  // The work-record tag exists BESIDE the agent-receipt tag, not in place of it:
  // that one is permanently described as an AI-agent action, and Oreoasis is now
  // the process-proof platform for work done by people AND agents (ECOSYSTEM
  // decision 43). A carpenter's signed record must not carry a tag that says
  // AI-agent action. Neither tag is ever retired; a signer picks the one that is
  // true of its actor. Profiles ride on this tag instead of adding tags (d59(e)):
  // `kashscript-cohort/1`, station zero's record of a finished cohort
  // (./profiles/cohort, specs/cohort-profile.md).
  { tag: "application/vnd.oreoasis.work-record+json", owner: "oreoasis → @oreoasis/sdk", family: "dsse-type", kind: "DSSE Work Record payloadType — one signed unit of work, by a person, an agent or a system" },
  // A predicate is the boundary-crossing artifact (ECOSYSTEM d27.2 — prove
  // predicates, not data): an answer plus the hash of its justification, signed
  // by the establishment's Org key. It carries no underlying record, no count
  // and no actor, so a verifier learns the answer without learning the work.
  { tag: "application/vnd.oreoasis.predicate+json", owner: "oreoasis → core-host", family: "dsse-type", kind: "DSSE predicate payloadType — a signed yes/no over the work ledger, naming its window and the rule version it was judged against" },
  // The improvement statement (d43 §5 — "improved the way this work is done").
  // Two tags because two parties sign: the HOLDER signs the request with their
  // per-relationship key (only the holder can ask), and the establishment's Org
  // key signs the statement. It is a feed for the one standing issuer (d44),
  // not a standing item in its own right.
  { tag: "application/vnd.oreoasis.improvement-statement-request+json", owner: "oreoasis → core-host", family: "dsse-type", kind: "DSSE holder request for an improvement statement — signed by the author's per-relationship key" },
  { tag: "application/vnd.oreoasis.improvement-statement+json", owner: "oreoasis → core-host", family: "dsse-type", kind: "DSSE improvement statement — the establishment attests n adopted revisions by this holder, in a period, to these rules; issued only on the holder's request" },
  // The doer's own export (d43 §4.8): only a request signed by the doer's own
  // per-relationship did:kash opens it — the key is read from that DID, so no one
  // can ask for someone else's history.
  { tag: "application/vnd.oreoasis.holder-export-request+json", owner: "oreoasis → core-host", family: "dsse-type", kind: "DSSE holder request for their own work history — signed by the doer's per-relationship did:kash" },
  // Indusland
  { tag: "indus.poe.v1.qr", owner: "indusland", family: "indus", kind: "IPOE1 proof-of-experience QR" },
  { tag: "indus.vfc.v1.cert", owner: "indusland", family: "indus", kind: "IVFC1 verified-footfall certificate" },
  { tag: "indus.bps.v1.bpass", owner: "indusland", family: "indus", kind: "IBPS1 booking pass" },
  { tag: "indus.poe.v1.geo", owner: "indusland", family: "indus", kind: "IGEO1 device geo check-in" },
  // Signed through identity-core's signEvent, so these are kash-event tags even
  // though Indusland owns them. indus.label.v1 signed every org label before
  // this registry knew about it; recorded 2026-09-24.
  { tag: "indus.label.v1\n", owner: "indusland", family: "kash-event", kind: "platform-signed org trust label" },
  { tag: "indus.mark.v1\n", owner: "indusland", family: "kash-event", kind: "Tehzeeb mark — one service, one standard version, held until expiry unless revoked" },
  { tag: "indus.mark.revoke.v1\n", owner: "indusland", family: "kash-event", kind: "Tehzeeb mark revocation — carries the reason's SHA-256, never its text" },
  { tag: "application/vnd.indusland.tehzeeb-enrolment+json", owner: "indusland", family: "dsse-type", kind: "DSSE payloadType — a business's countersigned acceptance of one Tehzeeb standard version" },
  // Indorania (the Indorania repository, apps/site-indorania — moved out of KashScript 2026-09-13; SIMULATION.md there)
  { tag: "application/vnd.indorania.visa+json", owner: "indorania", family: "dsse-type", kind: "DSSE visitor-visa payloadType — a model-session receipt: attests a session in the model, never a real-world fact" },
  { tag: "application/vnd.indorania.day+json", owner: "indorania", family: "dsse-type", kind: "DSSE working-day payloadType — a model-session receipt: attests a session in the model, never a real-world fact; rows carry the day's event chain" },
  // countersign — the generic second-signature mechanic (ADR-0018). Four tags,
  // one per signed shape in the ceremony. The thing being countersigned keeps
  // its OWN payloadType: adding a second signature to an existing DSSE envelope
  // needs no new DST, which is why nothing below names an artifact kind.
  { tag: "kash-countersign-request-v1\n", owner: "@kashscript/identity-server", family: "kash-event", kind: "countersign request — a holder addresses a counterparty" },
  { tag: "kash-countersign-v1\n", owner: "@kashscript/identity-server", family: "kash-event", kind: "countersign acceptance — binds request, subject digest, key custody and signing time" },
  { tag: "kash-countersign-withdrawal-v1\n", owner: "@kashscript/identity-server", family: "kash-event", kind: "countersign withdrawal — a holder withdraws a request (presented, never looked up)" },
  { tag: "kash-key-claim-v1\n", owner: "@kashscript/identity-server", family: "kash-event", kind: "key succession — a prior key and its successor sign one body; or, after a loss, the successor and a quorum of the helpers the prior key named (specs/recovery.md)" },
  // Recovery by succession, never by copying (d47(g)(4); specs/recovery.md,
  // PL-2). Signed IN ADVANCE by the key it protects: the helper keys that may,
  // a strict majority of them together, countersign a key claim for that key
  // once it is lost. Each relationship key names its own helper keys, so no
  // helper key is shared between two places (d41).
  { tag: "kash-recovery-helpers-v1\n", owner: "@kashscript/attest", family: "kash-event", kind: "recovery helpers — the helper keys a key names in advance, and how many of them must agree to move its authority to a successor" },
  // hudhud — exception classification + Work Certificate. The first and third
  // were live since M5 but never registered here; recorded 2026-09-23 (OA-P6).
  // v1 stays live forever: records signed under it must verify unchanged.
  { tag: "kash-exception-classification-v1\n", owner: "@kashscript/hudhud", family: "kash-event", kind: "exception classification v1 — model-failure class, operator-signed (deprecated for new records)" },
  { tag: "kash-exception-classification-v2\n", owner: "@kashscript/hudhud", family: "kash-event", kind: "exception classification v2 — deviation class (d43) + optional model-failure class, operator-signed" },
  { tag: "kash-exception-doer-account-v1\n", owner: "@kashscript/hudhud", family: "kash-event", kind: "doer's own account + countersignature over a v2 classification, per-classification key (unlinkable)" },
  { tag: "application/vnd.kash.work-certificate+json", owner: "@kashscript/hudhud", family: "dsse-type", kind: "DSSE Work Certificate payloadType (formats kash-work-certificate/1 and /2)" },
  // The holder contract (specs/holder-contract.md, PL-1). Neither signs a
  // record: the trust list says which issuers a wallet admits (a policy, never
  // a gate on the format — d47(e)), and the status list is the issuer's own
  // revocation bitstring, the one check that may touch the network.
  { tag: "application/vnd.kash.trust-list+json", owner: "@kashscript/attest", family: "dsse-type", kind: "DSSE trust list — a publisher's signed, versioned list of issuers, the exact DSTs each may issue, and their validity windows" },
  { tag: "application/vnd.kash.status-list+json", owner: "@kashscript/attest", family: "dsse-type", kind: "DSSE status list — an issuer's signed revocation bitstring (W3C Bitstring Status List encoding, ≥131,072 entries so no index stands out)" },
  // Presentation and the session (PL-3: specs/presentation.md,
  // specs/session-receipt.md, specs/thank-you.md). An ask is answered with a
  // yes, never with the data (d27.2, d42 §5): the predicate credential carries
  // the yes to a holder, who presents it bound to a relationship key. The
  // session event is signed by the two parties only — Indorania anchors a
  // session and never signs one (d47(d)). The thank-you is a promise, never a
  // balance, and cannot move (d49).
  { tag: "https://kashscript.com/vct/predicate/1", owner: "@kashscript/attest", family: "sd-jwt-vct", kind: "SD-JWT VC predicate credential — a yes over records, naming its rule version (d43) and window; record hashes selectively disclosable" },
  { tag: "application/vnd.indorania.session-event+json", owner: "indorania", family: "dsse-type", kind: "DSSE session event — one line of a session, signed by the establishment's and the person's relationship keys over the same bytes, never by Indorania" },
  { tag: "https://kashscript.com/vct/thank-you/1", owner: "indorania", family: "sd-jwt-vct", kind: "SD-JWT VC thank-you — an issuer's non-transferable promise for the answering, never the answer; value as text, no balance" },
  // identity-sdk's lifecycle events. All three have been signing in identity-sdk's
  // source under the constants KASH_RECOVERY_DST, KASH_ROTATION_DST and
  // KASH_REVOCATION_DST without a row here; PL-2 found the first two (ADR-0020)
  // and the third had not been checked. Recorded 2026-10-03 (GP-1), each tag
  // checked byte-for-byte against the constant that signs it. Registered because
  // they sign today, not because attest verifies them: ADR-0020 did not adopt
  // identity-sdk's recovery format (Ed25519 only), and these are not the
  // succession tags above.
  { tag: "kash-recovery-v1\n", owner: "@kashscript/identity-sdk", family: "kash-event", kind: "recovery quorum — the user's signed enrolment naming advisors and a strict-majority threshold, and each advisor's attestation over a recovery claim" },
  { tag: "kash-rotation-v1\n", owner: "@kashscript/identity-sdk", family: "kash-event", kind: "key rotation — the retiring key signs a numbered link naming its successor" },
  { tag: "kash-revocation-v1\n", owner: "@kashscript/identity-sdk", family: "kash-event", kind: "credential revocation — the issuer signs that a credential it issued is no longer valid" },
  // The session anchor's leaf (GP-6; specs/session-receipt.md §3, v1.1). Not a
  // signature: SHA-256(0x00 ‖ tag ‖ size ‖ head) — size the batch's leaf count
  // as 8 bytes big-endian (an RFC 6962 path alone does not fix it), head the
  // 32-byte SHA-256 of the line the anchor covers. A witness signs the batch's
  // root; each receipt carries its own audit path and nothing of any other session.
  { tag: "kash-session-head-v1\n", owner: "@kashscript/attest", family: "merkle-leaf", kind: "session anchor leaf — a session receipt's head as one leaf of an RFC 6962 batch; the receipt carries only its own audit path" },
  // The door (KS-Q1; specs/rule.md, specs/decision.md; ECOSYSTEM d84(a)): a rule,
  // a receipt, a decision. The rule is a public record its author signs as itself
  // (d62(d)2), DSSE like the trust lists any host may mirror (d62(d)5). The
  // decision comes back to the person as an SD-JWT VC they keep and may show at
  // the next door, in copies, the way a predicate travels (d62(d)3); it carries
  // the hashes of the receipts it relied on, never their content. The person's own
  // word is issued by the person to themselves, under a fresh key for one viewer,
  // so a statement travels in the same vp_token as the receipts and links nothing.
  { tag: "application/vnd.kash.rule+json", owner: "@kashscript/predicate", family: "dsse-type", kind: "DSSE door rule — what a door decides, its criteria (OpenID4VP DCQL queries plus FEEL conditions), reasons, contest window, renewal and end dates; signed by the authoring organisation" },
  { tag: "https://kashscript.com/vct/decision/1", owner: "@kashscript/predicate", family: "sd-jwt-vct", kind: "SD-JWT VC decision receipt — an outcome under one rule version, its reasons and fired rows, and hashes of the receipts relied on; signed by the deciding organisation to the person" },
  { tag: "https://kashscript.com/vct/own-word/1", owner: "@kashscript/predicate", family: "sd-jwt-vct", kind: "SD-JWT VC the person's own word — a statement a rule accepts on the person's word, self-issued under a fresh key for one viewer; never an issuer's claim" },
  // Rulebooks written once, executed locally (KS-Q1b; d85(b) rule 8, (d)): an
  // anchor adopts one version of a rule with its own values for the parameters
  // the rule bounds. A public record the anchor signs as itself (d62(d)2).
  { tag: "application/vnd.kash.adoption+json", owner: "@kashscript/predicate", family: "dsse-type", kind: "DSSE rule adoption — an anchor adopts one version of a rule with local values for its bounded parameters; signed by the adopting organisation" },
  // The trust log (KS-Q4; specs/trust-log.md; d84 P6, d91(a), (f), (i)). The leaf
  // is SHA-256(0x00 ‖ tag ‖ JCS(entry)) over one of four closed entry shapes —
  // a trust list's version, a status list's version, an issuer key event, an
  // attestation by salted hash — never a person, a presentation or a record's
  // content. The checkpoint is the log's signed tree head (RFC 9162's fields),
  // signed by the log's own key; a public witness stamps its payload hash.
  { tag: "kash-log-entry-v1\n", owner: "@kashscript/attest", family: "merkle-leaf", kind: "trust-log leaf — one closed entry (trust-list, status-list, issuer-key, attestation by salted hash) in RFC 8785 canonical form; a mirror rebuilds the same root from the entries alone" },
  { tag: "application/vnd.kash.log-checkpoint+json", owner: "@kashscript/attest", family: "dsse-type", kind: "DSSE trust-log checkpoint — the log's signed tree head: size, root, the log's claimed time and the previous head; signed only by the log's own key; its payload hash is what a public witness stamps" },
  // The one record type (RW-14; specs/attestation/README.md; ECOSYSTEM d91(a), (e)). An attestation is a
  // signed outcome — accepted, not yet, refused, finding — against a content-addressed reference, by a party
  // who answers for it; a mandate is a principal's grant to one key, which every signature that is not the
  // principal's own cites. New tags rather than a profile (d59(e)): the only candidate type is an engine's
  // work record, and the open protocol does not pin its one record type to one engine's shape (d91(e)).
  // The shapes are kash.attestation@1.0.0 and kash.mandate@1.0.0 (./attestation, ADR-0031); 1.1.0 adds a batch
  // accepted on a sample under the same tag (PY-5, ADR-0036) — a new version of the body, never a new type.
  { tag: "application/vnd.kash.attestation+json", owner: "@kashscript/attest", family: "dsse-type", kind: "DSSE attestation — the record of truth: kash.attestation@1.0.0 or 1.1.0 (a receipt may carry a batch accepted on a sample), canonical, signed by its issuer or by a delegate under a cited mandate" },
  { tag: "application/vnd.kash.mandate+json", owner: "@kashscript/attest", family: "dsse-type", kind: "DSSE mandate — kash.mandate@1.0.0: a principal grants one key the authority to sign within a scope until a date; signed by the principal" },
  { tag: "https://kashscript.com/vct/attestation/1", owner: "@kashscript/attest", family: "sd-jwt-vct", kind: "SD-JWT VC attestation copy — one per verifier, issued by the attestation's issuer; what could join two copies (a private reference, the exact time, the record id, a mandate) is selectively disclosable" },
  // One root over many items (PY-5; specs/attestation/batch.md §1). Not a signature: SHA-256(0x00 ‖ tag ‖ size ‖
  // salt ‖ item digest) — the batch's item count as 8 bytes big-endian, so a tree of one size never passes as one
  // of another; a 32-byte salt kept with the batch and never in a record; the SHA-256 of the item's bytes. Leaves
  // are sorted, so the order is the items' own. A sampled batch seals its items with it before the draw; a page of
  // many answers fixes the records one passkey step covers.
  { tag: "kash-batch-item-v1\n", owner: "@kashscript/attest", family: "merkle-leaf", kind: "batch item leaf — one item of a kash-items/1 tree: the size, the batch's salt and the item's digest; the root is what a batch's seal fixes before its draw" },
  // An establishment's ledger (Oreoasis's OS-3 and OS-3b; ECOSYSTEM d99, d100; its packages/core/src/ledger/format.ts).
  // An entry is one act of a seat — or of the host — in an establishment's own ledger: a DSSE envelope the seat's device
  // key signs, carried inside an oreoasis-ledger-v1 row the host signs for that one establishment. The row's tag is
  // unchanged: the ledger adds a body, never a tag (d99(d)). The versions live inside these types — ledger-entry/1,
  // work-mandate/1, seat-register/1, seat-sign-in/1, audit-line/1, ledger-export-request/1, seat-export/1 — and no prefix
  // names a product. Registered at the founder's "do the others yourself", 2026-11-24, as book-*, and renamed ledger-*
  // the same day at his word, before any publish: *book* is the engine's word for an organisation's book (d91(f)).
  { tag: "application/vnd.kash.ledger-entry+json", owner: "oreoasis", family: "dsse-type", kind: "DSSE ledger entry — one act in an establishment's ledger (ledger-entry/1): the act and its version, the actor (a seat's passkey key and this sign-in's device key, or the host), the organisation as principal, the work mandate cited; signed by the device key, inside an oreoasis-ledger-v1 row the host signs" },
  { tag: "application/vnd.kash.ledger-export-request+json", owner: "oreoasis", family: "dsse-type", kind: "DSSE ledger export request — a seat asks its establishment's host for the ledger, the audit trail or its own export (ledger-export-request/1); signed by the seat's device key, carrying its sign-in" },
  { tag: "application/vnd.kash.seat-export+json", owner: "oreoasis", family: "dsse-type", kind: "DSSE seat export — everything an establishment holds about one seat: the seat as kept and every row of the ledger naming it (seat-export/1); signed by the establishment's host key" },
  // The module manifest and the seat's device (OS-11 (2/2), ADR-0041; specs/module-manifest.md, specs/seat.md). Their
  // rules are Oreoasis's to write (ECOSYSTEM d102); their code is published from this protocol as
  // @kashscript/module-manifest and @kashscript/seat. A manifest is one strict document in which a module or a cartridge
  // declares its objects, acts, roles, views, totals and words, signed by its publisher. A seat's device signs its sign-in
  // over every part's challenge, its entries and its reads, and holds the ledger's host to the heads it has checked. The
  // versions live inside these types and tags, and in FORMAT_REGISTRY below. No tag names a product.
  { tag: "application/vnd.kash.module-manifest+json", owner: "oreoasis → @kashscript/module-manifest", family: "dsse-type", kind: "DSSE module manifest — module-manifest/2: a module's or a cartridge's objects, acts, roles, views, totals and the hashes of its words, canonical; signed by its publisher, whose key a reader must hold on its own trusted list" },
  { tag: "application/vnd.kash.seat-request+json", owner: "oreoasis → @kashscript/seat", family: "dsse-type", kind: "DSSE seat request — seat-request/1: a seat's signed read, or the request that carries its sign-in, naming what it asks and nothing else; signed by the seat's device key in a live sign-in; kept by nobody" },
  { tag: "kash-seat-part-v1\n", owner: "oreoasis → @kashscript/seat", family: "tagged-hash", kind: "a part's entry in a sign-in statement: SHA-256 of this tag and the canonical { part, challenge }, so each part finds its own challenge's hash in the list a passkey signs" },
  { tag: "kash-seat-statement-v1\n", owner: "oreoasis → @kashscript/seat", family: "tagged-hash", kind: "what a passkey is given to sign at a sign-in or when it is made: SHA-256 of this tag and the canonical statement (seat-sign-in/2 or seat-register/2), so no part can hand a passkey a hash of its own choosing" },
  { tag: "kash-ledger-row-v1\n", owner: "oreoasis → @kashscript/seat", family: "merkle-leaf", kind: "ledger row leaf — one row of an establishment's ledger: SHA-256(0x00 ‖ tag ‖ the row's chain hash, 32 bytes); the RFC 6962 tree whose heads each entry names (ledger-entry/2)" },
  { tag: "kash-ledger-head-v1\n", owner: "oreoasis → @kashscript/seat", family: "merkle-leaf", kind: "ledger head leaf — one signed head of a ledger: SHA-256(0x00 ‖ tag ‖ the head's payload SHA-256, 32 bytes); one leaf of the batch the public witnesses stamp" },
  // The engine's book (BK-0; specs/book.md; the adopted plan `Duedale 2.0/docs/adr/a-book-a-stranger-can-check-plan.md`;
  // d41, d91(f) — *book* is the public vocabulary's word for an organisation's holder, not a product's name). An entry is
  // two hashes — *held*, what whoever holds the record can work out, and *kept*, what only the host knows — and nothing
  // else reaches the leaf; the tag keeps a book's leaf from being read as a ledger's, a batch's or a session's. The book's
  // heads are the kernel's checkpoints with no time stated, and no signature is needed to work one out: a head's name is
  // the SHA-256 of its canonical payload bytes (`checkpointHash`), which is what the Book line a client signs carries.
  { tag: "kash-book-entry-v1\n", owner: "duedale → core-host", family: "merkle-leaf", kind: "book entry leaf — one entry of an organisation's book: SHA-256(0x00 ‖ tag ‖ held ‖ kept), held and kept each the 32-byte SHA-256 of the RFC 8785 form of a text that names its kind (specs/book.md §1)" },
  // reserved — protocol-layer slots (ROADMAP)
  { tag: "hudhud-action-ledger-v1\n", owner: "@kashscript/hudhud", family: "kash-event", kind: "reserved: hudhud action ledger", reserved: true },
  { tag: "kash-identity-event-v1\n", owner: "@kashscript/identity-server", family: "kash-event", kind: "reserved: identity server event", reserved: true },
];

const BY_TAG = new Map<string, DstEntry>(ENTRIES.map((e) => [e.tag, e]));

/** Immutable view of the registry. */
export const DST_REGISTRY: readonly DstEntry[] = ENTRIES;

export function lookupDst(tag: string): DstEntry | null {
  return BY_TAG.get(tag) ?? null;
}

export function isRegisteredDst(tag: string): boolean {
  return BY_TAG.has(tag);
}

/** Return the entry for `tag`, or throw if it is not registered. */
export function assertRegistered(tag: string): DstEntry {
  const e = BY_TAG.get(tag);
  if (!e) {
    throw new AttestError(
      "UNKNOWN_DST",
      `DST not in registry: ${JSON.stringify(tag)}. New DSTs must be registered in @kashscript/attest/dst first.`,
    );
  }
  return e;
}

/** Register a new DST at runtime (e.g. a downstream package adding its own). */
export function registerDst(entry: DstEntry): void {
  if (BY_TAG.has(entry.tag)) {
    throw new AttestError("INVALID_INPUT", `DST already registered: ${JSON.stringify(entry.tag)}`);
  }
  ENTRIES.push(entry);
  BY_TAG.set(entry.tag, entry);
}

/* ── Format ids (OS-11 (2/2), ADR-0041) ───────────────────────────────────── */

/**
 * A format id: the version a document carries inside signed or hashed bytes (its `v`, or the field named for it), saying
 * how those bytes are read. It is never itself a signing context — the DST it rides under is — so `isRegisteredDst` never
 * reads this list, and a trust list cannot name a format id as a DST. Append-only, like the DSTs: an id is never edited or
 * given to another shape, and one that readers refuse stays registered so that its name is never reused.
 */
export interface FormatEntry {
  /** The exact id, as the bytes carry it. */
  readonly id: string;
  /** Who writes its rules, and the package that holds it (`origin → package`), as for the DSTs. */
  readonly owner: string;
  /** What it is, and the DST or the document it rides in. */
  readonly kind: string;
  /** Set on an id that every reader refuses: registered only so that its name is never reused. */
  readonly refused?: true;
}

const MANIFEST = "oreoasis → @kashscript/module-manifest";
const SEAT = "oreoasis → @kashscript/seat";
const BOOK = "duedale → core-host";

const FORMATS: readonly FormatEntry[] = Object.freeze(
  ([
    // The manifest's (specs/module-manifest.md).
    { id: "module-manifest/2", owner: MANIFEST, kind: "the module manifest's format, its `format`: inside application/vnd.kash.module-manifest+json" },
    { id: "module-manifest/3", owner: MANIFEST, kind: "the manifest's second format, read beside the first: totals that sum, by the month and two at once, a look-up by two references, a role's usual groups, a choice another service brings in; the same payload type" },
    { id: "words/1", owner: MANIFEST, kind: "one language's words for a manifest, its `v`: held by its SHA-256 under the manifest's signature, never signed alone" },
    { id: "procedure-steps/1", owner: MANIFEST, kind: "the compiler named in every draft a seat compiles (the act's `compiler` input), so a ledger replays each draft the same way" },
    // The seat's device (specs/seat.md).
    { id: "seat-sign-in/2", owner: SEAT, kind: "a sign-in statement, its `v`: the device key, the address, each part's tagged hash; hashed under kash-seat-statement-v1\\n for the passkey, and carried in the seat's entry or request" },
    { id: "seat-register/2", owner: SEAT, kind: "the statement a seat's passkey is made over, in the same shape as a sign-in's" },
    { id: "challenge/2", owner: SEAT, kind: "a part's challenge, its `v`: its purpose, the part's address, the establishment, the page's address, a nonce, its times and a code only that part can check; hashed under kash-seat-part-v1\\n, and carried in the entry it opened" },
    { id: "seat-request/1", owner: SEAT, kind: "a seat's signed read, or the request that carries its sign-in: inside application/vnd.kash.seat-request+json; kept by nobody" },
    { id: "seat-evidence/2", owner: SEAT, kind: "a row's evidence, as its signers and the owner are given it: every envelope placed in the ledger under a head the device holds; unsigned itself, each part signed and checked alone; kept by nobody" },
    { id: "seat-evidence/1", owner: SEAT, kind: "a row's evidence, first form: refused since OS-11r, because it carried each envelope alone, so a host could make up a seat of its own; nothing outside the tests ever carried it", refused: true },
    { id: "ledger-entry/2", owner: SEAT, kind: "an entry's body in an establishment's ledger: inside application/vnd.kash.ledger-entry+json; every entry but the opening names the head its signer had checked (`after`)" },
    { id: "/log/ledger", owner: SEAT, kind: "the name of a ledger's log in its signed heads (application/vnd.kash.log-checkpoint+json): `<the host's key>/log/ledger`" },
    { id: "work-mandate/1", owner: SEAT, kind: "a work mandate: kash.mandate's shape, with a scope that names acts; carried in a ledger entry" },
    { id: "ledger-export-request/1", owner: SEAT, kind: "a seat's signed request for its establishment's ledger, the audit trail or its own export: inside application/vnd.kash.ledger-export-request+json" },
    // First forms the seat's device still holds: read in what was recorded, so earlier ledgers still check; never made or
    // admitted again.
    { id: "ledger-entry/1", owner: SEAT, kind: "the first entry body (OS-3): it names no head; read in what was written, never opened or signed again" },
    { id: "seat-sign-in/1", owner: SEAT, kind: "the first sign-in statement (OS-3), its passkey given the bare hash of it: read in what was recorded, never made or admitted again" },
    { id: "seat-register/1", owner: SEAT, kind: "the first registration statement (OS-3): read in what was recorded, never made or admitted again" },
    { id: "challenge/1", owner: SEAT, kind: "the input of the first form's challenge code (an HMAC under the host's secret): read in what was recorded" },
    // The engine's book (BK-0; specs/book.md). The whole construction is one version, `book/1`: the line's label, and the
    // `v` of every held and kept text. The names below are frozen in what clients sign and in hash inputs, and none needs
    // a release: nothing looks them up when it runs.
    { id: "book/1", owner: BOOK, kind: "the Book line's label, and the texts' version: `book/1 <64 hex>` in an acceptance request is the fingerprint (the kernel's checkpointHash) of the organisation's book as it stood when the request was composed; every held and kept text carries it as `v`" },
    { id: "/log/book", owner: BOOK, kind: "the name of an organisation's book in its heads (kashscript-log-checkpoint/1 payloads, unsigned, stating no time): `<the organisation's did:kash as it stood at the opening>/log/book`, fixed at the opening and never changed while the book lives — the same `<did>/log/<slug>` rule as /log/ledger" },
    { id: "book-outline/1", owner: BOOK, kind: "the outline: every entry's two hashes in the journal's order, the organisation's key, the day it was made, the opening and any restore opened; handed over by the owner, never public — it says how many entries the book has" },
    { id: "book-whole/1", owner: BOOK, kind: "the whole file: every entry opened — the organisation's own record, on every plan" },
    // Oreoasis's own: they stay in its code, and are registered so their names are never reused.
    { id: "audit-line/1", owner: "oreoasis", kind: "a line of an establishment's audit trail: what was done to the system, signed by the host" },
    { id: "seat-export/1", owner: "oreoasis", kind: "everything an establishment holds about one seat: inside application/vnd.kash.seat-export+json" },
    { id: "ledger-witnesses/1", owner: "oreoasis", kind: "the witnessed heads as a seat takes them away: a file beside the ledger holding hashes and the witnesses' own proofs" },
    { id: "prepared/1", owner: "oreoasis", kind: "a preparation's fingerprint scheme: the bytes a helper laid out for a person to sign, hashed as { v, act, version, rule, data }; a helper's entry carries the hash" },
    { id: "helper-key/1", owner: "oreoasis", kind: "the label each helper's key is derived under, one way, for one establishment and one helper" },
    { id: "model-acceptance/1", owner: "oreoasis", kind: "a model's written test's result: its hash is what the act choosing a model carries" },
    { id: "model-recording/1", owner: "oreoasis", kind: "a recorded run of a model: the requests' fingerprints and the answers, never a request's words; in fixture files only" },
  ] satisfies FormatEntry[]).map((e) => Object.freeze(e)),
);

const FORMAT_BY_ID = new Map<string, FormatEntry>(FORMATS.map((e) => [e.id, e]));

/** Immutable view of the format ids. */
export const FORMAT_REGISTRY: readonly FormatEntry[] = FORMATS;

export function lookupFormat(id: string): FormatEntry | null {
  return FORMAT_BY_ID.get(id) ?? null;
}

export function isRegisteredFormat(id: string): boolean {
  return FORMAT_BY_ID.has(id);
}
