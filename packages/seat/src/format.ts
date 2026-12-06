// ============================================================================
// The device's names and limits (OS-11 (1/2), 4 of 4): what a seat's device
// writes into signed bytes or holds itself to, so the device's half stands
// alone. Each id is registered in attest's registry (OS-11 (2/2), ADR-0041):
// a change is a new id, never an edit. Nothing here names an act.
// ============================================================================

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/**
 * An entry's body: the DSSE payload inside a ledger row. The second format (OS-3h): every entry but the opening
 * names the ledger's head its signer had checked when it signed (`after`), so no row before it can be removed, moved or
 * given another time afterwards. Every new ledger is opened in it.
 */
export const ENTRY_FORMAT = "ledger-entry/2" as const;
/**
 * The first format (OS-3): entries name no head, so a row left out of such a ledger does not show. Kept so that what was
 * written in it still checks (the frozen samples); no ledger is opened in it, and no device signs it.
 */
export const ENTRY_FORMAT_FIRST = "ledger-entry/1" as const;
export const ENTRY_PAYLOAD_TYPE = "application/vnd.kash.ledger-entry+json" as const;
/** A work mandate (§3.2): `kash.mandate`'s shape, with a scope that names acts. */
export const WORK_MANDATE_FORMAT = "work-mandate/1" as const;
/**
 * What a passkey signs at each sign-in (OS-11 (1/2), 3 of 4): the device key it vouches for, on this address,
 * over a list of tagged hashes, one for each part that gave a challenge. It names no seat, no host and no time: each
 * part finds its own challenge's hash in the list, and reads its own times inside its own challenge.
 */
export const SIGN_IN_STATEMENT_FORMAT = "seat-sign-in/2" as const;
/** What a passkey is made over when a seat is taken, in the same shape (OS-11). */
export const REGISTER_STATEMENT_FORMAT = "seat-register/2" as const;
/**
 * A part's challenge (OS-11): its purpose, the part's own address, the establishment, the page's address, a nonce, its
 * times and its code. It names no seat. It travels inside the entry it opened, so a stranger reads the times; its code is
 * an HMAC under the host's secret over every other field, which only the host can check.
 */
export const CHALLENGE_FORMAT = "challenge/2" as const;
/**
 * A row's evidence as a seat or the owner is given it (OS-11 (1/2), 2 of 4): unsigned itself, each part of it
 * signed and checked alone; kept by nobody.
 */
export const EVIDENCE_FORMAT = "seat-evidence/2" as const;
/**
 * The first form (OS-11 (1/2), 2 of 4), refused since OS-11r: it carried each envelope alone, so a host that made up a
 * seat of its own (its own device key and passkey, a take nobody admitted) made a row green. The second form places every
 * envelope in the ledger the device holds. Kept by nobody, so nothing of it is read.
 */
export const EVIDENCE_FORMAT_FIRST = "seat-evidence/1" as const;
/** One part's entry in a statement's list: SHA-256 of this tag and the canonical `{ part, challenge }`. */
export const PART_TAG = "kash-seat-part-v1\n" as const;
/** What a passkey is given to sign: SHA-256 of this tag and the canonical statement, and nothing a part handed over. */
export const STATEMENT_TAG = "kash-seat-statement-v1\n" as const;
/** How many parts one touch may sign in to at once. */
export const SIGN_IN_PARTS_MAX = 8;
/**
 * The first forms (OS-3): one host's statement, naming the seat and the times, and its passkey given the bare hash of
 * it. Read in what was recorded, so the frozen samples still check; NEVER MADE OR ADMITTED AGAIN, because a passkey
 * that signs the untagged hash of whatever it is handed can be made to sign for somebody else's device (R1).
 */
export const SIGN_IN_STATEMENT_FORMAT_FIRST = "seat-sign-in/1" as const;
export const REGISTER_STATEMENT_FORMAT_FIRST = "seat-register/1" as const;
/** The input of the first form's challenge code (an HMAC; the host's secret, never checkable by a stranger). */
export const CHALLENGE_FORMAT_FIRST = "challenge/1" as const;
/** A seat's signed request for an export. */
export const EXPORT_REQUEST_FORMAT = "ledger-export-request/1" as const;
export const EXPORT_REQUEST_PAYLOAD_TYPE = "application/vnd.kash.ledger-export-request+json" as const;
/**
 * A seat's signed read (OS-4): which view or total it asks for, signed by its device key in a live sign-in. It is never
 * kept by anyone — not in the ledger, not in the audit trail. Reading writes nothing.
 */
export const SEAT_REQUEST_FORMAT = "seat-request/1" as const;
export const SEAT_REQUEST_PAYLOAD_TYPE = "application/vnd.kash.seat-request+json" as const;
/** A read is good for this long after its device signed it. */
export const SEAT_REQUEST_MAX_AGE_MS = 2 * 60_000;
/**
 * The ledger's tree (OS-3h): RFC 6962's, over the rows' chain hashes. A leaf is SHA-256(0x00 || this tag || the
 * row's chain hash, 32 bytes), so a leaf of one kind is never read as another (the kernel's rule for merkle leaves).
 * Every root an entry names is made with it, so a change is a new id, never an edit.
 */
export const ROW_LEAF_TAG = "kash-ledger-row-v1\n" as const;
/** A head as one leaf of the batch the public witnesses stamp: SHA-256(0x00 || this tag || the head's payload SHA-256). */
export const HEAD_LEAF_TAG = "kash-ledger-head-v1\n" as const;
/** The name of a ledger's log in its signed heads (the kernel's checkpoint): `<the host's key>/log/ledger`. */
export const LEDGER_LOG_SUFFIX = "/log/ledger" as const;
/** An establishment's ledger, by its chain's name: every row of it is hashed and signed under it. */
export const ledgerChainOf = (establishmentId: string): string => `ledger:${establishmentId}`;
/** A device asks for the ledger's head against the heads it holds: one, but for a moment when two acts were answered at once. */
export const HELD_HEADS_MAX = 8;
/** A device tells its person when the host's time for a row is further than this from its own. Nothing is recorded. */
export const CLOCKS_DIFFER_MS = 10 * 60_000;
/** A seat's invitation: a single-use link, seven days (§3.4). */
export const INVITATION_MAX_MS = 7 * DAY;
/** A seat's own link for a new passkey is made within ten minutes of signing in, and ends by then (WS-10; PY-4r R5). */
export const FRESH_SIGN_IN_MS = 10 * 60_000;
/** A work mandate renews within 366 days (d43; kash.mandate's DATES rule). */
export const MANDATE_MAX_MS = 366 * DAY;
/** An export request is good for this long after its device signed it. */
export const EXPORT_REQUEST_MAX_AGE_MS = 2 * 60_000;
export const HEX64 = /^[0-9a-f]{64}$/;
export const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
