/**
 * tck.test.ts — the conformance cases of specs/seat.md §11, run through this package (OS-11 (2/2), ADR-0041).
 *
 * The cases in specs/tck/seat@2/ were written by a generator that imports none of this code, from the specification
 * alone (§11.1). Each case runs through the package's own functions, as §11.3 says for its kind, and is compared as
 * §11.2 says: its verdict (`valid`); its codes (`faults`), as an exact set; its output (`expect`), as a JSON value that
 * is there exactly when the kind gives one; and the device's clock (`at`), which `admitted` alone reads. A sign-in's
 * challenge also runs through the device's own `signIn`, which must agree. The comparison is shown to bite: a checker
 * that accepts everything, one that refuses everything, one that gives another code, one whose output is changed or
 * missing, and one that reads its own clock each fail.
 */
import { describe, expect, test } from "bun:test";
import { createECDH, createHash, createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { toDidKey } from "@kashscript/identity-core";
import {
  type Authenticator,
  bodyOf,
  bytesToHex,
  challengeCode,
  challengeIsHosts,
  checkAssertion,
  checkEvidence,
  checkRegistration,
  dayEndsAt,
  dayStartsAt,
  didOfDeviceKey,
  didOfSeatKey,
  endsADayIn,
  entryIdOf,
  establishmentOfUserHandle,
  evidenceSays,
  firstPasskeyChallengeFor,
  firstStatementCodeIsHosts,
  headExtends,
  headLeafOf,
  headPayloadOf,
  isDayEnd,
  jcs,
  type LedgerContext,
  LedgerNotAsSeen,
  LedgerTree,
  ledgerChainOf,
  mandateHashOf,
  namesItsPart,
  partHashOf,
  passkeyChallengeFor,
  passkeyOfCose,
  type PlacedRow,
  type PlacedRows,
  readChallenge,
  readDay,
  readHead,
  readStatement,
  refusalCodeOf,
  rowHashOf,
  rowInHead,
  rowLeafOf,
  SEAT_REFUSALS,
  SeatDeviceBase,
  seatRefusalWords,
  SIGN_IN_STATEMENT_FORMAT,
  sha256Hex,
  signedBy,
  statementOf,
  zoneAt,
} from "../src/index.ts";

const DIR = join(import.meta.dir, "..", "..", "..", "specs", "tck", "seat@2");

/** §11.3's kinds: the vectors, then the checks. */
const KINDS = [
  "part-hash", "statement-build", "passkey-challenge", "challenge-code", "entry-id", "mandate-hash", "row-hash", "row-leaf", "head-leaf", "tree",
  "head-payload", "seat-key", "device-key", "user-handle", "day-end", "is-day-end", "ends-a-day-in", "read-day", "zone-at", "refusal", "signed-by",
  "challenge", "sign-in-read", "sign-in-with", "registration", "assertion", "head", "consistency", "inclusion", "see", "admitted", "evidence", "placed",
] as const;
type Kind = (typeof KINDS)[number];

/** §9's codes: the only ones a case's `faults` may hold. */
const CODES = [
  "CHALLENGE_NOT_FOR_PART", "CHALLENGE_SHAPE", "DAY_SHAPE", "HEAD_NOT_HELD", "HEAD_NOT_THIS_LEDGERS", "LEDGER_CHANGED", "LEDGER_SHORTER",
  "PASSKEY_ALG_REFUSED", "PASSKEY_CHALLENGE", "PASSKEY_CREDENTIAL", "PASSKEY_KEY", "PASSKEY_MISSING", "PASSKEY_NOT_VERIFIED", "PASSKEY_NO_CREDENTIAL",
  "PASSKEY_ORIGIN", "PASSKEY_OTHER", "PASSKEY_RP", "PASSKEY_SIGNATURE", "PASSKEY_UNREADABLE", "PASSKEY_WRONG_CEREMONY", "ROW_NOT_WHAT_WAS_SIGNED",
  "SIGN_IN_NOT_FRESH", "SIGN_IN_SEAT", "STATEMENT_NOT_THIS_DEVICE", "STATEMENT_SHAPE",
] as const;

interface Case {
  readonly name: string;
  readonly kind: Kind;
  /** Each kind's input, read by that kind's runner below (§11.3). */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly input: any;
  readonly expect?: unknown;
  readonly valid: boolean;
  readonly faults: readonly string[];
  readonly at?: string;
}
const TEXT = readFileSync(join(DIR, "cases.json"), "utf8");
const FILE = JSON.parse(TEXT) as { readonly format: string; readonly cases: readonly Case[] };

/** What the package makes of a case: its verdict, its codes, its output when the kind gives one, and anything else amiss. */
interface Outcome {
  readonly valid: boolean;
  readonly faults: readonly string[];
  readonly expect?: unknown;
  /** Found by the runner itself: a throw no case may cause, a runtime that cannot check, a device that disagrees. Each departs. */
  readonly notes?: readonly string[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** A value as JSON has it: a member that is undefined is absent. */
const asJson = (v: unknown): unknown => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const says = (valid: boolean, output?: unknown): Outcome => (output === undefined ? { valid, faults: [] } : { valid, faults: [], expect: asJson(output) });
const refused = (code: string): Outcome => ({ valid: false, faults: [code] });
const amiss = (note: string): Outcome => ({ valid: false, faults: [], notes: [note] });
const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const sha256Of = (text: string): Buffer => createHash("sha256").update(text, "utf8").digest();

/** A JSON value's text with its members sorted: two values are equal as JSON exactly when these are. */
function canon(v: unknown): string {
  if (v === undefined) return "(absent)";
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canon(o[k])}`).join(",")}}`;
}
const short = (v: unknown): string => {
  const t = canon(v);
  return t.length > 96 ? `${t.slice(0, 93)}...` : t;
};

/** Where two JSON values first differ, or null when they are equal. */
function whereDiffers(want: unknown, got: unknown, at: string): string | null {
  if (canon(want) === canon(got)) return null;
  if (Array.isArray(want) && Array.isArray(got)) {
    if (want.length !== got.length) return `${at} has ${got.length} items, not ${want.length}`;
    for (let i = 0; i < want.length; i++) {
      const d = whereDiffers(want[i], got[i], `${at}[${i}]`);
      if (d !== null) return d;
    }
  }
  if (isObject(want) && isObject(got)) {
    for (const k of [...new Set([...Object.keys(want), ...Object.keys(got)])].sort()) {
      const d = whereDiffers(want[k], got[k], `${at}.${k}`);
      if (d !== null) return d;
    }
  }
  return `${at} is ${short(got)}, not ${short(want)}`;
}

/** §11.2: every way the package's outcome departs from the case. Empty when it conforms. */
function departures(c: Case, o: Outcome): string[] {
  const out = [...(o.notes ?? [])];
  if (o.valid !== c.valid) out.push(`the case is ${c.valid ? "valid" : "not valid"}; the package finds it ${o.valid ? "valid" : "not valid"}`);
  const want = [...new Set(c.faults)].sort();
  const got = [...new Set(o.faults)].sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) out.push(`the faults are [${got.join(", ")}], not [${want.join(", ")}]`);
  const d = whereDiffers(c.expect, o.expect, "expect");
  if (d !== null) out.push(d);
  if ((c.kind === "admitted") !== (c.at !== undefined)) out.push(c.kind === "admitted" ? "an admitted case gives `at`, the device's clock" : "`at` is given, and only an admitted case reads it");
  return out;
}

/* ── the kinds (§11.3) ───────────────────────────────────────────────── */

/** §11.2's device: its authenticator's `get` resolves null and its `create` throws PASSKEY_MISSING. */
const STUB: Authenticator = {
  create: () => Promise.reject(new Error("PASSKEY_MISSING: this runner's authenticator makes no passkey.")),
  get: () => Promise.resolve(null),
};
/** A device with the stub, on the members of `ledger` a case gives, and any string for the rest (§11.2). */
function deviceFor(ledger: Partial<LedgerContext>): Promise<SeatDeviceBase> {
  return SeatDeviceBase.make(STUB, ledgerOf(ledger));
}
const ledgerOf = (ledger: Partial<LedgerContext>): LedgerContext => ({ establishment: "est_unset", orgDid: "did:kash:unset", origin: "https://unset.example", rpId: "unset.example", hostKey: "did:kash:unset", ...ledger });

/**
 * §11.2's device whose key is a given public key: restored with that public half and a private half of any P-256 key. Only
 * the kinds that sign nothing use it (`sign-in-with`), so the private half is never used.
 */
async function deviceWithKey(ledger: Partial<LedgerContext>, publicKeyHex: string): Promise<SeatDeviceBase> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
  return SeatDeviceBase.restore({ privateKey: pair.privateKey, publicKeyRaw: Uint8Array.from(Buffer.from(publicKeyHex, "hex")) }, STUB, ledgerOf(ledger));
}

/** A refusal thrown by the device: its code as `refusalCodeOf` reads it, or a note when it carries none. */
function thrown(e: unknown): Outcome {
  const code = refusalCodeOf(e);
  return code === null ? amiss(`it threw with no code ("${messageOf(e)}")`) : refused(code);
}

async function treeOf(rowHashes: readonly string[]): Promise<LedgerTree> {
  const t = new LedgerTree();
  for (const h of rowHashes) (await t.grow(await rowLeafOf(h), 0)).commit();
  return t;
}

/** A refusal of §6.5: a LedgerNotAsSeen, whose `answered` says whether the host had said the entry is in the ledger. */
function notAsSeen(e: unknown, answered: boolean): Outcome {
  if (!(e instanceof LedgerNotAsSeen)) return amiss(`it threw "${messageOf(e)}", which is not a LedgerNotAsSeen`);
  return e.answered === answered ? refused(e.code) : { ...refused(e.code), notes: [`its answered is ${String(e.answered)}, not ${String(answered)}`] };
}

/** §2's checks 1, 2 and 5, as the device makes them before its passkey is asked anything. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function challengeChecks({ ledger, purpose, challenge, others }: any): Outcome {
  const part: unknown = ledger.part ?? ledger.origin;
  if (!readChallenge(challenge, purpose)) return refused("CHALLENGE_SHAPE");
  if (challenge.part !== part || challenge.origin !== ledger.origin || challenge.establishment !== ledger.establishment) return refused("CHALLENGE_NOT_FOR_PART");
  for (const o of others ?? []) {
    if (o.part === part) {
      // A sibling establishment's own challenge: this part's, of this purpose, at this address, for another establishment.
      const c: unknown = o.challenge;
      if (!readChallenge(c, purpose) || c.part !== part || c.origin !== ledger.origin || c.establishment === ledger.establishment) return refused("CHALLENGE_NOT_FOR_PART");
    } else if (!namesItsPart(o.challenge, o.part, ledger.origin)) return refused("CHALLENGE_NOT_FOR_PART");
  }
  return says(true);
}

/** `admitted`, on the device's clock at `atMs`. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function admittedAt({ ledger, held, entry, answer }: any, atMs: number): Promise<Outcome> {
  const d = await deviceFor(ledger);
  await d.rememberHeads(held);
  let r: { readonly clocksDiffer: boolean };
  try {
    r = await d.admitted(entry, answer, atMs);
  } catch (e) {
    return notAsSeen(e, true);
  }
  return says(true, { clocksDiffer: r.clocksDiffer, after: d.after, held: d.heldHeads.length });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Runner = (input: any, c: Case) => Promise<Outcome>;

const RUN: Readonly<Record<Kind, Runner>> = {
  /* vectors */
  "part-hash": async ({ part, challenge }) => says(true, { canonical: jcs({ part, challenge }), hash: await partHashOf(part, challenge) }),
  "statement-build": async ({ v, carrier, origin, asked }) => {
    const s = await statementOf(v, carrier, origin, asked).catch(() => null);
    if (s === null) return says(false);
    return says(true, { statement: s, canonical: jcs(s), passkeyChallenge: await passkeyChallengeFor(s) });
  },
  "passkey-challenge": async ({ form, statement }) => {
    if (form === "second") return says(true, { challenge: await passkeyChallengeFor(statement) });
    if (form === "first") return says(true, { challenge: await firstPasskeyChallengeFor(statement) });
    return amiss(`the form ${JSON.stringify(form)} is neither "second" nor "first"`);
  },
  "challenge-code": async ({ secretLabel, form, challenge, statement }) => {
    const key = new Uint8Array(sha256Of(secretLabel));
    if (form === "first") return says(await firstStatementCodeIsHosts(key, statement));
    if (form !== "second") return amiss(`the form ${JSON.stringify(form)} is neither "second" nor "first"`);
    const fields = Object.fromEntries(Object.entries(challenge as Record<string, unknown>).filter(([k]) => k !== "code"));
    return says(await challengeIsHosts(key, challenge), { code: await challengeCode(key, fields as never) });
  },
  "entry-id": async ({ envelope }) => {
    const body = bodyOf(envelope);
    return says(body !== null, { id: await entryIdOf(envelope), body });
  },
  "mandate-hash": async ({ mandate }) => says(true, { canonical: jcs(mandate), hash: await mandateHashOf(mandate) }),
  "row-hash": async ({ entry, establishment, stepIndex, hostKey, claimedAt, previousHash, signature }) => {
    const sessionId = ledgerChainOf(establishment);
    const hash = await rowHashOf(entry, { sessionId, stepIndex, hostKey, claimedAt, previousHash, signature });
    if (hash === null) return says(false);
    return says(true, { canonical: jcs({ sessionId, stepIndex, actorDid: hostKey, payloadMutation: { entry, claimedAt }, signature }), hash });
  },
  "row-leaf": async ({ rowHash }) => says(true, { leaf: bytesToHex(await rowLeafOf(rowHash)) }),
  "head-leaf": async ({ payloadSha256 }) => says(true, { leaf: bytesToHex(await headLeafOf(payloadSha256)) }),
  tree: async ({ rowHashes, paths, extensions }) => {
    const t = await treeOf(rowHashes);
    const roots = (rowHashes as readonly string[]).map((_, k) => t.headAt(k + 1).rootHash);
    const p = [];
    for (const { index, treeSize } of paths) p.push({ index, treeSize, path: await t.path(index, treeSize) });
    const x = [];
    for (const { from, to } of extensions) x.push({ from, to, proof: await t.extension(from, to) });
    return says(true, { roots, paths: p, extensions: x });
  },
  "head-payload": async ({ hostKey, rowHashes, treeSize }) => {
    const payload = headPayloadOf(await treeOf(rowHashes), hostKey, treeSize);
    const canonical = jcs(payload);
    const payloadSha256 = await sha256Hex(canonical);
    return says(true, { payload, canonical, payloadSha256, headLeaf: bytesToHex(await headLeafOf(payloadSha256)) });
  },
  "seat-key": async ({ credentialId, cose }) => {
    const r = passkeyOfCose(credentialId, cose);
    return r.ok ? says(true, { alg: r.passkey.alg, did: r.passkey.did }) : refused(r.code);
  },
  "device-key": async ({ publicKey }) => says(true, { did: didOfDeviceKey(Uint8Array.from(Buffer.from(publicKey, "hex"))) }),
  "user-handle": async ({ handle }) => {
    const establishment = establishmentOfUserHandle(handle);
    return says(establishment !== null, { establishment });
  },
  "day-end": async ({ day, zone }) => {
    try {
      return says(true, { end: dayEndsAt(day, zone), start: dayStartsAt(day, zone) });
    } catch (e) {
      const code = refusalCodeOf(e);
      return code === null ? amiss(`it threw with no code ("${messageOf(e)}")`) : refused(code);
    }
  },
  "is-day-end": async ({ value }) => says(isDayEnd(value)),
  "ends-a-day-in": async ({ value, zone }) => says(endsADayIn(value, zone)),
  "read-day": async ({ value, zones }) => says(true, { day: readDay(value, zones) }),
  "zone-at": async ({ zones, instant }) => says(true, { zone: zoneAt(zones, instant) }),
  refusal: async ({ code }) => {
    const key = Object.prototype.hasOwnProperty.call(SEAT_REFUSALS, code) ? (SEAT_REFUSALS[code] ?? null) : null;
    return says(key !== null, { key, en: seatRefusalWords(code, "en") });
  },
  "signed-by": async ({ envelope, key }) => says(await signedBy(envelope, key)),

  /* checks */
  challenge: async (input) => {
    const o = challengeChecks(input);
    if (input.purpose !== "sign-in") return o;
    // The device itself: it asks the stub for a passkey exactly when every check passes, and refuses with the same code otherwise.
    let code: string | null = null;
    try {
      await (await deviceFor(input.ledger)).signIn(input.challenge, { others: input.others ?? [] });
    } catch (e) {
      code = refusalCodeOf(e);
    }
    const agrees = o.valid ? code === "PASSKEY_MISSING" : code === o.faults[0];
    return agrees ? o : { ...o, notes: [`the device's signIn says ${code ?? "nothing"}, where the checks ${o.valid ? "pass" : `give ${o.faults[0]}`}`] };
  },
  "sign-in-read": async ({ statement, challenge, carrier, origin, establishment }) =>
    says(
      readStatement(statement, SIGN_IN_STATEMENT_FORMAT) &&
        readChallenge(challenge, "sign-in") &&
        statement.carrier === carrier &&
        statement.origin === origin &&
        challenge.origin === origin &&
        challenge.establishment === establishment &&
        statement.parts.includes(await partHashOf(challenge.part, challenge)),
    ),
  "sign-in-with": async ({ ledger, device, touch, challenge }) => {
    const d = await deviceWithKey(ledger, device.publicKey);
    try {
      const signedIn = await d.signInWith(touch, challenge);
      const o = says(true, { signedIn });
      return canon(d.signedIn) === canon(signedIn) ? o : { ...o, notes: ["the sign-in it gives is not the one the device then holds"] };
    } catch (e) {
      const o = thrown(e);
      return d.signedIn === null ? o : { ...o, notes: ["it refused, and the device holds a sign-in all the same"] };
    }
  },
  registration: async ({ registration, challenge, origin, rpId }) => {
    const r = await checkRegistration(registration, challenge, { origin, rpId });
    return r.ok ? says(true, { passkey: r.passkey }) : refused(r.code);
  },
  assertion: async ({ assertion, passkey, challenge, origin, rpId }) => {
    const r = await checkAssertion(assertion, passkey, challenge, { origin, rpId });
    return r.ok ? says(true) : refused(r.code);
  },
  head: async ({ envelope, hostKey }) => {
    const r = await readHead(envelope, hostKey);
    if (!r.ok) return refused(r.code);
    const o = says(true, { head: r.head, payloadSha256: r.payloadSha256 });
    return r.signatureChecked ? o : { ...o, notes: ["this runtime cannot check the host's Ed25519 signature, and a head case needs one that can (§11.2)"] };
  },
  consistency: async ({ earlier, later, proof }) => says(await headExtends(earlier, later, proof)),
  inclusion: async ({ rowHash, index, head, path }) => says(await rowInHead(rowHash, index, head, path)),
  see: async ({ ledger, held, seen, answer }) => {
    const d = await deviceFor(ledger);
    await d.rememberHeads(held);
    try {
      await d.see(seen, answer);
    } catch (e) {
      return notAsSeen(e, false);
    }
    return says(true, { after: d.after, held: d.heldHeads.length, letGo: d.letGo.length });
  },
  admitted: (input, c) => admittedAt(input, Date.parse(c.at ?? "")),
  evidence: async ({ ctx, held, shown, madeBy, declared, evidence }) => {
    const v = await checkEvidence(evidence, shown, madeBy, ctx, held, declared ?? {});
    return v.checked ? says(true, { checked: true, signatures: v.signatures, signers: v.signers, put: v.put, says: evidenceSays(v) }) : says(false, { checked: false, says: null });
  },
  placed: async ({ ledger, held, seat, answer }) => {
    const d = await deviceFor(ledger);
    await d.rememberHeads(held);
    if (seat !== null) d.remember(seat);
    let rows: PlacedRows;
    try {
      rows = await d.placedIn(answer);
    } catch (e) {
      // ROW_NOT_WHAT_WAS_SIGNED and the head reader's code are a LedgerNotAsSeen, on no entry of this device's; HEAD_NOT_HELD is a plain error.
      return e instanceof LedgerNotAsSeen ? notAsSeen(e, false) : thrown(e);
    }
    const row = (r: PlacedRow) => ({ stepIndex: r.at.stepIndex, body: r.body });
    return says(true, { opening: row(rows.opening), zones: rows.zones.map(row), takes: rows.takes.map(row) });
  },
};

async function outcomeOf(c: Case): Promise<Outcome> {
  const run = (RUN as Readonly<Partial<Record<string, Runner>>>)[c.kind];
  if (run === undefined) return amiss(`no runner knows the kind ${JSON.stringify(c.kind)} (§11.2)`);
  try {
    return await run(c.input, c);
  } catch (e) {
    return amiss(`the package threw ("${messageOf(e)}"), and no case may make it throw`);
  }
}

/* ── §11.5 ───────────────────────────────────────────────────────────── */

/** The cases §11.5 requires, by kind, and the verdict each gives: a bare slug is valid, `slug:!` not valid with no code, `slug:CODE` refused with that code. */
const REQUIRED: Readonly<Record<Kind, string>> = {
  "part-hash": "worked-a worked-b other-part-object",
  "statement-build": "worked one-part eight-parts register no-parts:! nine-parts:! same-challenge-twice:!",
  "passkey-challenge": "worked register first-form",
  "challenge-code": "worked-a register field-changed:! other-secret:! first-form first-form-changed:!",
  "entry-id": "opening seat-act not-canonical:! keys-unsorted:! not-an-object:! not-utf8:!",
  "mandate-hash": "worked practice helper",
  "row-hash": "row-0 row-1 row-2 previous-not-64:!",
  "row-leaf": "row-0",
  "head-leaf": "worked",
  tree: "one three seven",
  "head-payload": "one three",
  "seat-key":
    "eddsa es256 extra-label rs256:PASSKEY_ALG_REFUSED ec2-not-p256:PASSKEY_UNREADABLE short-x:PASSKEY_UNREADABLE okp-not-ed25519:PASSKEY_UNREADABLE " +
    "alg-kty-mismatch:PASSKEY_UNREADABLE not-a-map:PASSKEY_UNREADABLE cbor-tag:PASSKEY_UNREADABLE not-base64url:PASSKEY_UNREADABLE",
  "device-key": "worked even-y odd-y",
  "user-handle": "made short-random:! not-an-establishment:! padded:! too-long:! not-utf8:!",
  "day-end":
    "kathmandu kolkata karachi chatham-summer chatham-winter st-johns london-spring london-autumn kiritimati pago-pago utc " +
    "not-a-date:DAY_SHAPE month-13:DAY_SHAPE short-year:DAY_SHAPE",
  "is-day-end": "kathmandu utc-midnight second-58:! ms-998:! minute-13:! offset-written:! no-ms:! feb-30:!",
  "ends-a-day-in": "kathmandu london-spring kathmandu-as-kolkata:!",
  "read-day": "latest-first utc-fallback no-zone-fits unknown-zone",
  "zone-at": "none before-first between after-last",
  refusal: `${CODES.join(" ")} not-the-devices:! inherited-name:!`,
  "signed-by": "host device both-did-key two-signatures:! other-keyid:! does-not-verify:! keyid-did-key:! key-did-key:! not-an-entry:!",
  challenge:
    "sign-in register with-other-part other-part-minimal own-part-set " +
    "extra-member:CHALLENGE_SHAPE missing-member:CHALLENGE_SHAPE number-member:CHALLENGE_SHAPE first-form:CHALLENGE_SHAPE " +
    "register-as-sign-in:CHALLENGE_SHAPE sign-in-as-register:CHALLENGE_SHAPE other-part:CHALLENGE_NOT_FOR_PART other-origin:CHALLENGE_NOT_FOR_PART " +
    "other-establishment:CHALLENGE_NOT_FOR_PART part-set-but-origin:CHALLENGE_NOT_FOR_PART own-part-asked-twice:CHALLENGE_NOT_FOR_PART " +
    "other-not-naming-its-part:CHALLENGE_NOT_FOR_PART other-other-origin:CHALLENGE_NOT_FOR_PART other-not-an-object:CHALLENGE_NOT_FOR_PART " +
    "sibling sibling-register sibling-and-other-part sibling-other-purpose:CHALLENGE_NOT_FOR_PART sibling-other-origin:CHALLENGE_NOT_FOR_PART " +
    "sibling-other-part:CHALLENGE_NOT_FOR_PART sibling-minimal:CHALLENGE_NOT_FOR_PART",
  "sign-in-read":
    "worked register-statement:! parts-unsorted:! parts-uppercase:! parts-repeated:! nine-parts:! extra-member:! other-carrier:! other-origin:! " +
    "other-establishment:! part-hash-missing:!",
  "sign-in-with":
    "sibling with-other-part register-challenge:CHALLENGE_SHAPE challenge-for-another-ledger:CHALLENGE_NOT_FOR_PART " +
    "challenge-not-in-statement:CHALLENGE_NOT_FOR_PART register-statement:STATEMENT_SHAPE parts-unsorted:STATEMENT_SHAPE extra-member:STATEMENT_SHAPE " +
    "other-device:STATEMENT_NOT_THIS_DEVICE other-origin:STATEMENT_NOT_THIS_DEVICE",
  registration:
    "eddsa es256 allowed-extension wrong-ceremony:PASSKEY_WRONG_CEREMONY other-challenge:PASSKEY_CHALLENGE other-origin:PASSKEY_ORIGIN " +
    "cross-origin:PASSKEY_ORIGIN other-rp:PASSKEY_RP not-verified:PASSKEY_NOT_VERIFIED not-present:PASSKEY_NOT_VERIFIED no-credential:PASSKEY_NO_CREDENTIAL " +
    "other-credential-id:PASSKEY_CREDENTIAL other-key:PASSKEY_KEY rs256:PASSKEY_ALG_REFUSED trailing-bytes:PASSKEY_UNREADABLE " +
    "refused-extension:PASSKEY_UNREADABLE client-data-location:PASSKEY_UNREADABLE client-data-coordinates:PASSKEY_UNREADABLE padded-base64url:PASSKEY_UNREADABLE",
  assertion:
    "eddsa es256 es256-high-s other-credential:PASSKEY_CREDENTIAL wrong-ceremony:PASSKEY_WRONG_CEREMONY other-challenge:PASSKEY_CHALLENGE " +
    "other-origin:PASSKEY_ORIGIN cross-origin:PASSKEY_ORIGIN other-rp:PASSKEY_RP not-verified:PASSKEY_NOT_VERIFIED bad-signature:PASSKEY_SIGNATURE " +
    "es256-raw-signature:PASSKEY_SIGNATURE passkey-rs256:PASSKEY_UNREADABLE client-data-too-large:PASSKEY_UNREADABLE",
  head:
    "worked size-one junk-sibling-signature other-host:HEAD_NOT_THIS_LEDGERS signed-by-another-key:HEAD_NOT_THIS_LEDGERS keyid-did-key:HEAD_NOT_THIS_LEDGERS " +
    "host-key-did-key:HEAD_NOT_THIS_LEDGERS other-type:HEAD_NOT_THIS_LEDGERS extra-member:HEAD_NOT_THIS_LEDGERS root-uppercase:HEAD_NOT_THIS_LEDGERS " +
    "previous-larger:HEAD_NOT_THIS_LEDGERS size-zero:HEAD_NOT_THIS_LEDGERS",
  consistency: "1-7 3-7 4-7 6-7 same-size same-size-non-empty:! shrinks:! wrong-proof:! fork:! uppercase:! too-long:! not-a-list:! empty-for-growth:!",
  inclusion: `${Array.from({ length: 7 }, (_, i) => `row-${i}-of-7`).join(" ")} wrong-index:! index-at-size:! uppercase-row:! short-path:! long-path:!`,
  see: "extends same-head two-held-both-shown shorter:LEDGER_SHORTER fork:LEDGER_CHANGED no-proof:LEDGER_CHANGED other-host:HEAD_NOT_THIS_LEDGERS unsigned-head:HEAD_NOT_THIS_LEDGERS",
  admitted:
    "ok clocks-differ clocks-at-limit no-after other-hash:ROW_NOT_WHAT_WAS_SIGNED uppercase-hash:ROW_NOT_WHAT_WAS_SIGNED " +
    "other-claimed-at:ROW_NOT_WHAT_WAS_SIGNED not-in-head:ROW_NOT_WHAT_WAS_SIGNED no-extension:LEDGER_CHANGED unsigned-head:HEAD_NOT_THIS_LEDGERS",
  evidence:
    "two-seats one-seat-twice one-key another-key:! another-row-shown:! another-row-objects:! another-head-within:! another-head-path:! " +
    "take-another-passkey-names-first:! take-another-passkey-names-second:!",
  placed:
    "opening-alone opening-zones-takes takes-no-seat-held other-host:HEAD_NOT_THIS_LEDGERS head-not-held:HEAD_NOT_HELD " +
    [
      "extra-member", "missing-member", "zone-path-does-not-prove", "zone-step-moved", "zone-past-head", "zone-other-establishment", "zone-other-principal",
      "zone-not-an-entry", "opening-not-row-0", "opening-a-seats", "opening-another-host-key", "opening-not-signed-by-host", "take-by-the-host",
      "take-by-another-seat",
    ].map((s) => `${s}:ROW_NOT_WHAT_WAS_SIGNED`).join(" "),
};
const REQUIRED_CASES = KINDS.flatMap((kind) =>
  REQUIRED[kind].split(/\s+/).filter((t) => t !== "").map((token) => {
    const [slug, verdict] = token.split(":") as [string, string | undefined];
    return { name: `${kind}/${slug}`, valid: verdict === undefined, faults: verdict === undefined || verdict === "!" ? [] : [verdict] };
  }),
);
/** What §11.5 says of a required case's output, beyond its verdict. */
const REQUIRED_OUTPUT: readonly (readonly [string, string, unknown])[] = [
  ["evidence/two-seats", "says", "every-signature"],
  ["evidence/one-seat-twice", "says", "one-seat"],
  ["evidence/one-key", "says", "one-key"],
  ["admitted/clocks-differ", "clocksDiffer", true],
  ["admitted/clocks-at-limit", "clocksDiffer", false],
  ["admitted/no-after", "held", 2],
];

describe("the conformance cases (specs/tck/seat@2)", () => {
  test("the file is the format's: unique names, each <kind>/<slug>, every kind of §11.3, and faults, outputs and `at` as §11.2 has them", () => {
    expect(FILE.format).toBe("seat@2");
    const names = FILE.cases.map((c) => c.name);
    expect(names.filter((n, i) => names.indexOf(n) !== i)).toEqual([]);
    expect(FILE.cases.filter((c) => typeof c.name !== "string" || !c.name.startsWith(`${c.kind}/`) || c.name.length === c.kind.length + 1).map((c) => c.name)).toEqual([]);
    expect(FILE.cases.filter((c) => !(KINDS as readonly string[]).includes(c.kind)).map((c) => c.name)).toEqual([]);
    const present = new Set<string>(FILE.cases.map((c) => c.kind));
    expect(KINDS.filter((k) => !present.has(k))).toEqual([]);
    for (const c of FILE.cases) {
      const faults = Array.isArray(c.faults) && c.faults.length <= (c.valid ? 0 : 1) && c.faults.every((f) => (CODES as readonly string[]).includes(f));
      expect({ name: c.name, valid: typeof c.valid, faults, expect: !(c.faults.length > 0 && c.expect !== undefined), at: (c.at !== undefined) === (c.kind === "admitted") }).toEqual({
        name: c.name,
        valid: "boolean",
        faults: true,
        expect: true,
        at: true,
      });
    }
  });

  test("§9's codes are the package's own", () => {
    expect(Object.keys(SEAT_REFUSALS).sort()).toEqual([...CODES].sort());
  });

  test("every case §11.5 requires is in the file", () => {
    const names = new Set(FILE.cases.map((c) => c.name));
    expect(REQUIRED_CASES.filter((r) => !names.has(r.name)).map((r) => r.name)).toEqual([]);
  });

  test("each required case gives the verdict §11.5 gives it, and the output it names", () => {
    const byName = new Map(FILE.cases.map((c) => [c.name, c] as const));
    const wrong: string[] = [];
    for (const r of REQUIRED_CASES) {
      const c = byName.get(r.name);
      if (c !== undefined && (c.valid !== r.valid || JSON.stringify(c.faults) !== JSON.stringify(r.faults))) wrong.push(`${r.name}: ${c.valid ? "valid" : "not valid"} [${c.faults.join(", ")}]`);
    }
    for (const [name, member, value] of REQUIRED_OUTPUT) {
      const c = byName.get(name);
      if (c !== undefined && (!isObject(c.expect) || c.expect[member] !== value)) wrong.push(`${name}: its ${member} is not ${String(value)}`);
    }
    expect(wrong).toEqual([]);
  });

  for (const c of FILE.cases) {
    test(c.name, async () => {
      expect(departures(c, await outcomeOf(c))).toEqual([]);
    });
  }
});

/** A JSON value with one leaf changed: a string gets a character more, a number one more, a boolean the other. */
function changed(v: unknown): unknown {
  if (typeof v === "string") return `${v}x`;
  if (typeof v === "number") return v + 1;
  if (typeof v === "boolean") return !v;
  if (v === null || v === undefined) return "changed";
  if (Array.isArray(v)) return v.length === 0 ? [null] : [changed(v[0]), ...v.slice(1)];
  const o = v as Record<string, unknown>;
  const k = Object.keys(o).sort()[0];
  return k === undefined ? { changed: true } : { ...o, [k]: changed(o[k]) };
}

describe("the comparison bites", () => {
  const all = FILE.cases;
  const invalid = all.filter((c) => !c.valid);
  const valid = all.filter((c) => c.valid);
  const withExpect = (c: Case): { readonly expect?: unknown } => (c.expect === undefined ? {} : { expect: c.expect });

  test("a checker that accepts everything fails every case that is not valid", () => {
    expect(invalid.length).toBeGreaterThan(0);
    expect(invalid.filter((c) => departures(c, { valid: true, faults: [], ...withExpect(c) }).length === 0).map((c) => c.name)).toEqual([]);
  });

  test("a checker that refuses everything, with a code or without, fails every valid case", () => {
    expect(valid.length).toBeGreaterThan(0);
    for (const refusal of [{ valid: false, faults: ["CHALLENGE_SHAPE"] }, { valid: false, faults: [] }]) {
      expect(valid.filter((c) => departures(c, { ...refusal, ...withExpect(c) }).length === 0).map((c) => c.name)).toEqual([]);
    }
  });

  test("a checker that gives another code, one more, or none, fails every refusal", async () => {
    const coded = invalid.filter((c) => c.faults.length > 0);
    expect(coded.length).toBeGreaterThan(0);
    const missed: string[] = [];
    for (const c of coded) {
      const right = await outcomeOf(c);
      const other = CODES.find((k) => !c.faults.includes(k))!;
      if (departures(c, { ...right, faults: [other] }).length === 0) missed.push(`${c.name}: another code`);
      if (departures(c, { ...right, faults: [...c.faults, other] }).length === 0) missed.push(`${c.name}: one more`);
      if (departures(c, { ...right, faults: [] }).length === 0) missed.push(`${c.name}: none`);
    }
    expect(missed).toEqual([]);
  });

  test("a checker whose output is changed, or missing, fails every case that has one", async () => {
    const withOutput = all.filter((c) => c.expect !== undefined);
    expect(withOutput.length).toBeGreaterThan(0);
    const missed: string[] = [];
    for (const c of withOutput) {
      const right = await outcomeOf(c);
      if (departures(c, { ...right, expect: changed(c.expect) }).length === 0) missed.push(`${c.name}: changed`);
      if (departures(c, { valid: right.valid, faults: right.faults }).length === 0) missed.push(`${c.name}: missing`);
    }
    expect(missed).toEqual([]);
  });

  test("a checker that reads its own clock in place of `at` fails every valid admitted case", async () => {
    const admitted = valid.filter((c) => c.kind === "admitted");
    expect(admitted.length).toBeGreaterThan(0);
    const missed: string[] = [];
    for (const c of admitted) {
      // A clock that turns the case's answer the other way: the row's own time where the clocks differ, a day away where they agree.
      const differ = isObject(c.expect) && c.expect.clocksDiffer === true;
      const clock = differ ? Date.parse(c.input.answer.claimedAt) : Date.parse(c.at ?? "") + 86_400_000;
      if (departures(c, await admittedAt(c.input, clock)).length === 0) missed.push(c.name);
    }
    expect(missed).toEqual([]);
  });
});

/* ── private keys (§11.1) ────────────────────────────────────────────── */

/** Each DSSE payload in a value, decoded: an entry or a head carries its members inside base64. */
function payloadsOf(v: unknown, out: unknown[] = [], texts: string[] = []): { readonly values: unknown[]; readonly texts: string[] } {
  if (Array.isArray(v)) for (const x of v) payloadsOf(x, out, texts);
  else if (isObject(v)) {
    if (typeof v.payloadType === "string" && typeof v.payload === "string") {
      const text = Buffer.from(v.payload, "base64").toString("utf8");
      texts.push(text);
      try {
        const json: unknown = JSON.parse(text);
        out.push(json);
        payloadsOf(json, out, texts);
      } catch {
        /* a payload that is not JSON: its text is still scanned */
      }
    }
    for (const x of Object.values(v)) payloadsOf(x, out, texts);
  }
  return { values: out, texts };
}
const PAYLOADS = payloadsOf(FILE);
/** The file, and every payload in it, decoded. */
const CORPUS = [TEXT, ...PAYLOADS.texts].join("\n");

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const PKCS8_P256 = [Buffer.from("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420", "hex"), Buffer.from("a144034200", "hex")] as const;
const PKCS8_P256_BARE = Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex");
const SEC1_P256 = [Buffer.from("30770201010420", "hex"), Buffer.from("a00a06082a8648ce3d030107a144034200", "hex")] as const;
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** Bytes as text in every form a file might hold them. */
const formsOf = (b: Buffer): string[] => [b.toString("hex"), b.toString("hex").toUpperCase(), b.toString("base64"), b.toString("base64").replace(/=+$/, ""), b.toString("base64url")];

interface KeyOfLabel {
  /** The label's SHA-256: a seed, a scalar, a JWK's `d`, or an HMAC key. */
  readonly secret: readonly string[];
  /** That secret inside a key file: Ed25519 PKCS#8, P-256 PKCS#8 (with and without its public key) and SEC1. */
  readonly wrapped: readonly string[];
  /** The names its public half would go by, as an Ed25519 key or a P-256 key. */
  readonly names: readonly string[];
}
const KEYS = new Map<string, KeyOfLabel>();
/** What a label makes, by §11.1's rule: its SHA-256 as an Ed25519 seed, and as a P-256 scalar when it is one. */
function keyOf(label: string): KeyOfLabel {
  const known = KEYS.get(label);
  if (known !== undefined) return known;
  const d = sha256Of(label);
  const edFile = Buffer.concat([PKCS8_ED25519, d]);
  const ed = Buffer.from((createPrivateKey({ key: edFile, format: "der", type: "pkcs8" }).export({ format: "jwk" }) as { readonly x: string }).x, "base64url");
  const edDid = didOfSeatKey({ alg: "EdDSA", raw: ed });
  const wrapped = formsOf(edFile);
  const names = [edDid, toDidKey(edDid), ...formsOf(ed)];
  const scalar = BigInt(`0x${d.toString("hex")}`);
  if (scalar > 0n && scalar < P256_ORDER) {
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(d);
    const pub = ecdh.getPublicKey();
    const compressed = Buffer.concat([Buffer.of((pub[64]! & 1) === 1 ? 3 : 2), pub.subarray(1, 33)]);
    const did = didOfDeviceKey(new Uint8Array(pub));
    names.push(did, toDidKey(did), ...formsOf(pub), ...formsOf(compressed));
    wrapped.push(...formsOf(Buffer.concat([PKCS8_P256[0], d, PKCS8_P256[1], pub])), ...formsOf(Buffer.concat([PKCS8_P256_BARE, d])), ...formsOf(Buffer.concat([SEC1_P256[0], d, SEC1_P256[1], pub])));
  }
  const made = { secret: formsOf(d), wrapped, names };
  KEYS.set(label, made);
  return made;
}

/**
 * The labels whose secret is in the text. A label is a key's when the text names the key it makes (§11.1: a public key,
 * a did:kash or a did:key), or when a case names it as a `secretLabel`: then its SHA-256 may not appear in any form. Every
 * other label's SHA-256 may stand alone, because §11 makes some public on purpose (a challenge's nonce, a row's hash in
 * the tree kinds), but never inside a key file.
 */
function leaksIn(text: string, labels: Iterable<string>, secretLabels: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const label of labels) {
    const k = keyOf(label);
    const isKey = secretLabels.has(label) || k.names.some((n) => text.includes(n));
    for (const form of isKey ? [...k.secret, ...k.wrapped] : k.wrapped) if (text.includes(form)) out.push(`${JSON.stringify(label)} -> ${form.slice(0, 12)}...`);
  }
  return out;
}

/** The string literals of a JavaScript source: as written, and, for a double-quoted one, as JSON reads it. */
function literalsOf(source: string): Set<string> {
  const found = new Set<string>();
  for (const m of source.matchAll(/"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`/g)) {
    found.add(m[1] ?? m[2] ?? m[3] ?? "");
    if (m[1] !== undefined) {
      try {
        found.add(JSON.parse(`"${m[1]}"`) as string);
      } catch {
        /* an escape JSON does not read */
      }
    }
  }
  return found;
}

/** The labels §10 and §11.4 name for keys and secrets, whatever form the generator builds them in. */
const SPEC_LABELS = [
  "seat@2 worked example host", "seat@2 worked example organisation", "seat@2 worked example device", "seat@2 worked example passkey",
  "seat@2 worked example passkey es256", "seat@2 worked example host secret", "seat@2 worked example other part secret",
  "seat@2 tck host", "seat@2 tck organisation", "seat@2 tck host secret", "seat@2 tck device a", "seat@2 tck device b", "seat@2 tck passkey a",
  "seat@2 tck passkey b",
];

describe("no case holds private key material (§11.1)", () => {
  const generator = readFileSync(join(DIR, "make-cases.mjs"), "utf8");
  const secretLabels = new Set<string>(["seat@2 worked example host secret", "seat@2 worked example other part secret", "seat@2 tck host secret"]);
  for (const c of FILE.cases) if (isObject(c.input) && typeof c.input.secretLabel === "string") secretLabels.add(c.input.secretLabel);
  const labels = new Set<string>([...literalsOf(generator), ...SPEC_LABELS, ...secretLabels]);

  test("no member, in the file or in a payload, is named for a private key, and no text is a PEM private key", () => {
    const found: string[] = [];
    const walk = (v: unknown, at: string): void => {
      if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${at}[${i}]`));
      else if (isObject(v)) {
        for (const [k, x] of Object.entries(v)) {
          if (/^(d|priv|private|privateKey|secret|seed|scalar|sk)$/i.test(k)) found.push(`${at}.${k}`);
          walk(x, `${at}.${k}`);
        }
      } else if (typeof v === "string" && /PRIVATE KEY/.test(v)) found.push(at);
    };
    walk(FILE, "$");
    PAYLOADS.values.forEach((v, i) => walk(v, `payload ${i}`));
    expect(found).toEqual([]);
  });

  test("no secret the generator's labels make is in the file or its payloads: in hex, base64 or base64url, alone or in a key file, as an Ed25519 seed or a P-256 scalar", () => {
    expect(labels.size).toBeGreaterThan(10);
    expect(leaksIn(CORPUS, labels, secretLabels)).toEqual([]);
  });

  test("the scan bites: a key's secret, planted in any form, is found; and any label's, inside a key file", () => {
    const keys = [...labels].filter((l) => keyOf(l).names.some((n) => CORPUS.includes(n)));
    expect(keys.length).toBeGreaterThan(0);
    const key = keyOf(keys[0]!);
    for (const form of [...key.secret, ...key.wrapped]) expect({ form, found: leaksIn(`${CORPUS}\n${form}`, [keys[0]!], new Set()).length > 0 }).toEqual({ form, found: true });
    const planted = "seat@2 tck a label no case uses";
    for (const form of keyOf(planted).wrapped) expect({ form, found: leaksIn(`${CORPUS}\n${form}`, [planted], new Set()).length > 0 }).toEqual({ form, found: true });
    expect(leaksIn(`${CORPUS}\n${keyOf(planted).secret[0]!}`, [planted], new Set([planted])).length).toBeGreaterThan(0);
  });
});
