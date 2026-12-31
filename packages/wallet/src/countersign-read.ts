/**
 * What a request to accept a record says, and the record it is about, read into the wallet's own copies (KS-W2).
 *
 * Nothing after this touches the object an app handed over: each member is read once, by name, within the bounds below,
 * and what is checked, shown, signed and kept is the copy. **A member the format does not name is refused wherever the
 * request's digest covers it,** because the person would sign for something no one showed them. One beside what is signed
 * was signed by no one, and is left out.
 *
 * Pure: no store, no key, no network, no clock.
 */

import { COUNTERSIGN_MAX_TTL_SECONDS, type CountersignBundle, type SignedCountersignRequest } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { base64ToBytes, bytesToBase64, concat, sha256Hex, utf8, utf8Decode } from "./crypto/bytes";
import { WalletError, type WalletErrorCode } from "./errors";
import { DEEPEST_JSON, hidesText, readJsonText, showsNothing } from "./json-text";
import { signerOf } from "./keys";
import { rethrowIfOutOfRoom } from "./runtimes-own";
import { MAX_SIGNED_PAYLOAD_BYTES } from "./sign";

/**
 * The payload types a person accepts through the wallet: the two an issuer asks acceptances of. Everything else is
 * refused, because the acceptance's first signature is over the exact bytes the first signer signed: on a mandate, a list
 * or a rule it would be the person's own act. Adding one is a change to this file, made on purpose, and a test walks
 * attest's registry so that each new row is put on one side by hand.
 */
export const COUNTERSIGNABLE_PAYLOAD_TYPES: readonly string[] = [
  "application/vnd.oreoasis.work-record+json",
  "application/vnd.oreoasis.agent-receipt+json",
];

/**
 * The most of a request and of a record that is read, in characters as JavaScript counts a text's length, but for the
 * payload (bytes) and the counts. One past any is refused before anything costly is done with it.
 */
export const COUNTERSIGN_LIMITS = {
  /** The record's payload, in bytes. */
  payload: MAX_SIGNED_PAYLOAD_BYTES,
  /** How deep its JSON nests. */
  depth: DEEPEST_JSON,
  signatures: 8,
  /** A key's name: a signature's `keyid`, the requester. */
  name: 256,
  /** A signature's text. */
  signature: 256,
  /** A payload type. */
  type: 128,
  statement: 2_000,
  /** How many signed lines a request carries. */
  lines: 64,
  label: 200,
  value: 2_000,
  context: 500,
  /** The request's id, and its nonce. */
  id: 128,
  /** The address of the feed for withdrawals. Where an acceptance goes is a line's value. */
  address: 2_000,
  /** The whole request, as JSON. */
  request: 65_536,
  /** How long a request may be open, in seconds: attest's own ceiling. */
  window: COUNTERSIGN_MAX_TTL_SECONDS,
} as const;

/**
 * The label of the signed line that says where an acceptance goes (specs/wallet.md). The request's format has no member
 * for an address, and its lines have room: the requester signs this one, and the person is shown it with the others.
 */
export const ACCEPTANCE_ADDRESS_LABEL = "Acceptance goes to";

/** A signer's one name: `did:kash:X` and `did:kash:X#c` are one key. A name that is no key is itself. */
export const nameOf = (did: string): string => signerOf(did) ?? did;

/** What a signer says beside its key where it names it (`X#this`), or nothing where that is the key once more. */
export function besideKey(keyid: string): string {
  const at = `${keyid}#`.indexOf("#");
  const said = keyid.slice(at + 1);
  return keyid.slice(0, at).endsWith(said) ? "" : said;
}

/**
 * The one name of the key an acceptance in a kept record says signed it, or null where it names none. A record kept on
 * an attest before `0.3.0-alpha.14` may hold, beside one that was withdrawn, another that is no acceptance at all.
 */
export function acceptorOf(acceptance: CountersignBundle["acceptances"][number] | null | undefined): string | null {
  const by: unknown = acceptance?.body?.countersignerDid;
  return typeof by === "string" ? nameOf(by) : null;
}

/** A record as it was signed: its bare envelope, its bytes, and what they say. */
export interface ReadRecord {
  readonly envelope: DsseEnvelope;
  readonly bytes: Uint8Array;
  readonly text: string;
  readonly payload: Readonly<Record<string, unknown>>;
  /** SHA-256 of the payload's bytes, as the request names it. */
  readonly digestSha256: string;
}

/** A name as base64 writes it wherever it begins, in either alphabet: three texts, each of what the name alone decides. */
function inBase64(name: string): readonly string[] {
  const bytes = utf8(name);
  return [0, 1, 2].map((before) => bytesToBase64(concat(new Uint8Array(before), bytes)).slice(Math.ceil((before * 8) / 6), Math.floor(((before + bytes.length) * 8) / 6)));
}

/**
 * Whether a text says one of these names: as it is, or inside what is encoded in it once, by percent signs or in base64.
 * A name is looked for as each encoding writes it, so nothing of a stranger's is decoded, and nothing beside a name hides
 * it: a letter of another script, bytes that are no text, a percent sign that encodes nothing.
 */
export function saysOneOf(text: string, names: readonly string[]): boolean {
  const plain = text.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
  const said = plain === text ? text : `${text}\n${plain}`;
  return names.some((name) => said.includes(name) || inBase64(name).some((written) => said.includes(written)));
}

type Refuse = (why: string) => never;
const refuseAs =
  (code: WalletErrorCode): Refuse =>
  (why) => {
    throw new WalletError(code, why);
  };

/** Run a read of an app's object. Whatever its members throw (a getter, a proxy) is the same refusal as any other, but a device's own want of memory. */
function reading<T>(code: WalletErrorCode, read: (refuse: Refuse) => T): T {
  try {
    return read(refuseAs(code));
  } catch (e) {
    rethrowIfOutOfRoom(e);
    if (e instanceof WalletError) throw e;
    throw new WalletError(code, "it cannot be read");
  }
}

/**
 * The members of an object by these names, each read once; absent and `undefined` are one. `signed`: the whole object is
 * under a signature, so a member with any other name is refused. Otherwise it is left out.
 */
function membersOf(given: unknown, what: string, names: readonly string[], signed: "signed" | "unsigned", refuse: Refuse): Readonly<Record<string, unknown>> {
  if (typeof given !== "object" || given === null || Array.isArray(given)) return refuse(`${what} is not an object`);
  if (signed === "signed") for (const name of Object.keys(given)) if (!names.includes(name)) refuse(`${what} has a member the format does not name`);
  const out: Record<string, unknown> = {};
  for (const name of names) {
    const value = (given as Readonly<Record<string, unknown>>)[name];
    if (value !== undefined) out[name] = value;
  }
  return out;
}

/** A list's members, no more than `most` of them, each read once. */
function listOf(given: unknown, what: string, most: number, refuse: Refuse): readonly unknown[] {
  if (!Array.isArray(given)) return refuse(`${what} is not a list`);
  const length = given.length;
  if (length > most) refuse(`${what} has more than ${most} members`);
  return Array.from({ length }, (_, i) => (given as readonly unknown[])[i]);
}

function textOf(value: unknown, what: string, most: number, refuse: Refuse): string {
  if (typeof value !== "string") return refuse(`${what} is not a text`);
  if (value.length > most) refuse(`${what} is longer than ${most} characters`);
  return value;
}

/** An id, a nonce, a name, a type, an address: printable ASCII and no space. Words joined by dashes still fit, so the view carries each that is signed. */
function tokenOf(value: unknown, what: string, most: number, refuse: Refuse): string {
  const text = textOf(value, what, most, refuse);
  return /^[\x21-\x7e]*$/.test(text) ? text : refuse(`${what} is not printable ASCII with no space`);
}

function secondsOf(value: unknown, what: string, refuse: Refuse): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : refuse(`${what} is not a whole number of seconds`);
}

const BODY = ["requestId", "requesterDid", "subjectPayloadType", "subjectDigestSha256", "statement", "disclosures", "nonceB64", "issuedAtUnix", "expiresAtUnix", "relationshipContext", "withdrawalFeed"] as const;
/** What a Kash-Event's signature is written with. None of it is under the signature itself. */
const EVENT_SIGNATURE = ["alg", "sig", "dst", "encoding", "kid"] as const;

/**
 * The request, as attest's format names it and inside the bounds, or `REQUEST_INVALID`. The words a person reads (the
 * statement, the lines, the context) are judged by {@link plainWords}, whose refusal says so.
 */
export function readRequest(given: unknown): SignedCountersignRequest {
  return reading("REQUEST_INVALID", (refuse) => {
    const L = COUNTERSIGN_LIMITS;
    const top = membersOf(given, "the request", ["header", "body", "signature"], "unsigned", refuse);

    const header = membersOf(top.header, "the request's header", ["typ", "v"], "signed", refuse);
    if (header.typ !== "countersign-request" || header.v !== 1) refuse("the header is not a countersign request's, version 1");

    const b = membersOf(top.body, "the request's body", BODY, "signed", refuse);
    const digest = textOf(b.subjectDigestSha256, "the record's digest", 64, refuse);
    if (!/^[0-9a-f]{64}$/.test(digest)) refuse("the record's digest is not a SHA-256 in lowercase hex");
    const issuedAtUnix = secondsOf(b.issuedAtUnix, "issuedAtUnix", refuse);
    const expiresAtUnix = secondsOf(b.expiresAtUnix, "expiresAtUnix", refuse);
    if (expiresAtUnix < issuedAtUnix) refuse("the request ends before it begins");
    const body = {
      requestId: tokenOf(b.requestId, "requestId", L.id, refuse),
      requesterDid: tokenOf(b.requesterDid, "requesterDid", L.name, refuse),
      subjectPayloadType: tokenOf(b.subjectPayloadType, "subjectPayloadType", L.type, refuse),
      subjectDigestSha256: digest,
      statement: textOf(b.statement, "the statement", L.request, refuse),
      disclosures: listOf(b.disclosures, "the lines", L.lines, refuse).map((given) => {
        const line = membersOf(given, "a line", ["label", "value"], "signed", refuse);
        return { label: textOf(line.label, "a line's label", L.label, refuse), value: textOf(line.value, "a line's value", L.value, refuse) };
      }),
      nonceB64: tokenOf(b.nonceB64, "nonceB64", L.id, refuse),
      issuedAtUnix,
      expiresAtUnix,
      relationshipContext: textOf(b.relationshipContext, "the context", L.context, refuse),
      // Absent and `null` say the same and are two digests, so each is kept as it came.
      ...(b.withdrawalFeed === undefined ? {} : { withdrawalFeed: b.withdrawalFeed === null ? null : tokenOf(b.withdrawalFeed, "withdrawalFeed", L.address, refuse) }),
    };

    const s = membersOf(top.signature, "the request's signature", EVENT_SIGNATURE, "unsigned", refuse);
    const signature = {
      alg: tokenOf(s.alg, "the signature's alg", 32, refuse),
      sig: tokenOf(s.sig, "the signature", L.signature, refuse),
      dst: textOf(s.dst, "the signature's dst", L.type, refuse), // it ends with a new line, and attest holds it to the one it names
      ...(s.encoding === undefined ? {} : { encoding: tokenOf(s.encoding, "the signature's encoding", 32, refuse) }),
      ...(s.kid === undefined ? {} : { kid: tokenOf(s.kid, "the signature's kid", L.name, refuse) }),
    };

    const request = { header: { typ: "countersign-request", v: 1 }, body, signature };
    if (JSON.stringify(request).length > L.request) refuse(`the request is longer than ${L.request} characters`);
    return request as unknown as SignedCountersignRequest;
  });
}

/** The record, as DSSE defines an envelope and as its bytes say, or `SUBJECT_INVALID`. */
export async function readRecord(given: unknown): Promise<ReadRecord> {
  const { envelope, bytes, text, payload } = reading("SUBJECT_INVALID", (refuse) => {
    const L = COUNTERSIGN_LIMITS;
    const e = membersOf(given, "the record", ["payloadType", "payload", "signatures"], "unsigned", refuse);
    const envelope = {
      payloadType: tokenOf(e.payloadType, "payloadType", L.type, refuse),
      payload: textOf(e.payload, "the payload", Math.ceil(L.payload / 3) * 4, refuse),
      signatures: listOf(e.signatures, "signatures", L.signatures, refuse).map((given) => {
        const s = membersOf(given, "a signature", ["keyid", "sig"], "unsigned", refuse);
        return { keyid: tokenOf(s.keyid, "a signature's keyid", L.name, refuse), sig: tokenOf(s.sig, "a signature", L.signature, refuse) };
      }),
    };
    if (envelope.signatures.length === 0) refuse("the record is signed by no one");
    const bytes = base64ToBytes(envelope.payload);
    if (bytes.length > L.payload) refuse(`the payload is larger than ${L.payload} bytes`);
    // One spelling, so one record is one text wherever it is kept or compared.
    if (bytesToBase64(bytes) !== envelope.payload) refuse("the payload is not standard base64 in its one spelling");
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) refuse("the payload begins with a byte order mark");
    const text = utf8Decode(bytes);
    if (text === null) return refuse("the payload is not UTF-8");
    const read = readJsonText(text);
    if (!read.ok) return refuse(`the payload: ${read.fault}`);
    if (typeof read.value !== "object" || read.value === null || Array.isArray(read.value)) return refuse("the payload is not a JSON object");
    return { envelope, bytes, text, payload: read.value as Readonly<Record<string, unknown>> };
  });
  return { envelope, bytes, text, payload, digestSha256: await sha256Hex(bytes) };
}

/**
 * Where the request says its acceptance goes: its one line of that label, when it is a plain https address in the one
 * spelling every reader of addresses gives it, so what the person was shown is where it goes. Null: nowhere from here.
 * The request of a record an app kept itself was never read by {@link readRequest}, so its lines may be anything.
 */
export function addressNamed({ body }: SignedCountersignRequest): URL | null {
  const lines: SignedCountersignRequest["body"]["disclosures"] = Array.isArray(body.disclosures) ? body.disclosures : [];
  const [line, ...more] = lines.filter((d) => d?.label === ACCEPTANCE_ADDRESS_LABEL);
  if (line === undefined || more.length > 0) return null;
  let url: URL;
  try {
    url = new URL(line.value);
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return null;
  }
  // A parser gives an empty fragment as none, so the sign itself is looked for.
  const plain = url.protocol === "https:" && url.username === "" && url.password === "" && !line.value.includes("#");
  return plain && url.href === line.value ? url : null;
}

/** The words a person signs for: there, no longer than the bound, and hiding nothing. `STATEMENT_REFUSED` otherwise. */
export function plainWords(request: SignedCountersignRequest): void {
  const refuse = refuseAs("STATEMENT_REFUSED");
  const { statement, disclosures, relationshipContext } = request.body;
  if (showsNothing(statement)) refuse("the statement is empty, or a screen shows nothing of it");
  if (statement.length > COUNTERSIGN_LIMITS.statement) refuse(`the statement is longer than ${COUNTERSIGN_LIMITS.statement} characters`);
  for (const text of [statement, relationshipContext, ...disclosures.flatMap((d) => [d.label, d.value])]) {
    if (hidesText(text)) refuse("the statement, a line or the context holds a character that hides text or turns it round");
  }
}
