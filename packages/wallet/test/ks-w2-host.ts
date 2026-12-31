/**
 * KS-W2's test parties: a host that signs its own records and asks for acceptances, and a wallet over a store a test
 * can read, stop and fail. Every key is made in the test and written nowhere.
 */

import { sha256Hex } from "@kashscript/attest/chain";
import { COUNTERSIGN_BUNDLE_FORMAT, DST_COUNTERSIGN_REQUEST, type CountersignBundle, type SignedCountersignRequest } from "@kashscript/attest/countersign";
import { pae, signEnvelope, type DsseEnvelope, type DsseSigner } from "@kashscript/attest/dsse";
import { base64ToBytes, bytesToBase64 } from "@kashscript/attest/ed25519";
import { recordIdOf, statusEntryOf, type HeldKey, type HoldingManifest } from "@kashscript/attest/holder";
import { signBytes } from "@kashscript/attest/signing";
import { deriveDid, deriveDidP256, generateKeyPair, generateP256KeyPair, signEventWith, type EventSigner } from "@kashscript/identity-core";
import { openWallet, type CountersignResult, type CountersignView, type Wallet } from "../src/index";
import { MemoryStore } from "../src/adapters/memory-store";
import { newAgreementKeyPair, softwareRoot } from "../src/adapters/software-root";
import type { WalletCore } from "../src/core";
import { seededRandom } from "../src/crypto/drbg";
import { WalletError } from "../src/errors";
import { PracticePublisher, PRACTICE_T0 } from "../src/headless";
import { practiceHardwareSigners } from "../src/headless/practice/hardware";
import type { HardwareRoot, HardwareSigners, HttpRequest, RootStrength, Transport } from "../src/platform";

export const T0 = PRACTICE_T0;
export const HOUR = 3_600;
export const DAY = 86_400;
export const WORK = "application/vnd.oreoasis.work-record+json";
export const AGENT_RECEIPT = "application/vnd.oreoasis.agent-receipt+json";
/** What an issuer asks today, word for word (the engine's). */
export const ACCEPTED = "The output described in this record was received and accepted.";

const enc = new TextEncoder();
export const utf8 = (s: string): Uint8Array => enc.encode(s);
export const b64 = (bytes: Uint8Array): string => bytesToBase64(bytes);

/** Any party that signs: a host, another host, a doer. */
export interface Party {
  readonly did: string;
  readonly dsse: DsseSigner;
  readonly event: EventSigner;
}

export async function party(alg: "Ed25519" | "ES256" = "Ed25519"): Promise<Party> {
  if (alg === "ES256") {
    const kp = await generateP256KeyPair();
    const did = deriveDidP256(kp.publicKey);
    return { did, dsse: { alg: "ES256", ...kp, keyid: did }, event: { alg: "es256", ...kp } as EventSigner };
  }
  const kp = await generateKeyPair();
  const did = deriveDid(kp.publicKey);
  return { did, dsse: { ...kp, keyid: did }, event: { alg: "ed25519", privateKey: kp.privateKey } as EventSigner };
}

/** A party that signs under a web identifier, and its key as a wallet is given one (Ed25519). */
export async function namedOnTheWeb(did: string): Promise<{ readonly by: Party; readonly key: HeldKey }> {
  const by = await party();
  const { publicKey } = by.dsse as unknown as { readonly publicKey: Uint8Array };
  return { by: { ...by, did }, key: { keyid: did, alg: "Ed25519", publicKeyHex: [...publicKey].map((x) => x.toString(16).padStart(2, "0")).join(""), note: "a test's" } };
}

/** A record of a stay delivered, as a host's book writes one. */
export const stay = (over: Readonly<Record<string, unknown>> = {}): Record<string, unknown> => ({
  spec: "oreoasis.work-record/1",
  receiptId: "01JDPRACT1CEKSW2000000STAY",
  org: "sample-guesthouse",
  shape: "accepted",
  action: { type: "booking.delivered", summary: "Two nights in the room over the garden." },
  status: "completed",
  timestamp: new Date((T0 - DAY) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  ...over,
});

export const recordOf = (by: Party, payload: unknown = stay(), type: string = WORK): Promise<DsseEnvelope> => signEnvelope(payload, type, by.dsse);

/** A record over exactly these bytes, whatever they are, signed as DSSE signs them. */
export async function recordOver(by: Party, bytes: Uint8Array, type: string = WORK, payload: string = b64(bytes)): Promise<DsseEnvelope> {
  const sig = await signBytes(by.dsse, pae(type, bytes), "der");
  return { payloadType: type, payload, signatures: [{ keyid: by.did, sig: b64(sig) }] };
}

export const alsoSignedBy = async (record: DsseEnvelope, by: Party): Promise<DsseEnvelope> => {
  const sig = await signBytes(by.dsse, pae(record.payloadType, base64ToBytes(record.payload)), "der");
  return { ...record, signatures: [...record.signatures, { keyid: by.did, sig: b64(sig) }] };
};

let asked = 0;
type Members = Readonly<Record<string, unknown>>;

/** What a host's request says of a record: every member attest names, and `over` in their place. A member set to `undefined` is left out. */
export async function bodyOf(by: Party, record: DsseEnvelope, over: Members = {}): Promise<Record<string, unknown>> {
  const body: Record<string, unknown> = {
    requestId: `csr_${(++asked).toString(16).padStart(32, "0")}`,
    requesterDid: by.did,
    subjectPayloadType: record.payloadType,
    subjectDigestSha256: await sha256Hex(base64ToBytes(record.payload)),
    statement: ACCEPTED,
    disclosures: [
      { label: "From", value: "A sample guesthouse" },
      { label: "Two nights", value: "The room over the garden" },
    ],
    nonceB64: b64(crypto.getRandomValues(new Uint8Array(32))),
    issuedAtUnix: T0 - HOUR,
    expiresAtUnix: T0 + 7 * DAY,
    relationshipContext: "sample-acceptance:01JDPRACT1CEKSW2000000STAY",
    withdrawalFeed: null,
    ...over,
  };
  for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
  return body;
}

export const HEADER = { typ: "countersign-request", v: 1 } as const;

/** The host asks: a signed request about a record. */
export async function askFor(by: Party, record: DsseEnvelope, over: Members = {}, opts: { readonly header?: Members; readonly dst?: string; readonly signedBy?: Party } = {}): Promise<SignedCountersignRequest> {
  const header = opts.header ?? HEADER;
  const body = await bodyOf(by, record, over);
  const signature = await signEventWith(header, body, (opts.signedBy ?? by).event, { dst: opts.dst ?? DST_COUNTERSIGN_REQUEST });
  return { header, body, signature } as unknown as SignedCountersignRequest;
}

/* ── the wallet ────────────────────────────────────────────────────────── */

export interface Phone {
  readonly wallet: Wallet;
  readonly clock: { t: number };
  readonly store: MemoryStore;
  readonly publisher: PracticePublisher;
  /** Every request the wallet gave its transport. */
  readonly sent: HttpRequest[];
  /** What the transport answers. Swap it in a test. */
  readonly net: { answer: Transport };
  /** Every stored name and byte, as one text: what changes nothing leaves it the same. */
  readonly stored: () => string;
  /** The app closed and opened again over the same store. */
  readonly reopen: () => Promise<Wallet>;
}

/** The wallet's private parts, which only a test takes hold of: to set a scene or to read what was written. */
export const coreOf = (wallet: Wallet): WalletCore => (wallet as unknown as { readonly core: WalletCore }).core;

/**
 * A wallet that is no practice one unless asked: its root says `browser`, over a store in memory. `chip` gives it keys
 * in a stand-in for a phone's secure chip (ES256), or in what a test makes of that stand-in.
 */
export async function aPhone(
  opts: { readonly seed?: string; readonly strength?: RootStrength; readonly chip?: boolean | ((chip: HardwareSigners) => HardwareSigners); readonly offline?: boolean } = {},
): Promise<Phone> {
  const seed = opts.seed ?? "ks-w2";
  const clock = { t: T0 };
  const now = (): number => clock.t;
  const store = new MemoryStore();
  const sent: HttpRequest[] = [];
  const net: { answer: Transport } = { answer: async () => ({ status: 404, text: "" }) };
  const publisher = await PracticePublisher.create(now);
  const standIn = opts.chip === undefined || opts.chip === false ? null : practiceHardwareSigners(seededRandom(`${seed}/chip`), "a stand-in chip");
  const signers = standIn !== null && typeof opts.chip === "function" ? opts.chip(standIn) : standIn;
  let root: HardwareRoot | null = null;
  let opened = 0;
  let live: Wallet | null = null;
  const open = async (): Promise<Wallet> => {
    if (live !== null) await live.close();
    live = await openWallet(
      {
        roots: {
          open: async () => root,
          create: async () => (root = await softwareRoot(await newAgreementKeyPair(), { strength: opts.strength ?? "browser", where: "browser", unlock: "none", weaker: true, text: "a test's root" })),
        },
        store,
        random: seededRandom(`${seed}/${++opened}`),
        now,
        transport:
          opts.offline === true
            ? null
            : async (req) => {
                sent.push(req);
                return net.answer(req);
              },
        signers,
      },
      { pinnedPublishers: [publisher.did] },
    );
    await live.unlock();
    return live;
  };
  const wallet = await open();
  const stored = (): string =>
    [...store.snapshot().entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, bytes]) => `${name}=${b64(bytes)}`)
      .join("\n");
  return { wallet, clock, store, publisher, sent, net, stored, reopen: open };
}

/**
 * A stand-in chip a test can watch: it counts the signatures it gives, and a test may step in before a key is made or a
 * signature given (to say no, to turn the switch, to move the clock).
 */
export function watchedChip(): { readonly seen: { signs: number; beforeKey: () => Promise<void>; beforeSign: (nth: number) => Promise<void> }; readonly chip: (c: HardwareSigners) => HardwareSigners } {
  const seen = { signs: 0, beforeKey: async (): Promise<void> => undefined, beforeSign: async (_nth: number): Promise<void> => undefined };
  return {
    seen,
    chip: (c) => ({
      ...c,
      create: async () => {
        await seen.beforeKey();
        return c.create();
      },
      sign: async (handle, message, prompt) => {
        await seen.beforeSign(++seen.signs);
        return c.sign(handle, message, prompt);
      },
    }),
  };
}

export type Accepted = Extract<CountersignResult, { readonly status: "signed" }>;

/** The person says yes to a view, their choice about the place made first. */
export async function accepted(p: Phone, view: CountersignView): Promise<Accepted> {
  const done = await p.wallet.countersign.accept(view);
  if (done.status !== "signed") throw new Error(`not signed: ${done.status}`);
  return done;
}

/** What an issuer makes of the body it is sent: the bundle a stranger checks. */
export const bundleOf = (body: Accepted["body"]): CountersignBundle => ({ formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: body.envelope, request: body.request, acceptances: [body.acceptance] });

/**
 * Keep a withdrawn bundle in which something else is wrong, as a wallet did on attest `0.3.0-alpha.13` and before, which
 * answered with the withdrawal alone: under the manifest that wallet wrote. A phone may hold one still. attest refuses
 * one now (KS-B2), so the wallet keeps no new one, and that is looked at first.
 */
export async function keptBefore(p: Phone, value: CountersignBundle): Promise<string> {
  const { records } = coreOf(p.wallet);
  const artifact = { kind: "countersign-bundle" as const, value };
  const today = await records.build(artifact, { relationship: null, declaredRetention: null, keepUnlisted: true });
  if (today.status !== "refused") throw new Error(`kept today as well: ${today.status}`);
  const manifest: HoldingManifest = {
    recordId: await recordIdOf(artifact),
    issuer: value.request.body.requesterDid,
    relationship: null,
    type: { tag: value.subject.payloadType, family: "dsse-type", attestation: "countersigned" },
    receivedAtUnix: p.clock.t,
    expiresAtUnix: null,
    retentionSource: "none-declared",
    status: statusEntryOf(JSON.parse(new TextDecoder().decode(base64ToBytes(value.subject.payload)))),
    listing: "unlisted",
    keptUnlistedAtUnix: p.clock.t,
  };
  return records.hold({ manifest, artifact }, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
}

/** Run a step where the runtime reads no Ed25519 key to check a signature with, as an older browser does. It still signs. */
export async function withoutEd25519<T>(step: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as { importKey: (format: string, ...rest: unknown[]) => Promise<unknown> };
  const real = subtle.importKey;
  subtle.importKey = (format, ...rest) =>
    format === "raw" && JSON.stringify(rest[1]).includes("Ed25519") ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : real.call(subtle, format, ...rest);
  try {
    return await step();
  } finally {
    subtle.importKey = real;
  }
}

/** What a call came to on a phone that was out of memory once. */
export interface Short<T> {
  /** How often the call asked for room, up to its end. */
  readonly asked: number;
  /** What it answered, or null where it threw. */
  readonly value: T | null;
  /** The wallet's word where it refused, or null: it answered, or threw the runtime's own error, which says nothing of anyone. */
  readonly word: string | null;
}

/**
 * Run a call on a phone that is out of memory once: the `nth` time the call asks for room it is refused, as a runtime
 * refuses it (a `RangeError`), and so are the next ones, `steps` in all; every other time it is given. What is asked for:
 * bytes, a text from bytes, a text's bytes, base64 and JSON, both ways. So a test can walk each place in turn; `nth` 0
 * refuses none.
 */
export async function shortOnce<T>(nth: number, call: () => Promise<T>, steps = 1): Promise<Short<T>> {
  let asked = 0;
  const room = (): void => {
    asked++;
    if (nth > 0 && asked >= nth && asked < nth + steps) throw new RangeError("Out of memory");
  };
  const undo: (() => void)[] = [];
  const instead = (holder: object, name: string, made: (real: never) => unknown): void => {
    const h = holder as Record<string, unknown>;
    const real = h[name];
    h[name] = made(real as never);
    undo.push(() => void (h[name] = real));
  };
  instead(globalThis, "Uint8Array", (real: Uint8ArrayConstructor) => {
    const asking: Uint8ArrayConstructor = new Proxy(real, {
      construct(bytes, args, self) {
        room();
        return Reflect.construct(bytes, args, self === asking ? bytes : self) as object;
      },
    });
    return asking;
  });
  const asks: readonly (readonly [object, string])[] = [[TextDecoder.prototype, "decode"], [TextEncoder.prototype, "encode"], [globalThis, "atob"], [globalThis, "btoa"], [JSON, "parse"], [JSON, "stringify"]];
  for (const [holder, name] of asks) {
    instead(holder, name, (real: (...args: unknown[]) => unknown) => function (this: unknown, ...args: unknown[]): unknown {
      room();
      return real.apply(this, args);
    });
  }
  try {
    const value = await call();
    return { asked, value, word: null };
  } catch (e) {
    return { asked, value: null, word: e instanceof WalletError ? `${e.code}${e.detail === null ? "" : `: ${e.detail}`}` : null };
  } finally {
    for (const back of undo) back();
  }
}

/** What a call refused with: the wallet's own code, or the name of whatever else was thrown, which a test never wants. */
export async function refusal(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
  } catch (e) {
    return e instanceof WalletError ? e.code : `not the wallet's: ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`;
  }
  return "no refusal";
}
