/**
 * KS-B3: what the wallet reads, on a phone that is out of memory for a moment, or whose WebCrypto does not know the
 * algorithm a signature needs. Neither says anything of the offer, the request, the backup, the file or the receipt, so
 * none of them is called one that cannot be read, that does not check out or that is not theirs, and none is left out
 * without a word. The runtime's own error comes through; where the wallet has a word for a runtime that lacks an
 * algorithm (`RUNTIME_UNSUPPORTED`), it says that one.
 */

import { join } from "node:path";
import { describe, expect, setDefaultTimeout, test } from "bun:test";
import type { SignedCountersignRequest } from "@kashscript/attest/countersign";
import { isAlgorithmUnsupported, KashCryptoError } from "@kashscript/identity-core";
import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { refusedInTurn, untrueOf } from "../../attest/test/helpers/no-room";
import { addressNamed, ACCEPTANCE_ADDRESS_LABEL } from "../src/countersign-read";
import { openAead, sealAead } from "../src/crypto/aead";
import { buf, partBytes, utf8, utf8Decode } from "../src/crypto/bytes";
import { hpkeOpen, hpkeSeal } from "../src/crypto/hpke";
import { decryptKeyBackup, encryptKeyBackup } from "../src/crypto/jwe";
import { WalletError } from "../src/errors";
import { checkRuntime } from "../src/expo";
import { createHeadlessWallet, PRACTICE_T0 } from "../src/headless";
import type { Wallet } from "../src/index";
import { readJsonText } from "../src/json-text";
import { systemRandom } from "../src/platform";
import { parseRequest } from "../src/present";
import { httpsOrigin, parseInput, PRE_AUTH } from "../src/receive";
import { detectKind, signedPayloadOf } from "../src/records";
import type { HelperEnrolment } from "../src/recovery";
import { counterpartyOf } from "../src/relationships";
import { runtimesOwn, wordForIt } from "../src/runtimes-own";
import { practiceWorld, readVector } from "./helpers";
import { noRoomForAnAddress, onAnOldPhone, withoutCiphers } from "./ks-b3-host";
import { refusal, shortOnce, withoutEd25519 } from "./ks-w2-host";
import { makeTestVerifier } from "./x509-builder";

setDefaultTimeout(240_000);

const ORIGIN = "https://place.practice.invalid";
const PLACE = "https://cafe.practice.invalid";
const OUT_OF_MEMORY = "RangeError: Out of memory";

const OFFER = JSON.stringify({ credential_issuer: ORIGIN, credential_configuration_ids: ["a-record"], grants: { [PRE_AUTH]: { "pre-authorized_code": "a-code" } } });
const OFFER_LINK = `openid-credential-offer://?credential_offer=${encodeURIComponent(OFFER)}`;
const REQUEST = {
  client_id: "did:kash:practice",
  response_type: "vp_token",
  response_mode: "direct_post",
  response_uri: `${ORIGIN}/response`,
  nonce: "a-nonce",
  dcql_query: JSON.stringify({ credentials: [] }),
  kash_ask: JSON.stringify({ key: "a-key" }),
  kash_ask_sha256: "00",
};
const REQUEST_LINK = `openid4vp://authorize?${new URLSearchParams(REQUEST).toString()}`;

/** The older signed text a holder's file still carries, as attest's vectors have one. */
const INDUS_TOKEN = (JSON.parse(readVector("holder/holder-export.v1.json")) as { records: { artifact: { kind: string; value: unknown } }[] }).records.find((r) => r.artifact.kind === "indus-token")!.artifact.value as string;

/** What a call is told over a phone short of memory at each of the steps asked for, one a run: every word of the wallet's own. */
async function wordsShort(call: () => Promise<unknown>, at: "each" | readonly number[] = "each"): Promise<readonly string[]> {
  const words = new Set<string>();
  const { asked, word } = await shortOnce(0, call);
  if (word !== null) words.add(`with room: ${word}`);
  for (const nth of at === "each" ? Array.from({ length: asked }, (_, i) => i + 1) : at) {
    const short = await shortOnce(nth, call);
    if (short.word !== null) words.add(short.word);
  }
  return [...words];
}

/** Every stored name and byte of a practice phone, as one text. */
const stored = (phone: { readonly inspect: { snapshot(): string } }): string => phone.inspect.snapshot();

describe("a text the wallet reads, on a phone out of memory for a moment", () => {
  test("is read as it is, or the runtime's own error is thrown", async () => {
    const backup = await encryptKeyBackup({ keys: [{ keyid: "did:kash:practice", alg: "Ed25519", privateKeyHex: "11".repeat(32) }] }, "a long practice passphrase", systemRandom, 1_000);
    const words = utf8("a text");
    expect(
      await untrueOf({
        "an offer as JSON": () => parseInput(OFFER),
        "an offer in a link": () => parseInput(OFFER_LINK),
        "a request as JSON": () => parseRequest(JSON.stringify(REQUEST)),
        "a request in a link": () => parseRequest(REQUEST_LINK),
        "a record's text": () => readJsonText('{"what":"a pot of tea","amount":300}'),
        "a part of a signed text": () => partBytes("eyJwIjoxfQ"),
        "what kind a record is": () => detectKind(INDUS_TOKEN),
        "a key backup": () => decryptKeyBackup(backup, "a long practice passphrase"),
        "bytes as text": () => utf8Decode(words),
      }),
    ).toEqual({});
  });

  test("so where a browser says it in its own way, with no error at all", async () => {
    const words = utf8("a text");
    expect(await refusedInTurn(() => utf8Decode(words), undefined, () => "out of memory")).toEqual({ asks: 1, through: 1, untrue: [] });
  });

  test("a record's own payload is read again, where there is room again", async () => {
    const artifact = { kind: "indus-token" as const, value: INDUS_TOKEN };
    const truth = JSON.stringify(signedPayloadOf(artifact));
    const read = async (): Promise<unknown> => signedPayloadOf(artifact);
    const { asked } = await shortOnce(0, read);
    const said = new Set<string>();
    for (const steps of [1, 2, 8]) {
      for (let nth = 1; nth <= asked; nth++) {
        const { value, asked: got } = await shortOnce(nth, read, steps);
        said.add(value !== null ? JSON.stringify(value) : got >= nth ? "the runtime's own" : "nothing");
      }
    }
    expect([asked > 0, [...said].filter((s) => s !== truth && s !== "the runtime's own")]).toEqual([true, []]);
  });
});

describe("an address the wallet reads, on a phone that has no room for one", () => {
  test("is not called no address, and a place is given no other name", () => {
    const line = { body: { disclosures: [{ label: ACCEPTANCE_ADDRESS_LABEL, value: `${ORIGIN}/acceptances` }] } } as unknown as SignedCountersignRequest;
    const calls: Readonly<Record<string, () => unknown>> = {
      "where a place is": () => httpsOrigin(`${ORIGIN}/a`),
      "a place's name": () => counterpartyOf(`${ORIGIN}/a`),
      "an offer in a link": () => parseInput(OFFER_LINK),
      "a request in a link": () => parseRequest(REQUEST_LINK),
      "where an acceptance goes": () => addressNamed(line)?.href,
    };
    expect(Object.fromEntries(Object.entries(calls).map(([name, call]) => [name, noRoomForAnAddress(call)]))).toEqual(Object.fromEntries(Object.keys(calls).map((name) => [name, OUT_OF_MEMORY])));
  });
});

/** A verifier whose signed request, by a link, carries no ask: a wallet reads it and says so. */
async function signedRequest() {
  const w = await practiceWorld("ks-b3-signed");
  const host = "verifier.x509.practice.invalid";
  const v = await makeTestVerifier([host]);
  const client_id = `x509_hash:${v.hash}`;
  const signed = await v.sign({}, { client_id, response_type: "vp_token", response_mode: "direct_post", response_uri: `https://${host}/response`, nonce: "n-1", dcql_query: { credentials: [] } });
  w.net.mount(`https://${host}`, async () => ({ status: 200, text: signed }));
  const link = `openid4vp://authorize?client_id=${encodeURIComponent(client_id)}&request_uri=${encodeURIComponent(`https://${host}/request`)}`;
  return () => w.wallet.present.read(link);
}

/** A person with three helpers, the file they saved, a new phone that asked for the keys back, and a helper who sees the request. */
async function lostPhone(seed: string) {
  const now = (): number => PRACTICE_T0;
  const phone = (name: string) => createHeadlessWallet({ practice: true, seed: `${seed}/${name}`, now, transport: null });
  const person = await phone("person");
  await person.wallet.proof.set(PLACE, "on");
  await person.wallet.sessions.join(PLACE);
  const invite = await person.wallet.recovery.invite();
  const helpers: { label: string; wallet: Wallet; enrolment: HelperEnrolment }[] = [];
  for (const label of ["one", "two", "three"]) {
    const { wallet } = await phone(label);
    helpers.push({ label, wallet, enrolment: await wallet.recovery.becomeHelper(invite, "someone I help") });
  }
  await person.wallet.recovery.chooseHelpers(helpers, 2);
  const file = (await person.wallet.exportAll()).text;
  const next = await phone("new");
  const { request } = await next.wallet.recovery.startOnNewPhone(file);
  return { person, helpers, file, next, request, phone };
}

describe("a request, a file or a payload, on a phone out of memory for a moment", () => {
  test("a verifier's signed request is read as it is, or not at all: never as one that is not theirs", async () => {
    const read = await signedRequest();
    const { asked, value } = await shortOnce(0, read);
    expect([value?.kind, asked > 20]).toEqual(["no-ask", true]);
    const told = new Set<string>();
    for (let nth = 1; nth <= asked; nth++) {
      const short = await shortOnce(nth, read);
      if (short.value !== null) told.add(short.value.kind === "no-ask" ? "no-ask" : `${short.value.kind}: ${"reason" in short.value ? short.value.reason : ""}`);
      if (short.word !== null) told.add(short.word);
    }
    expect([...told].filter((t) => t !== "no-ask")).toEqual([]);
  });

  test("a saved file is not called no file, and a request for help not called no request", async () => {
    const { file, helpers, request, phone } = await lostPhone("ks-b3-files");
    const other = await phone("other");
    expect(await wordsShort(() => other.wallet.importAll(file), [1])).toEqual([]);
    const late = await phone("late");
    expect(await wordsShort(() => late.wallet.recovery.startOnNewPhone(file), [1])).toEqual([]);
    expect(await wordsShort(() => helpers[0]!.wallet.recovery.answer(request))).toEqual([]);
  });

  test("a record the person signs is not called one that is not JSON", async () => {
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-b3-sign", now: () => PRACTICE_T0, transport: null });
    await wallet.proof.set(PLACE, "on");
    const sign = () => wallet.sign.dsse(PLACE, "application/vnd.oreoasis.work-record+json", { spec: "oreoasis.work-record/1", what: "a table, mended" });
    expect(await wordsShort(sign, [1, 2, 3])).toEqual([]);
  });

  test("and what an app is missing is not said of what there was no memory to ask", async () => {
    const subtle = crypto.subtle as unknown as { importKey: (...args: unknown[]) => Promise<unknown> };
    const real = subtle.importKey;
    const said = new Set<string>();
    let asks = 0;
    for (let nth = 1, more = true; more; nth++) {
      let asked = 0;
      subtle.importKey = (...args) => (++asked === nth ? Promise.reject(new RangeError("Out of memory")) : real.apply(subtle, args));
      try {
        const { missing } = await checkRuntime();
        said.add(missing.length === 0 ? "whole" : `missing: ${missing.join()}`);
      } catch (e) {
        said.add(String(e));
      } finally {
        subtle.importKey = real;
      }
      asks = Math.max(asks, asked);
      more = asked >= nth;
    }
    expect([asks > 3, [...said].sort()]).toEqual([true, [OUT_OF_MEMORY, "whole"]]);
  });
});

describe("a signature the phone cannot check, for its WebCrypto lacks the algorithm", () => {
  test("a verifier's signed request is not called unsigned", async () => {
    expect(await saidLacking("P-256", await signedRequest())).toBe("ALG_UNAVAILABLE");
  });

  test("a thank-you held stays in sight, and one that comes is not called one that does not check out", async () => {
    const w = await practiceWorld("ks-b3-thanks");
    // No list on this phone: a list it holds is checked first, and says the same already.
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-b3-thanks/phone", now: w.now, transport: w.net.transport });
    await wallet.proof.set(w.cafe.origin, "on", w.cafe.name);
    const get = async () => wallet.receive.accept(await wallet.receive.open(w.cafe.issuer.offer(["practice-thank-you"])), { keepUnlisted: true });
    expect((await get()).status).toBe("stored");
    expect((await wallet.thankYous.list()).length).toBe(1);
    expect(await refusal(() => withoutEd25519(() => wallet.thankYous.list()))).toBe("RUNTIME_UNSUPPORTED");
    expect(await refusal(() => onAnOldPhone(w.net, [w.cafe.issuer], get))).toBe("RUNTIME_UNSUPPORTED");
    expect((await wallet.thankYous.list()).length).toBe(1);
  });

  test("a session's receipt is not called one that did not check out, nor an acceptance one the place never asked for", async () => {
    const w = await practiceWorld("ks-b3-session");
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-b3-session/phone", now: w.now, transport: w.net.transport });
    await wallet.proof.set(w.cafe.origin, "on", w.cafe.name);
    const j = await wallet.sessions.join(w.cafe.origin);
    if (j.status !== "joined") throw new Error(j.status);
    for (const line of [await w.cafe.open(j.personDid), await w.cafe.flow(j.personDid, { label: "a pot of tea", amount: "300.00" }), await w.cafe.close(j.personDid, { amount: "300.00", currency: "PKR" }, 1)]) {
      const r = await wallet.sessions.cosign(w.cafe.origin, line);
      if (r.status !== "signed") throw new Error(r.status);
      w.cafe.accept(j.personDid, r.line);
    }
    const keep = () => wallet.sessions.keep(w.cafe.origin, w.cafe.receipt(j.personDid));
    expect([await refusal(() => withoutEd25519(keep)), (await wallet.records.list()).length]).toEqual(["RUNTIME_UNSUPPORTED", 0]);
    expect(typeof (await keep())).toBe("string");

    const { request, record } = await w.cafe.askToAccept(j.personDid);
    const done = await wallet.countersign.accept(await wallet.countersign.open(request, record));
    if (done.status !== "signed") throw new Error(done.status);
    const post = () => w.cafe.handler({ url: `${w.cafe.origin}/acceptances`, method: "POST", headers: {}, body: JSON.stringify(done.body) });
    expect([(await withoutEd25519(post)).status, w.cafe.signedByBoth.length]).toEqual([503, 0]);
    expect([(await post()).status, w.cafe.signedByBoth.length]).toEqual([201, 1]);
  });

  test("a helper is not told that the person's request is wrong, nor the person that their helpers have not agreed", async () => {
    const { helpers, next, request } = await lostPhone("ks-b3-helped");
    const [one, two] = helpers;
    const view = await one!.wallet.recovery.answer(request);
    expect(await refusal(() => withoutEd25519(() => one!.wallet.recovery.approve(view)))).toBe("RUNTIME_UNSUPPORTED");
    const answers = [
      { label: "one", approval: await one!.wallet.recovery.approve(view) },
      { label: "two", approval: await two!.wallet.recovery.approve(await two!.wallet.recovery.answer(request)) },
    ];
    const before = stored(next);
    expect(await refusal(() => withoutEd25519(() => next.wallet.recovery.finish(answers)))).toBe("RUNTIME_UNSUPPORTED");
    expect(stored(next)).toBe(before);
    expect(await next.wallet.recovery.finish(answers)).toMatchObject({ status: "recovered", recovered: 1 });
  });

  test("a person's own file is not called one that did not check out, neither where it is made nor where it is brought in", async () => {
    const { person, file, phone } = await lostPhone("ks-b3-saved");
    expect(await refusal(() => withoutEd25519(() => person.wallet.exportAll()))).toBe("RUNTIME_UNSUPPORTED");
    const other = await phone("other");
    const before = stored(other);
    expect(await refusal(() => withoutEd25519(() => other.wallet.importAll(file)))).toBe("RUNTIME_UNSUPPORTED");
    expect(stored(other)).toBe(before);
    // A file that is wrong in a way the phone can see is still said to be wrong: a key kept for an issuer that is none.
    const changed = file.replace('"heldKeys":[]', '"heldKeys":[{}]');
    expect(changed).not.toBe(file);
    expect(await refusal(() => withoutEd25519(() => other.wallet.importAll(changed)))).toBe("IMPORT_INVALID");
    expect(await refusal(() => other.wallet.importAll(changed))).toBe("IMPORT_INVALID");
  });
});

describe("what is sealed, on a runtime that lacks the cipher", () => {
  test("is not called damaged, nor a passphrase wrong", async () => {
    const [key, name, passphrase] = [new Uint8Array(32).fill(7), "a name", "a long practice passphrase"];
    const root = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    const itsKey = new Uint8Array(await crypto.subtle.exportKey("raw", root.publicKey));
    const agree = async (enc: Uint8Array) =>
      new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await crypto.subtle.importKey("raw", buf(enc), { name: "ECDH", namedCurve: "P-256" }, false, []) }, root.privateKey, 256));
    const value = await sealAead(key, utf8("a text"), name, systemRandom);
    const toRoot = await hpkeSeal(itsKey, utf8("a wallet"), utf8(name), key);
    const backup = await encryptKeyBackup({ keys: [] }, passphrase, systemRandom, 1_000);
    const calls: Readonly<Record<string, () => Promise<unknown>>> = {
      "a sealed value": () => openAead(key, value, name),
      "a key sealed to the root": () => hpkeOpen(toRoot, itsKey, utf8("a wallet"), utf8(name), agree),
      "a key backup": () => decryptKeyBackup(backup, passphrase),
    };
    const told = async (call: () => Promise<unknown>) => call().then((v) => (v === null ? "does not open" : "opens"), (e: unknown) => (isAlgorithmUnsupported(e) ? "the runtime's own" : String(e)));
    for (const [what, call] of Object.entries(calls)) expect([what, await told(call), await told(() => withoutCiphers(call))]).toEqual([what, "opens", "the runtime's own"]);
  });
});

// By KS-B3's fresh read: what keeps a wait and its key was held through a shortage alone, so an algorithm's part of it could go unseen.
describe("an error of this device's own", () => {
  test("is no memory for a moment, also as another's cause, an algorithm its WebCrypto does not know, or the wallet's own word for that; no refusal is one", () => {
    const noRoom = new RangeError("Out of memory");
    const own = [noRoom, new WalletError("SEND_FAILED", null, noRoom), new DOMException("Unrecognized algorithm name", "NotSupportedError"), new KashCryptoError("cannot run it", "ALG_UNAVAILABLE"), new WalletError("RUNTIME_UNSUPPORTED")];
    expect(own.map((e) => [runtimesOwn(e), wordForIt(e)])).toEqual([[true, "RUNTIME_NO_ROOM"], [true, "RUNTIME_NO_ROOM"], [true, "RUNTIME_UNSUPPORTED"], [true, "RUNTIME_UNSUPPORTED"], [true, "RUNTIME_UNSUPPORTED"]]);
    const others = [new WalletError("RECORD_REFUSED"), new WalletError("SEND_FAILED"), new KashCryptoError("not base64url", "INVALID_ENCODING"), new RangeError("Invalid array length"), new Error("Out of memory"), "a text", null, undefined];
    expect(others.filter(runtimesOwn)).toEqual([]);
  });
});

describe("the source", () => {
  const SRC = join(import.meta.dir, "..", "src");
  /** Each `catch` that does not let the runtime's own shortage through first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "adapters/store-hold.ts: await giveBack();": "gives back what it held of the store, and throws the error on",
    "core.ts: return null;": "`readIfItCan`: only for one to whom null says nothing wrong, as its own doc says",
    "countersign.ts: .catch undefined);": "the mark that they have it: where it is not written the earlier one stands, which says less and is true",
    "countersign.ts: return null;": "a view written down as nothing is written down once more, once there is room, and one that never is one is not the wallet's",
    "countersign.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(\"ACCEPTANCE_UNCONFIRMED\", e.detail);": "it may have left, whatever stopped it: said as that; every other error is thrown on",
    "crypto/aead.ts: .catch undefined);": "an import refused is thrown a few lines on, where it is awaited",
    "crypto/aead.ts: if (ranOut(e) || isAlgorithmUnsupported(e)) throw e;": "asks both itself",
    "crypto/bytes.ts: if (ranOut(e)) throw e;": "asks it itself",
    "crypto/drbg.ts: .catch undefined);": "the practice source's queue alone: the one who asked has the error",
    "crypto/drbg.ts: [K, V] = before;": "puts the practice source back as it was, and throws the error on",
    "crypto/hpke.ts: if (ranOut(e) || isAlgorithmUnsupported(e)) throw e;": "asks both itself",
    "door-decision.ts: .catch undefined); ×2": "the entry of a copy that is kept: what stays of it is cleared at the next `resume`",
    "door-decision.ts: const own = runtimesOwn(e);": "asks both itself, and clears nothing on them",
    "door-decision.ts: forgetEntry(core, name);": "takes back the choice it could not note, and throws the error on",
    "door-decision.ts: if (!(e instanceof WalletError)) throw e; ×2": "throws the runtime's own on; a send that failed is a wait, whatever stopped it",
    "door-decision.ts: if (!runtimesOwn(e) && (came === null || !refusedNothing(e))) throw e;": "asks both itself",
    "door-decision.ts: if (!runtimesOwn(e)) throw e; ×2": "asks both itself",
    "door-decision.ts: if (runtimesOwn(e) || refusedNothing(e)) return setAside(core, name, w, res, cameAtUnix); ×2": "asks both itself",
    "door-decision.ts: liveIn(core).delete(name);": "asks both itself, on the next line",
    "doors.ts: if (!left && begun !== null) await stopHandoff(this.core, begun.name, e);": "`stopHandoff` asks both, and the error is thrown on",
    "doors.ts: if (e instanceof PacketError) throw new WalletError(\"NOT_ANSWERABLE\", e.message);": "predicate's own refusal; every other error is thrown on",
    "doors.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(\"SEND_UNCONFIRMED\", e.detail);": "it may have left, whatever stopped it: said as that; every other error is thrown on",
    "doors.ts: return { status: \"sent\", door, answer: null, decision: couldNotRead(origin, e) };": "the answer was sent, and the runtime's own error is what `decision` says",
    "handoff.ts: .catch undefined); ×2": "an entry that would not go: the next `resume` clears it",
    "handoff.ts: liveIn(core).delete(name);": "the entry was not begun, and the error is thrown on",
    "headless/scenarios.ts: .catch [{ name: \"the constitution could be checked\", ok: false, detail: String(e) }]);": "a practice run: a check that could not run, with what was thrown",
    "headless/scenarios.ts: again = isWalletError(e) ? e.code : String(e);": "a practice run: names what was thrown, in its own words",
    "headless/scenarios.ts: reason = e instanceof Error ? `${e.message}${isWalletError(e) && e.detail ? ` (${e.detail})` : \"\"}` : String(e);": "the same, for the run as a whole",
    "headless/scenarios.ts: replay = isWalletError(e) ? e.code : String(e);": "the same",
    "headless/scenarios.ts: return isWalletError(e) ? e.code : String(e);": "the same",
    "index.ts: .catch undefined);": "an orphan is never listed, and the next open sweeps it",
    "index.ts: await giveUp();": "gives the store back, and throws the error on",
    "present.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(failed, e.detail);": "it failed, or may have left, whatever stopped it: said as that; every other error is thrown on",
    "readings.ts: if (wordOf(e) === word) throw e;": "the second reading's own error is thrown, or a third is made",
    "readings.ts: word = wordOf(e);": "read again, once there is room",
    "receive.ts: .catch if (!runtimesOwn(e)) held.clear();": "asks both itself, and the error is thrown on",
    "receive.ts: .catch undefined);": "takes back what a refusal ends: what will not go is as an app that stopped leaves it",
    "receive.ts: choice.putBack(choice.held);": "the choice stays open, and the error is thrown on",
    "receive.ts: if (!isWalletError(e, \"CHOICE_ENDED\")) choice.putBack(held);": "the choice stays open, with what is held of it, and the error is thrown on",
    "receive.ts: if (begun !== null) await stopHandoff(this.core, begun.name, e); ×2": "`stopHandoff` asks both, and the error is thrown on",
    "receive.ts: if (runtimesOwn(e)) throw e;": "asks both itself",
    "records.ts: .catch undefined);": "the queue alone: the one who asked has the error",
    "records.ts: if (!isWalletError(e, \"VAULT_CORRUPT\")) throw e;": "asks for one word of the wallet's, and throws every other error",
    "records.ts: return null;": "read as nothing it is read once more, once there is room (`signedPayloadOf`)",
    "recovery.ts: .catch undefined);": "the queue alone: the one who asked has the error",
    "relationships.ts: .catch undefined);": "the same",
    "run-store.ts: return Promise.reject(e);": "the error as it is",
    "transport.ts: if (!(e instanceof URIError)) throw e;": "a percent sign that encodes nothing says so with this error alone; every other error is thrown on",
    "transport.ts: throw new WalletError(\"SEND_FAILED\", e instanceof Error ? e.message : String(e), e);": "it may have left, whatever stopped it: said as that, with the error itself as its cause",
    "vault.ts: if (ranOut(e)) throw e;": "asks it itself",
  };
  /** Those round an `await`, and a promise's own, that do not ask of an algorithm: for the reason `LEFT` gives, but where one stands beside it. */
  const NO_ALGORITHM: readonly string[] = [
    "adapters/store-hold.ts: await giveBack();",
    "countersign.ts: .catch undefined",
    "countersign.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(\"ACCEPTANCE_UNCONFIRMED\", e.detail);",
    "crypto/aead.ts: .catch undefined",
    "crypto/drbg.ts: .catch undefined",
    "crypto/drbg.ts: [K, V] = before;",
    "door-decision.ts: .catch undefined ×2",
    "door-decision.ts: forgetEntry(core, name);",
    "door-decision.ts: if (!(e instanceof WalletError)) throw e; ×2",
    "doors.ts: if (!left && begun !== null) await stopHandoff(this.core, begun.name, e);",
    "doors.ts: if (e instanceof PacketError) throw new WalletError(\"NOT_ANSWERABLE\", e.message);",
    "doors.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(\"SEND_UNCONFIRMED\", e.detail);",
    "expo/adapter.ts: missing.push(name);", // that the algorithm is missing is what it says
    "handoff.ts: .catch undefined ×2",
    "handoff.ts: liveIn(core).delete(name);",
    "headless/scenarios.ts: .catch [{ name: \"the constitution could be checked\", ok: false, detail: String(e) }]",
    "headless/scenarios.ts: again = isWalletError(e) ? e.code : String(e);",
    "headless/scenarios.ts: reason = e instanceof Error ? `${e.message}${isWalletError(e) && e.detail ? ` (${e.detail})` : \"\"}` : String(e);",
    "headless/scenarios.ts: replay = isWalletError(e) ? e.code : String(e);",
    "headless/scenarios.ts: return isWalletError(e) ? e.code : String(e);",
    "index.ts: .catch undefined",
    "index.ts: await giveUp();",
    "present.ts: if (isWalletError(e, \"SEND_FAILED\")) throw new WalletError(failed, e.detail);",
    "readings.ts: if (wordOf(e) === word) throw e;",
    "readings.ts: word = wordOf(e);",
    "receive.ts: .catch undefined",
    "receive.ts: choice.putBack(choice.held);",
    "receive.ts: if (!isWalletError(e, \"CHOICE_ENDED\")) choice.putBack(held);",
    "receive.ts: if (begun !== null) await stopHandoff(this.core, begun.name, e); ×2",
    "records.ts: .catch undefined",
    "records.ts: if (!isWalletError(e, \"VAULT_CORRUPT\")) throw e;",
    "recovery.ts: .catch throw new WalletError(\"REQUEST_INVALID\", \"not a recovery request\");", // a digest alone is awaited
    "recovery.ts: .catch undefined",
    "relationships.ts: .catch undefined",
    "transfer.ts: nothing", // a digest alone
    "transfer.ts: return null;", // the same
    "transport.ts: throw new WalletError(\"SEND_FAILED\", e instanceof Error ? e.message : String(e), e);",
  ];

  test("no `catch` takes what the runtime cannot do for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(SRC)).toEqual(Object.keys(LEFT).sort());
    expect(untoldOfAnAlgorithmUnder(SRC)).toEqual([...NO_ALGORITHM].sort());
  });
});
