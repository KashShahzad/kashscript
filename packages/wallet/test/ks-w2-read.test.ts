/**
 * KS-W2, the fresh read: a second reader's findings, each held by the test that found it.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  COUNTERSIGN_BUNDLE_FORMAT,
  countersignRequestDigest,
  DST_COUNTERSIGN_ACCEPTANCE,
  DST_COUNTERSIGN_WITHDRAWAL,
  verifyCountersignBundle,
  type CountersignBundle,
  type SignedCountersignAcceptance,
  type SignedCountersignRequest,
} from "@kashscript/attest/countersign";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { base64UrlToBytes, bytesToBase64, bytesToBase64Url } from "@kashscript/attest/ed25519";
import { askSha256, SESSION_EVENT_DST, SESSION_EVENT_SPEC } from "@kashscript/attest/exchange";
import * as attestHolder from "@kashscript/attest/holder";
import { encodeStatusList, signStatusList, signTrustList, STATUS_LIST_FORMAT, STATUS_LIST_MIN_ENTRIES, TRUST_LIST_FORMAT, verifyHolderExport } from "@kashscript/attest/holder";
import { deriveDid, deriveDidKey, generateKeyPair, signEventWith } from "@kashscript/identity-core";
import { ACCEPTANCE_ADDRESS_LABEL, COUNTERSIGN_LIMITS, fetchTransport, type CountersignView } from "../src/index";
import { practiceWorld } from "./helpers";
import { accepted, alsoSignedBy, aPhone, askFor, bundleOf, coreOf, DAY, HOUR, keptBefore, namedOnTheWeb, party, recordOf, recordOver, refusal, stay, T0, utf8, watchedChip, withoutEd25519, WORK, type Party, type Phone } from "./ks-w2-host";

let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A request open before a person who keeps records with this host. */
async function shown(p: Phone, about: DsseEnvelope = record, over: Readonly<Record<string, unknown>> = {}): Promise<{ request: SignedCountersignRequest; view: CountersignView }> {
  await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
  const request = await askFor(host, about, over);
  return { request, view: await p.wallet.countersign.open(request, about) };
}

/** Nothing was signed that anyone could be handed: no record, no line, nothing sent. */
async function nothingLeft(p: Phone): Promise<void> {
  expect(await p.wallet.records.list()).toEqual([]);
  expect(await p.wallet.log.list()).toEqual([]);
  expect(p.sent).toEqual([]);
}

describe("the bounds on what a stranger sends", () => {
  test("are the numbers the decision record names, written here once more: a test that reads a bound from the code holds nothing when it moves", () => {
    expect<unknown>(COUNTERSIGN_LIMITS).toEqual({
      payload: 256 * 1024,
      depth: 64, // as deep as attest walks a record
      signatures: 8,
      name: 256,
      signature: 256,
      type: 128,
      statement: 2_000,
      lines: 64,
      label: 200,
      value: 2_000,
      context: 500,
      id: 128,
      address: 2_000,
      request: 65_536,
      window: 90 * DAY,
    });
  });

  test("the depth is attest's own bound, taken by its name: no source here writes the number again (KS-B2)", () => {
    expect<unknown>(COUNTERSIGN_LIMITS.depth).toBe((attestHolder as Readonly<Record<string, unknown>>).DEEPEST_JSON);
    const src = join(import.meta.dir, "..", "src");
    const writesIt = readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && /\bDEEPEST\w*\s*(:[^=]*)?=/.test(readFileSync(join(src, f), "utf8")));
    expect(writesIt).toEqual([]);
  });
});

describe("words that a screen shows otherwise than they are written", () => {
  let p: Phone;
  beforeAll(async () => {
    p = await aPhone({ seed: "words on a screen" });
  });

  /** A text a failing test can print: nothing in it is unseen, and nothing turns the line it is on. */
  const escaped = (text: string): string => text.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

  /** What each place a text can stand in answers for it: the statement, a line's label and value, the context, and the record's names and values. */
  async function everywhere(text: string): Promise<readonly string[]> {
    const open = async (over: Readonly<Record<string, unknown>>, about: DsseEnvelope = record): Promise<string> => refusal(async () => p.wallet.countersign.open(await askFor(host, about, over), about));
    const said = [await open({ statement: text }), await open({ disclosures: [{ label: text, value: "two" }] }), await open({ disclosures: [{ label: "Stay", value: text }] }), await open({ relationshipContext: text })];
    for (const payload of [{ note: text }, { [text]: 1 }]) said.push(await open({}, await recordOver(host, utf8(JSON.stringify(payload)))));
    return said;
  }
  const REFUSED = ["STATEMENT_REFUSED", "STATEMENT_REFUSED", "STATEMENT_REFUSED", "STATEMENT_REFUSED", "SUBJECT_INVALID", "SUBJECT_INVALID"];
  const READ = REFUSED.map(() => "no refusal");

  test("what a screen shows nothing of, or a terminal acts on, is refused wherever it stands", async () => {
    for (const text of [
      "I accept.\u{e0149}\u{e0120}\u{e014f}", // selectors in a row, each a byte no one sees
      "I accept.\ufe0f\ufe0e",
      "I\u{e0141} accept\u{e0142}", // or one after each letter
      "I\ufe05 accept\ufe01",
      "I accept.\u{e0080}\u{e0fff}",
      "I owe 500\b\b\b100",
      "I owe 500\rI owe 100",
      "I owe 500\u001b[3D100",
      "I owe 500\u009b3D100",
      "I owe 500\u007f",
      "I owe \ufff9100\ufffa500\ufffb",
    ]) {
      expect([escaped(text), await everywhere(text)]).toEqual([escaped(text), REFUSED]);
    }
  });

  test("a line's end that a terminal writes over is refused between a record's members as well, since the view shows the record as it was signed", async () => {
    const written = (between: string): string => `{"nights":2,"paid":false,${between}"nights left":0}`;
    const open = async (text: string): Promise<string> => {
      const about = await recordOver(host, utf8(text));
      return refusal(async () => p.wallet.countersign.open(await askFor(host, about), about));
    };
    expect(await open(written("\r"))).toBe("SUBJECT_INVALID");
    expect(await open(`${written("")}\r`)).toBe("SUBJECT_INVALID");
    for (const between of ["", " ", "\t", "\n", "\r\n", "\r\n\r\n  "]) expect([escaped(between), await open(written(between))]).toEqual([escaped(between), "no refusal"]);
  });

  test("a statement made of nothing else is no statement", async () => {
    for (const statement of ["\u0001\u0002", "\u0085", "\ufff9\ufffb", "\u{1bca0}\u{1bca3}", "\u{1d173}\u{1d17a}", "\u{e0100}", "\u{e0fff}", "\u00ad \u{1d173}\ufffc"]) {
      expect([escaped(statement), await refusal(async () => p.wallet.countersign.open(await askFor(host, record, { statement }), record))]).toEqual([escaped(statement), "STATEMENT_REFUSED"]);
    }
  });

  test("a mark no screen shows, which turns the order round, is refused where nothing beside it is written from right to left", async () => {
    for (const text of [
      "\u200f500 / 100\u200f", // laid out as 100 / 500
      "They owe me \u061c500 / 100\u061c rupees",
      "Paid \u200f\u06f5\u06f0\u06f0 / \u06f1\u06f0\u06f0", // Urdu's digits run as ours do, but for the mark
      "They owe me \u202b500 / 100\u202c rupees",
      "I paid \u2067\u2066500\u2069 not \u2066100\u2069\u2069.", // laid out as: I paid 100 not 500.
      "I paid \u2067\u2066500\u2069 not \u2066100\u2069\u2069 to \u06a9\u0631\u06cc\u0645.", // the same, with a name in Urdu further on
      "\u06a9\u0631\u06cc\u0645: I paid \u200f500\u200f not \u200f100\u200f.",
      "\u06a9\u0631\u06cc\u0645\n\u200f500 / 100", // each line is laid out by itself, so a letter on another one shows no reason
      "\u200f500 / 100\r\n\u06a9\u0631\u06cc\u0645",
      "\u06a9\u0631\u06cc\u0645\u2029\u200f500 / 100",
    ]) {
      expect([escaped(text), await everywhere(text)]).toEqual([escaped(text), REFUSED]);
    }
  });

  test("while what people write is read: a line's end, a picture and its joiners, a name's own form, and either script beside the other", async () => {
    for (const text of [
      "Two nights,\r\n\tand breakfast\n",
      "Room 3 \u2764\ufe0f, 1\ufe0f\u20e3 key, \u{1f468}\u200d\u{1f469}\u200d\u{1f467}, \u{1f1f5}\u{1f1f0}, \u00a9\ufe0f",
      "a picture taken out \ufe0f of the middle", // what a host's own software may leave behind
      "\u845b\u{e0100}\u57ce", // a Japanese name, in the form its people write
      "\u06a9\u0645\u0631\u06c1 Deluxe\u200f \u20682\u2069\u060c \u0645\u06cc\u200c\u062e\u0648\u0627\u06c1\u0645 \u200f(\u062f\u0648 \u0631\u0627\u062a\u06cc\u06ba)\u200e",
      "\u0627\u0644\u0645\u0628\u0644\u063a \u200f1,234.00 US$", // a sum as an Arabic library writes it
      "\u200f\u0661\u0662\u200f/\u0661\u200f/\u0662\u0660\u0662\u0667",
      "Hotel: \u2067\u06a9\u0645\u0631\u06c1 Deluxe\u2069, \u202b\u05de\u05d7\u05d9\u05e8\u202c",
      "\u202a500 / 100\u202c \u2066500 / 100\u2069 \u2068500 / 100\u2069 \u200e500 / 100",
    ]) {
      expect([escaped(text), await everywhere(text)]).toEqual([escaped(text), READ]);
    }
  });
});

describe("what changes while the person is being asked", () => {
  test("a window that closes at the second prompt ends it as one that closes at the first does", async () => {
    for (const nth of [1, 2]) {
      const { seen, chip } = watchedChip();
      const p = await aPhone({ seed: `closes at prompt ${nth}`, chip });
      const { view } = await shown(p, record, { expiresAtUnix: T0 + HOUR });
      seen.beforeSign = async (n) => {
        if (n === nth) p.clock.t = T0 + HOUR + 1;
      };
      expect([nth, await refusal(() => p.wallet.countersign.accept(view))]).toEqual([nth, "REQUEST_EXPIRED"]);
      expect(seen.signs).toBe(nth); // and they are not asked again
      await nothingLeft(p);
    }
  });

  test("the person's choice turned off at either prompt is their answer: off, nothing kept and no line, and they are not asked again", async () => {
    for (const nth of [1, 2]) {
      const { seen, chip } = watchedChip();
      const p = await aPhone({ seed: `off at prompt ${nth}`, chip });
      const { request, view } = await shown(p);
      seen.beforeSign = async (n) => {
        if (n === nth) await p.wallet.proof.set(host.did, "off");
      };
      expect([nth, (await p.wallet.countersign.accept(view)).status]).toEqual([nth, "off"]);
      expect(seen.signs).toBe(nth);
      expect((await p.wallet.countersign.signed(request))?.status).toBe(undefined);
      await nothingLeft(p);
    }
  });

  test("a file brought in at either prompt that holds their earlier yes to the record ends it: one record is signed once", async () => {
    const old = await aPhone({ seed: "the phone before" });
    const first = await shown(old);
    const then = await accepted(old, first.view);
    const { text: file } = await old.wallet.exportAll();
    for (const nth of [1, 2]) {
      for (const request of [first.request, await askFor(host, record)]) {
        const { seen, chip } = watchedChip();
        const p = await aPhone({ seed: `a file at prompt ${nth}`, chip });
        await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
        const view = await p.wallet.countersign.open(request, record);
        seen.beforeSign = async (n) => {
          if (n === nth) await p.wallet.importAll(file);
        };
        expect([nth, await refusal(() => p.wallet.countersign.accept(view))]).toEqual([nth, "ALREADY_COUNTERSIGNED"]);
        // What the file brought, and nothing beside it.
        expect([(await p.wallet.records.list()).length, (await p.wallet.log.list()).length]).toEqual([1, 1]);
        expect((await p.wallet.countersign.signed(first.request))?.countersignerDid === then.countersignerDid).toBe(true);
      }
    }
  });
});

describe("a record kept here that names this person and that they never signed", () => {
  /** An acceptance of a request, by whoever signs it and in whoever's name. */
  async function acceptance(request: SignedCountersignRequest, by: Party, as: string = by.did): Promise<SignedCountersignAcceptance> {
    const { requestId, subjectPayloadType, subjectDigestSha256 } = request.body;
    const header = { typ: "countersign", v: 1 };
    const body = { act: "countersign", requestId, requestDigestSha256: await countersignRequestDigest(request), subjectPayloadType, subjectDigestSha256, countersignerDid: as, keyCustody: "subject-generated", signedAtUnix: T0 };
    return { header, body, signature: await signEventWith(header, body, by.event, { dst: DST_COUNTERSIGN_ACCEPTANCE }) } as unknown as SignedCountersignAcceptance;
  }

  /**
   * What a host can write by itself: a bundle over a record it and another key of its own signed, that key's good
   * acceptance first, then these, and its own withdrawal dated before the signing. An attest before KS-B2 answered with
   * the first fault, the withdrawal, and a wallet kept it as a record that was withdrawn.
   */
  async function writtenByTheHost(helper: Party, subject: DsseEnvelope, request: SignedCountersignRequest, behind: readonly SignedCountersignAcceptance[]): Promise<CountersignBundle> {
    const header = { typ: "countersign-withdrawal", v: 1 };
    const body = { act: "withdraw", requestId: request.body.requestId, requestDigestSha256: await countersignRequestDigest(request), withdrawnAtUnix: T0 - 60 };
    const withdrawal = { header, body, signature: await signEventWith(header, body, host.event, { dst: DST_COUNTERSIGN_WITHDRAWAL }) };
    const bundle = { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject, request, acceptances: [await acceptance(request, helper), ...behind], withdrawal } as unknown as CountersignBundle;
    expect(await verifyCountersignBundle(bundle)).toMatchObject({ reason: "ACCEPTANCE_SIGNATURE_INVALID", reasons: ["WITHDRAWN_BEFORE_SIGNING", "ACCEPTANCE_SIGNATURE_INVALID"] });
    return bundle;
  }

  /** A person this host knows by a key already, for a receipt before this one, and a second key of the host's own. */
  async function known(seed: string): Promise<{ readonly p: Phone; readonly me: string; readonly helper: Party }> {
    const p = await aPhone({ seed });
    const before = await shown(p, await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW2000BEFORE" })));
    return { p, me: (await accepted(p, before.view)).countersignerDid, helper: await party() };
  }

  test("is no acceptance of theirs: the request it names is not signed, and accepting it signs", async () => {
    const { p, me, helper } = await known("named for a request");
    const { request, view } = await shown(p);
    const other = await alsoSignedBy(await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW20000OTHER" })), helper);
    const slot = await keptBefore(p, await writtenByTheHost(helper, other, await askFor(host, other), [await acceptance(request, helper, me)]));
    expect((await p.wallet.countersign.signed(request))?.status).toBe(undefined);
    expect(await refusal(() => p.wallet.countersign.send({ slot }))).toBe("NOT_FOUND");
    const done = await accepted(p, view);
    expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
  });

  test("does not stop the record it is about from being accepted", async () => {
    const { p, me, helper } = await known("named for a record");
    const both = await alsoSignedBy(record, helper);
    const request = await askFor(host, both);
    await keptBefore(p, await writtenByTheHost(helper, both, request, [await acceptance(request, helper, me)]));
    expect((await p.wallet.countersign.signed(request))?.status).toBe(undefined);
    const done = await accepted(p, (await shown(p)).view);
    expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
  });

  test("while one they did sign is theirs, though it was withdrawn before they signed and stands behind one they did not", async () => {
    const { p, me, helper } = await known("theirs all the same");
    const both = await alsoSignedBy(record, helper);
    const { request, view } = await shown(p, both);
    const done = await accepted(p, view);
    await p.wallet.records.remove(done.slot);
    const slot = await keptBefore(p, await writtenByTheHost(helper, done.body.envelope, request, [await acceptance(request, helper, me), done.body.acceptance]));
    const found = await p.wallet.countersign.signed(request);
    expect([found?.slot, JSON.stringify(found?.body.acceptance) === JSON.stringify(done.body.acceptance)]).toEqual([slot, true]);
    expect(await refusal(() => shown(p))).toBe("ALREADY_COUNTERSIGNED");
  });

  test("and one this runtime cannot check is not taken for none: the wallet says it cannot, and no second one is made", async () => {
    const by = await party("ES256"); // a host whose signature the runtime does check
    const about = await recordOf(by);
    const p = await aPhone({ seed: "an older browser" });
    await p.wallet.proof.set(by.did, "on");
    const request = await askFor(by, about);
    await accepted(p, await p.wallet.countersign.open(request, about));
    const another = await askFor(by, about);
    const answers = await withoutEd25519(async () => [await refusal(() => p.wallet.countersign.signed(request)), await refusal(() => p.wallet.countersign.open(another, about))]);
    expect(answers).toEqual(["RUNTIME_UNSUPPORTED", "RUNTIME_UNSUPPORTED"]);
  });
});

describe("one place, written by two calls at once", () => {
  const LABEL = "The garden guesthouse";
  const PLACE = "w.r.";
  /** Before the `nth` write of a place reaches the store, `meanwhile` is begun and given time to end. */
  function beforeAWrite(p: Phone, nth: number, meanwhile: () => Promise<unknown>): { readonly begun: Promise<unknown>[] } {
    const put = p.store.put.bind(p.store);
    const seen = { begun: [] as Promise<unknown>[] };
    let writes = 0;
    p.store.put = async (name, bytes) => {
      if (name.startsWith(PLACE) && ++writes === nth) {
        const other = meanwhile();
        seen.begun.push(other);
        await Promise.race([other, Bun.sleep(200)]);
      }
      return put(name, bytes);
    };
    return seen;
  }

  test("no is never written back to yes by what the wallet learned of the place meanwhile, or by the key helpers gave it", async () => {
    const p = await aPhone({ seed: "learned meanwhile" });
    const { view } = await shown(p);
    const { relationships, keys } = coreOf(p.wallet);
    // As a session does: it reads the place, checks the line, and then writes the name the line gave it.
    const asItWas = (await relationships.find(host.did))!;
    await p.wallet.proof.set(host.did, "off");
    await relationships.learnTheirDid(asItWas, host.did);
    expect(await p.wallet.proof.get(host.did)).toBe("off");
    await relationships.adoptKey(asItWas, (await keys.create("relationship")).keyId);
    expect(await p.wallet.proof.get(host.did)).toBe("off");
    expect((await p.wallet.relationships.list()).map((r) => r.theirDid)).toEqual([host.did]);
    expect((await p.wallet.countersign.accept(view)).status).toBe("off");
  });

  test("no is never lost to the last write of a key that was being made", async () => {
    const p = await aPhone({ seed: "a key's last write" });
    const { view } = await shown(p);
    // The first write names where the key will be, the second names the key.
    const seen = beforeAWrite(p, 2, () => p.wallet.proof.set(host.did, "off"));
    const done = await p.wallet.countersign.accept(view);
    await Promise.all(seen.begun);
    expect([seen.begun.length, await p.wallet.proof.get(host.did), done.status]).toEqual([1, "off", "off"]);
    await nothingLeft(p);
  });

  test("two answers at once about a new place, met by another call beside them, are one place, with the later answer", async () => {
    const p = await aPhone({ seed: "two answers" });
    const { relationships } = coreOf(p.wallet);
    await Promise.all([relationships.ensure(host.did, LABEL), relationships.ensure(host.did, LABEL), p.wallet.proof.set(host.did, "on", LABEL), p.wallet.proof.set(host.did, "off", LABEL)]);
    expect((await p.wallet.relationships.list()).map((r) => [r.counterparty === host.did, r.proof])).toEqual([[true, "off"]]);
  });

  test("a place keeps its one key, whatever is written about it while the key is made", async () => {
    const p = await aPhone({ seed: "one key" });
    const { relationships, keys } = coreOf(p.wallet);
    const place = await p.wallet.proof.set(host.did, "on", LABEL);
    const seen = beforeAWrite(p, 1, () => relationships.ensureKey(place));
    await p.wallet.proof.set(host.did, "on", "The guesthouse by the river");
    await Promise.all(seen.begun);
    const [now] = await p.wallet.relationships.list();
    const { keyId } = await relationships.ensureKey(now!);
    expect([seen.begun.length, (await keys.list()).map((k) => k.keyId === keyId)]).toEqual([1, [true]]);
    // As a call does that read the place before it had a key, and asks for one after.
    expect((await relationships.ensureKey(place)).keyId === keyId).toBe(true);
  });

  test("a place that helpers gave a new key while another was being made keeps the one they gave", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "given a key meanwhile", chip });
    const { relationships, keys } = coreOf(p.wallet);
    const place = await p.wallet.proof.set(host.did, "on", LABEL);
    const given = await keys.create("relationship");
    seen.beforeKey = async () => void (await relationships.adoptKey(place, given.keyId));
    const { keyId } = await relationships.ensureKey(place);
    expect([keyId === given.keyId, (await p.wallet.relationships.list()).map((r) => r.keyId === given.keyId)]).toEqual([true, [true]]);
    expect((await keys.list()).map((k) => k.keyId === given.keyId)).toEqual([true]); // and the other, shown to no one, is gone
  });
});

describe("the person's own keys, by any name", () => {
  /** What the wallet answers where a text stands in the record, and where it stands in the request. */
  async function naming(p: Phone, text: string): Promise<readonly string[]> {
    const about = await recordOf(host, stay({ note: text }));
    return [await refusal(async () => p.wallet.countersign.open(await askFor(host, about), about)), await refusal(async () => p.wallet.countersign.open(await askFor(host, record, { statement: `Accepted. ${text}` }), record))];
  }
  const REFUSED = ["SIGN_REFUSED", "SIGN_REFUSED"];

  test("another place's name for them is refused in either spelling of an identifier, and as the bare key in either base64", async () => {
    for (const chip of [false, true]) {
      const p = await aPhone({ seed: `spelled ${chip}`, chip });
      const { relationships, keys } = coreOf(p.wallet);
      const { keyId } = await relationships.ensureKey(await p.wallet.proof.set("https://clinic.example", "on", "A clinic"));
      const key = base64UrlToBytes((await keys.find(keyId))!.publicKey);
      const didKey = deriveDidKey({ type: chip ? "P-256" : "Ed25519", publicKey: key });
      const spelled = { "did:kash": keyId, "did:key": didKey, "with a fragment": `${didKey}#${didKey.slice("did:key:".length)}`, "without its method": didKey.slice("did:key:".length), "the key alone": bytesToBase64(key) };
      for (const [spelling, text] of Object.entries(spelled)) expect([chip, spelling, await naming(p, text)]).toEqual([chip, spelling, REFUSED]);
      // The guard on the way out knows it by the same names.
      const { all } = await coreOf(p.wallet).identifiers();
      expect(Object.values(spelled).map((text) => all.some((id) => text.includes(id)))).toEqual([true, true, true, true, true]);
    }
  });

  test("another place's name for them is found inside what is encoded once, whatever stands beside it there", async () => {
    const p = await aPhone({ seed: "encoded once" });
    const { keyId } = await coreOf(p.wallet).relationships.ensureKey(await p.wallet.proof.set("https://clinic.example", "on", "A clinic"));
    const percent = keyId.replace(/[a-z]/g, (c) => `%${c.charCodeAt(0).toString(16)}`);
    const hex = [...base64UrlToBytes((await coreOf(p.wallet).keys.find(keyId))!.publicKey)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    // Another place's receipt inside this one: its text is Urdu, and it names the person as that place knows them.
    const inside = (before: string): Uint8Array => utf8(`${before}{"مہمان":"${keyId}","نوٹ":"دو راتیں"}`);
    const written: Record<string, string> = {
      "beside Urdu, in base64": bytesToBase64(inside("")),
      "one byte on": bytesToBase64(inside(" ")),
      "two bytes on": bytesToBase64(inside("ں")),
      "in a token's base64": bytesToBase64Url(inside("")),
      "after an id's own letters": `rcpt_${bytesToBase64Url(inside(""))}`,
      "beside bytes that are no text": bytesToBase64(Uint8Array.from([0xff, 0xfe, ...inside(""), 0x80])),
      "by percent signs, beside one that is none": `100% cotton, ${percent}`,
      "as it is, behind a percent sign that takes its first two letters": `100%${hex}`,
    };
    const answers: Record<string, string> = {};
    for (const [how, text] of Object.entries(written)) answers[how] = (await naming(p, text)).join(" ");
    expect(answers).toEqual(Object.fromEntries(Object.keys(written).map((how) => [how, REFUSED.join(" ")])));
    // Encoded the same ways, what names no one is read as any text is.
    for (const text of [bytesToBase64(utf8("مہمان: ایک صاحب، دو راتیں")), "100% cotton, %e2%82%ac 20"]) expect(await naming(p, text)).toEqual(["no refusal", "no refusal"]);
  });

  test("another place's name for them is refused beside a signer's own on the record: it is kept, handed over and sent with the rest", async () => {
    const p = await aPhone({ seed: "beside a signer's name" });
    const { relationships, keys } = coreOf(p.wallet);
    const { keyId } = await relationships.ensureKey(await p.wallet.proof.set("https://clinic.example", "on", "A clinic"));
    /** The record with a word added to the name its last signer gives. No signature covers one. */
    const saying = (about: DsseEnvelope, word: string): DsseEnvelope => ({ ...about, signatures: about.signatures.map((s, i, { length }) => (i + 1 < length ? s : { ...s, keyid: `${s.keyid}#${word}` })) });
    const answer = async (about: DsseEnvelope): Promise<string> => refusal(async () => p.wallet.countersign.open(await askFor(host, about), about));
    const theirs = await alsoSignedBy(record, await party());
    expect(await Promise.all([record, theirs].flatMap((about) => [keyId, keyId.slice("did:kash:".length), `${keyId}#key-1`, "key-1"].map((word) => answer(saying(about, word)))))).toEqual(["SIGN_REFUSED", "SIGN_REFUSED", "SIGN_REFUSED", "no refusal", "SIGN_REFUSED", "SIGN_REFUSED", "SIGN_REFUSED", "no refusal"]);

    // Where the signer is the person, what they signed is signed, whatever stands beside their name there.
    const kp = await generateKeyPair();
    const did = deriveDid(kp.publicKey);
    await keys.restore(did, kp.privateKey);
    const signed = await alsoSignedBy(record, { did, dsse: { ...kp, keyid: did }, event: { alg: "ed25519", privateKey: kp.privateKey } as Party["event"] });
    expect(await answer(saying(signed, did.slice("did:kash:".length)))).toBe("ALREADY_COUNTERSIGNED");
  });

  test("a key brought back under one spelling is theirs in the other: what it signed is signed, and what it asks is their own", async () => {
    const kp = await generateKeyPair();
    const did = deriveDid(kp.publicKey);
    const me: Party = { did, dsse: { ...kp, keyid: did }, event: { alg: "ed25519", privateKey: kp.privateKey } as Party["event"] };
    const signed = await alsoSignedBy(record, me);
    const own = await recordOf(me);
    for (const name of [did, deriveDidKey({ type: "Ed25519", publicKey: kp.publicKey })]) {
      const p = await aPhone({ seed: "brought back" });
      await coreOf(p.wallet).keys.restore(name, kp.privateKey);
      const answers = [await refusal(async () => p.wallet.countersign.open(await askFor(host, signed), signed)), await refusal(async () => p.wallet.countersign.open(await askFor(me, own), own)), ...(await naming(p, did))];
      expect([name.slice(0, 8), answers]).toEqual([name.slice(0, 8), ["ALREADY_COUNTERSIGNED", "SIGN_REFUSED", ...REFUSED]]);
    }
  });
});

describe("which place asks", () => {
  const HOUSE = "https://guesthouse.example";
  const goesTo = (origin: string) => ({ disclosures: [{ label: ACCEPTANCE_ADDRESS_LABEL, value: `${origin}/accept` }] });

  test("of two places whose sessions one key signs, it is the one the signed address is on, and its own key signs", async () => {
    const p = await aPhone({ seed: "two doors of one host" });
    const { relationships } = coreOf(p.wallet);
    const doors = ["https://kiosk.guesthouse.example", HOUSE];
    for (const door of doors) {
      p.clock.t += 1; // the kiosk was met first
      await relationships.learnTheirDid(await relationships.ensureKey(await p.wallet.proof.set(door, "on")), host.did);
    }
    p.net.answer = async () => ({ status: 200, text: "{}" });
    for (const door of doors) {
      const about = await recordOf(host, stay({ note: door }));
      const done = await accepted(p, await p.wallet.countersign.open(await askFor(host, about, goesTo(door)), about));
      const itsOwn = done.countersignerDid === (await relationships.find(door))!.keyId;
      expect([done.counterparty, itsOwn, await refusal(() => p.wallet.countersign.send(done))]).toEqual([door, true, "no refusal"]);
    }
    expect(p.sent.map((r) => r.url)).toEqual(doors.map((door) => `${door}/accept`));
  });

  test("one whose signed address is on a place the person knows is never taken for another place's, which may have passed on a session line of theirs", async () => {
    const p = await aPhone({ seed: "a line passed on" });
    const { relationships } = coreOf(p.wallet);
    const shop = await relationships.ensureKey(await p.wallet.proof.set("https://shop.example", "on", "A shop"));
    const house = await relationships.ensureKey(await p.wallet.proof.set(HOUSE, "on", "The garden guesthouse"));
    // The shop opened a session at the guesthouse's door with the person's key for the shop, and hands them the guesthouse's line as its own.
    const opening = { spec: SESSION_EVENT_SPEC, sessionId: "practice-1", seq: 0, prevSha256: "0".repeat(64), kind: "open", atUnix: T0, by: "establishment", body: { parties: { person: shop.keyId, establishment: host.did } } };
    expect((await p.wallet.sessions.cosign("https://shop.example", await signEnvelope(opening, SESSION_EVENT_DST, host.dsse))).status).toBe("signed");

    const view = await p.wallet.countersign.open(await askFor(host, record, goesTo(HOUSE)), record);
    expect([view.relationship, view.counterparty, view.sendsTo]).toEqual([null, host.did, `${HOUSE}/accept`]);
    expect((await p.wallet.countersign.accept(view)).status).toBe("needs-choice");
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse, by its key");
    const done = await accepted(p, view);
    expect([shop.keyId, house.keyId].includes(done.countersignerDid)).toBe(false);
  });
});

describe("where an acceptance goes", () => {
  const goesTo = (value: string) => ({ disclosures: [{ label: ACCEPTANCE_ADDRESS_LABEL, value }] });

  test("an address with a fragment is no plain address, though nothing stands in it: what the person is shown is what is asked for", async () => {
    const p = await aPhone({ seed: "an empty fragment" });
    for (const address of ["https://guesthouse.example/a#", "https://guesthouse.example/a?of=1#"]) {
      expect([address, (await shown(p, record, goesTo(address))).view.sendsTo]).toEqual([address, null]);
    }
  });

  test("what a key signed goes out from the phone it was brought back to, whichever name it came back under", async () => {
    const before = await aPhone({ seed: "the phone it was signed on" });
    const done = await accepted(before, (await shown(before, record, goesTo("https://guesthouse.example/accept"))).view);
    const { artifact } = (await before.wallet.records.get(done.slot))!;
    const [mine] = await coreOf(before.wallet).keys.backupEntries();
    const seed = Uint8Array.from(mine!.privateKeyHex.match(/../g)!, (byte) => Number.parseInt(byte, 16));
    const { publicKey } = (await coreOf(before.wallet).keys.find(mine!.keyid))!;
    for (const name of [done.countersignerDid, deriveDidKey({ type: "Ed25519", publicKey: base64UrlToBytes(publicKey) }), "did:web:me.example#one"]) {
      const p = await aPhone({ seed: `back under ${name.slice(0, 8)}` });
      const { keys, records } = coreOf(p.wallet);
      await keys.restore(name, seed);
      // Kept as a handoff keeps one, with no word of whose it is.
      const built = await records.build(artifact, { relationship: null, declaredRetention: null, keepUnlisted: true });
      if (built.status !== "ready") throw new Error(built.status);
      const slot = await records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
      await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
      p.net.answer = async () => ({ status: 200, text: "{}" });
      expect([name.slice(0, 8), await refusal(() => p.wallet.countersign.send({ slot })), p.sent.length]).toEqual([name.slice(0, 8), "no refusal", 1]);
      expect((await keys.named(name))?.keyId === name).toBe(true);
    }
  });

  test("a yes from another page than the one asked is no answer: some runtimes follow a redirect whatever they are told", async () => {
    const asked = "https://guesthouse.example/accept/%7Cone";
    /** A `fetch` that answers 200 from where it ended up, and says so as far as a runtime does. */
    const endedAt = (said: { readonly url?: string; readonly redirected?: boolean }) =>
      fetchTransport((async () => Object.defineProperties(new Response("{}", { status: 200 }), Object.fromEntries(Object.entries(said).map(([k, value]) => [k, { value }])))) as unknown as typeof fetch);
    for (const [name, said, word, mark] of [
      ["another origin", { url: "https://elsewhere.example/accept/%7Cone" }, "ACCEPTANCE_UNCONFIRMED", "unconfirmed"],
      ["the same origin's sign-in page", { url: "https://guesthouse.example/login" }, "ACCEPTANCE_UNCONFIRMED", "unconfirmed"],
      ["back where it was asked, by way of another", { url: asked, redirected: true }, "ACCEPTANCE_UNCONFIRMED", "unconfirmed"],
      ["the page asked", { url: asked, redirected: false }, "no refusal", "confirmed"],
      ["the page asked, as another reader of addresses writes it", { url: "https://guesthouse.example:443/accept/|one" }, "no refusal", "confirmed"],
      ["a runtime that does not say", { url: "" }, "no refusal", "confirmed"],
    ] as const) {
      const p = await aPhone({ seed: `ended at ${name}` });
      const done = await accepted(p, (await shown(p, record, goesTo(asked))).view);
      p.net.answer = endedAt(said);
      expect([name, await refusal(() => p.wallet.countersign.send(done)), (await p.wallet.records.get(done.slot))?.local.sent]).toEqual([name, word, mark]);
    }
  });
});

describe("a receipt from a new place, where the person has chosen helpers", () => {
  /** What each of these people hands back to the person's invitation, on a phone of their own. */
  const enrolled = async (p: Phone, who: readonly string[]) => {
    const invite = await p.wallet.recovery.invite();
    return Promise.all(who.map(async (label) => ({ label, enrolment: await (await aPhone({ seed: `helper ${label}` })).wallet.recovery.becomeHelper(invite, "a friend") })));
  };
  /** A receipt from someone new, open before the person, who keeps records with them. */
  async function fromSomeoneNew(p: Phone): Promise<CountersignView> {
    const by = await party();
    const about = await recordOf(by, stay({ org: by.did }));
    await p.wallet.proof.set(by.did, "on");
    return p.wallet.countersign.open(await askFor(by, about), about);
  }

  test("two accepted at once are two places with helpers, and no helper's key serves both", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "helped", chip });
    await p.wallet.recovery.chooseHelpers(await enrolled(p, ["a", "b"]), 2);
    seen.beforeSign = () => Bun.sleep(20); // a prompt stands a while
    await Promise.all([await fromSomeoneNew(p), await fromSomeoneNew(p)].map((view) => accepted(p, view)));
    const { covered, uncovered } = await p.wallet.recovery.status();
    expect({ covered, uncovered }).toEqual({ covered: 2, uncovered: 0 });
    const named = (JSON.parse((await p.wallet.exportAll()).text).recoveryHelpers as { helperSet: { body: { helpers: string[] } } }[]).flatMap((s) => s.helperSet.body.helpers);
    expect([named.length, new Set(named).size]).toEqual([4, 4]);
  });

  test("helpers chosen again while a new place's first prompt stands are the person's helpers after it", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "helped anew", chip });
    await p.wallet.recovery.chooseHelpers(await enrolled(p, ["a", "b"]), 2);
    const anew = await enrolled(p, ["c", "d", "e"]);
    const view = await fromSomeoneNew(p);
    let chosen: Promise<unknown> = Promise.resolve("never begun");
    seen.beforeSign = async (n) => {
      if (n !== 1) return;
      chosen = p.wallet.recovery.chooseHelpers(anew, 3);
      await Promise.race([chosen, Bun.sleep(200)]);
    };
    await accepted(p, view);
    await chosen;
    const { helpers, need, covered, uncovered } = await p.wallet.recovery.status();
    expect({ helpers, need, covered, uncovered }).toEqual({ helpers: 3, need: 3, covered: 1, uncovered: 0 });
  });

  test("helpers invited twice at once are one circle, and of two choices at once one stands whole: the place's set names its helpers, and says it comes after the other's", async () => {
    const p = await aPhone({ seed: "chosen twice" });
    const [one, two] = await Promise.all([p.wallet.recovery.invite(), p.wallet.recovery.invite()]);
    expect(one.circle === two.circle).toBe(true);
    await accepted(p, await fromSomeoneNew(p));
    const [first, later] = [await enrolled(p, ["a", "b"]), await enrolled(p, ["c", "d", "e"])];
    await Promise.all([p.wallet.recovery.chooseHelpers(first, 2), p.wallet.recovery.chooseHelpers(later, 2)]);
    const { helpers } = await p.wallet.recovery.status(); // which of the two was written last is not said
    const sets = JSON.parse((await p.wallet.exportAll()).text).recoveryHelpers as { helperSet: { body: { helpers: string[]; sequence: number } } }[];
    expect(sets.map(({ helperSet: { body } }) => [body.helpers.length, body.sequence])).toEqual([[helpers, 2]]);
  });
});

describe("a list the wallet carries, while a newer one takes its place", () => {
  /** Run a step with something done at each write and each removal its store is given. */
  async function atEachWrite(p: Phone, step: () => Promise<unknown>, around: (write: () => Promise<void>) => Promise<void>): Promise<void> {
    const put = p.store.put.bind(p.store);
    const remove = p.store.delete.bind(p.store);
    p.store.put = (name, bytes) => around(() => put(name, bytes));
    p.store.delete = (name) => around(() => remove(name));
    try {
      await step();
    } finally {
      p.store.put = put;
      p.store.delete = remove;
    }
  }
  /** The phone stops once the first of a step's writes is done. */
  const stopped = async (p: Phone, step: () => Promise<unknown>): Promise<void> => {
    let writes = 0;
    const said = await refusal(() => atEachWrite(p, step, async (write) => (++writes > 1 ? Promise.reject(new Error("the phone stopped")) : write())));
    expect([writes, said]).toEqual([2, "not the wallet's: Error: the phone stopped"]);
  };

  /** A record a host and a workshop signed: the workshop under a web address, whose key only a list gives. */
  async function aWorkshop(): Promise<{ readonly about: DsseEnvelope; readonly keys: (version: number) => Promise<DsseEnvelope> }> {
    const { by, key } = await namedOnTheWeb("did:web:workshop.example");
    const publisher = await generateKeyPair();
    const did = deriveDid(publisher.publicKey);
    const until = { validFromUnix: T0 - DAY, validUntilUnix: T0 + DAY };
    return {
      about: await alsoSignedBy(record, by),
      keys: (version) =>
        signTrustList(
          { format: TRUST_LIST_FORMAT, listId: "keys of workshops", version, publisher: did, issuedAtUnix: T0, ...until, issuers: [{ issuerId: by.did, label: "A workshop", keys: [key], dsts: [WORK], ...until }] },
          { keyid: did, ...publisher },
        ),
    };
  }
  /** What a request opens as: whether the host is on the person's list, or the word it is refused with. */
  const opens = async (p: Phone, request: SignedCountersignRequest, about: DsseEnvelope): Promise<string> => {
    let listed = false;
    const said = await refusal(async () => void ({ listed } = await p.wallet.countersign.open(request, about)));
    return said === "no refusal" ? (listed ? "on the list" : "not on the list") : said;
  };

  test("is there at every moment of it, and after a stop in it: the host it names is on the list, and a signer whose key it gives is checked", async () => {
    const p = await aPhone({ seed: "a newer list" });
    const { about, keys } = await aWorkshop();
    const request = await askFor(host, about);
    const hosts = (): Promise<DsseEnvelope> => p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK] }]);
    for (const list of [await keys(1), await hosts()]) await p.wallet.trust.add(list);
    for (const newer of [await keys(2), await hosts()]) {
      const seen: string[] = [];
      await atEachWrite(p, () => p.wallet.trust.add(newer), async (write) => {
        seen.push(await opens(p, request, about));
        await write();
        seen.push(await opens(p, request, about));
      });
      expect(seen).toEqual(["on the list", "on the list", "on the list", "on the list"]);
    }
    for (const newest of [await keys(3), await hosts()]) {
      await stopped(p, () => p.wallet.trust.add(newest));
      expect(await opens(p, request, about)).toBe("on the list");
    }
  });

  test("and so is a published request: one that says otherwise is known for it at every moment, and after a stop", async () => {
    const p = await aPhone({ seed: "a newer request" });
    const { trust } = coreOf(p.wallet);
    const first = (await practiceWorld()).verifier.ask("ask:a-newer-request");
    const [again, otherwise] = [{ ...first, why: "The published words, mended." }, { ...first, why: "What nobody published." }];
    const stateOf = async (ask: typeof first): Promise<string> => trust.libraryState(ask, await askSha256(ask));
    const known = (): Promise<string> => stateOf(otherwise);
    await p.wallet.asks.remember(first);
    const seen: string[] = [];
    await atEachWrite(p, () => p.wallet.asks.remember(again), async (write) => {
      seen.push(await known());
      await write();
      seen.push(await known());
    });
    await stopped(p, () => p.wallet.asks.remember(first));
    expect([seen, await known()]).toEqual([["mismatch", "mismatch", "mismatch", "mismatch"], "mismatch"]);
    // Two are remembered now, and which is the newer is not written down: neither is taken for it, until one is remembered again.
    expect([await stateOf(first), await stateOf(again)]).toEqual(["mismatch", "mismatch"]);
    await p.wallet.asks.remember(first);
    expect([await stateOf(first), await stateOf(again)]).toEqual(["in-library", "mismatch"]);
  });

  test("and a receipt the newer one withdraws is never read by the older one again, on the phone or in the person's file, where the phone stopped in it", async () => {
    const entry = { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "7", statusListCredential: "https://host.example/status" } as const;
    const about = await recordOf(host, stay({ credentialStatus: entry }));
    const list = async (issuedAtUnix: number, withdrawn: boolean): Promise<DsseEnvelope> => {
      const bits = new Uint8Array(STATUS_LIST_MIN_ENTRIES / 8);
      if (withdrawn) bits[0] = 1; // the last bit of the first byte is the seventh entry's
      return signStatusList({ format: STATUS_LIST_FORMAT, type: "BitstringStatusList", id: entry.statusListCredential, issuer: host.did, statusPurpose: "revocation", encodedList: await encodeStatusList(bits), issuedAtUnix, validUntilUnix: null }, host.dsse);
    };
    // Where a list is kept is drawn at random, so on some phones the older one comes first, and on some the newer.
    for (const seed of ["one", "two", "three", "four", "five", "six"]) {
      const p = await aPhone({ seed: `withdrawn ${seed}` });
      const { records } = coreOf(p.wallet);
      const built = await records.build({ kind: "dsse", value: about }, { relationship: null, declaredRetention: null, keepUnlisted: true });
      if (built.status !== "ready") throw new Error(built.status);
      await records.hold(built.record, { counterparty: host.did, boundKey: null, copyGroup: null, assignedVerifier: null });
      /** On the phone, and as anyone reads the file they take from it. */
      const reads = async (): Promise<readonly (string | undefined)[]> => {
        const file = await verifyHolderExport(JSON.parse((await p.wallet.exportAll()).text), { nowSec: T0 });
        return [(await p.wallet.check(about)).status.state, ...file.records.map((r) => r.status.state)];
      };
      await p.wallet.status.carry(await list(T0 - HOUR, false));
      const before = await reads();
      const newer = await list(T0, true);
      await stopped(p, () => p.wallet.status.carry(newer));
      const after = await reads();
      await p.wallet.status.carry(newer);
      expect([seed, before, after, await reads()]).toEqual([seed, ["not-revoked", "not-revoked"], ["revoked", "revoked"], ["revoked", "revoked"]]);
    }
  });
});
