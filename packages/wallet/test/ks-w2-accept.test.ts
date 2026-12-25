/**
 * KS-W2 step 3: `accept` signs twice with the person's key for that one place and with no other: the exact bytes the host
 * signed, and an acceptance bound to the host's request. Only what was shown is signed, and one record is signed once.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { countersignRequestDigest, DST_COUNTERSIGN_ACCEPTANCE, verifyCountersignBundle } from "@kashscript/attest/countersign";
import { pae, type DsseEnvelope } from "@kashscript/attest/dsse";
import { base64ToBytes } from "@kashscript/attest/ed25519";
import { resolveDidKey, verifyBytes } from "@kashscript/attest/signing";
import { acceptCountersignRequest } from "../../identity-server/src/countersign";
import type { CountersignView } from "../src/index";
import { ACCEPTED, accepted, AGENT_RECEIPT, alsoSignedBy, aPhone, askFor, bundleOf, coreOf, DAY, HOUR, party, recordOf, refusal, stay, T0, watchedChip, WORK, type Party, type Phone } from "./ks-w2-host";

let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** The person has said they keep records with this host, and the request is open before them. */
async function shown(p: Phone, by: Party = host, about: DsseEnvelope = record, over: Readonly<Record<string, unknown>> = {}): Promise<CountersignView> {
  await p.wallet.proof.set(by.did, "on", "The garden guesthouse");
  return p.wallet.countersign.open(await askFor(by, about, over), about);
}

/** Nothing was signed that anyone could be handed: no record, no line, nothing sent. */
async function nothingLeft(p: Phone): Promise<void> {
  expect(await p.wallet.records.list()).toEqual([]);
  expect(await p.wallet.log.list()).toEqual([]);
  expect(p.sent).toEqual([]);
}

describe("what accept signs", () => {
  for (const [name, alg, chip] of [
    ["an Ed25519 host, and keys sealed in software", "Ed25519", false],
    ["a P-256 host, and keys in a chip", "ES256", true],
    ["an Ed25519 host, and keys in a chip", "Ed25519", true],
    ["a P-256 host, and keys sealed in software", "ES256", false],
  ] as const) {
    test(`the exact bytes the host signed, and an acceptance bound to its request: ${name}`, async () => {
      const p = await aPhone({ seed: `signs ${alg} ${chip}`, chip });
      const by = await party(alg);
      const about = await recordOf(by);
      const request = await askFor(by, about);
      await p.wallet.proof.set(by.did, "on", "The garden guesthouse");
      const done = await accepted(p, await p.wallet.countersign.open(request, about));

      const [place] = await p.wallet.relationships.list();
      const keyId = place!.keyId!;
      expect([done.countersignerDid, done.counterparty]).toEqual([keyId, by.did]);
      expect(done.body.request).toEqual(request);
      const { payloadType, payload, signatures } = done.body.envelope;
      expect<unknown>({ payloadType, payload, signatures: signatures.slice(0, 1) }).toEqual(about);
      expect(done.body.envelope.signatures.map((s) => s.keyid)).toEqual([by.did, keyId]);
      const key = resolveDidKey(keyId)!;
      expect(key.type).toBe(chip ? "P-256" : "Ed25519");
      expect(await verifyBytes(base64ToBytes(done.body.envelope.signatures[1]!.sig), pae(about.payloadType, base64ToBytes(about.payload)), key, "der")).toBe(true);

      expect(done.body.acceptance.header).toEqual({ typ: "countersign", v: 1 });
      expect(done.body.acceptance.body).toEqual({
        act: "countersign",
        requestId: request.body.requestId,
        requestDigestSha256: await countersignRequestDigest(request),
        subjectPayloadType: about.payloadType,
        subjectDigestSha256: request.body.subjectDigestSha256,
        countersignerDid: keyId,
        keyCustody: "subject-generated",
        signedAtUnix: T0,
      });
      expect(done.body.acceptance.signature.dst).toBe(DST_COUNTERSIGN_ACCEPTANCE);

      // What a stranger reads, with no wallet.
      const report = await verifyCountersignBundle(bundleOf(done.body));
      expect(report).toMatchObject({ ok: true, twoSignatureProof: true, independentSignatureCount: 2, requesterSignedSubject: true, requesterDid: by.did });
      expect(report.acceptances).toMatchObject([{ countersignerDid: keyId, independent: true, subjectHeldKey: true, ok: true }]);
      expect(p.sent).toEqual([]);
    });
  }

  test("set beside identity-server's accept: with one key, for one request, at one time, the two make the same bytes", async () => {
    const p = await aPhone({ seed: "beside" });
    const request = await askFor(host, record);
    await p.wallet.proof.set(host.did, "on");
    const mine = await accepted(p, await p.wallet.countersign.open(request, record));
    const theirs = await coreOf(p.wallet).keys.withSigner(mine.countersignerDid, (s) =>
      acceptCountersignRequest({ request, subject: record, nowSec: T0, signingKey: { did: s.did as never, publicKey: s.publicKey, privateKey: (s as unknown as { privateKey: Uint8Array }).privateKey, custody: "subject-generated" } }),
    );
    if (!theirs.ok) throw new Error(theirs.reason);
    expect(JSON.stringify(mine.body.envelope)).toBe(JSON.stringify(theirs.envelope));
    expect(JSON.stringify(mine.body.acceptance)).toBe(JSON.stringify(theirs.acceptance));

    // From a chip the members are the same, and only what the key decides differs (identity-server's ceremony takes no P-256 key).
    const q = await aPhone({ seed: "beside in a chip", chip: true });
    await q.wallet.proof.set(host.did, "on");
    const inChip = await accepted(q, await q.wallet.countersign.open(request, record));
    const but = (a: typeof theirs.acceptance) => ({ ...a, body: { ...a.body, countersignerDid: "" }, signature: { ...a.signature, alg: "", sig: "" } });
    expect(but(inChip.body.acceptance)).toEqual(but(theirs.acceptance));
    expect([inChip.body.acceptance.signature.alg, theirs.acceptance.signature.alg]).toEqual(["es256", "ed25519"] as never);
  });
});

describe("the key is the one for that place, and no other", () => {
  test("two places have two keys, each made when it first signs and no sooner, and nothing of one is in what the other is given", async () => {
    const p = await aPhone({ seed: "two places" });
    const other = await party();
    const about = await recordOf(other, stay({ org: "another-guesthouse" }));
    const [here, there] = [await shown(p), await shown(p, other, about)];
    const { keys } = coreOf(p.wallet);
    expect(await keys.list()).toEqual([]);
    const a = await accepted(p, here);
    const b = await accepted(p, there);
    expect(a.countersignerDid === b.countersignerDid).toBe(false);
    const sorted = (rows: string[][]) => rows.sort(([x], [y]) => (x! < y! ? -1 : 1));
    expect(sorted((await keys.list()).map((k) => [k.keyId, k.purpose]))).toEqual(sorted([[a.countersignerDid, "relationship"], [b.countersignerDid, "relationship"]]));
    expect(sorted((await p.wallet.relationships.list()).map((r) => [r.counterparty, r.keyId!]))).toEqual(sorted([[host.did, a.countersignerDid], [other.did, b.countersignerDid]]));
    expect(JSON.stringify(b.body).includes(a.countersignerDid.slice("did:kash:".length))).toBe(false);
  });

  test("a place the wallet has a key with already is signed for with that key, under the wallet's own name for it", async () => {
    const p = await aPhone({ seed: "a known place" });
    const core = coreOf(p.wallet);
    const cafe = await core.relationships.learnTheirDid(await core.relationships.ensureKey(await p.wallet.proof.set("https://cafe.example", "on", "The corner café")), host.did);
    const done = await accepted(p, await p.wallet.countersign.open(await askFor(host, record), record));
    expect([done.countersignerDid, done.counterparty]).toEqual([cafe.keyId!, "https://cafe.example"]);
    expect((await p.wallet.relationships.list()).length).toBe(1);
    expect((await core.keys.list()).length).toBe(1);
  });

  test("a prompt the person closes leaves no record and no line, and the next try signs with the key already made", async () => {
    for (const nth of [1, 2]) {
      const { seen, chip } = watchedChip();
      const p = await aPhone({ seed: `closed prompt ${nth}`, chip });
      const view = await shown(p);
      seen.beforeSign = async (n) => {
        if (n === nth) throw new Error("the prompt was closed");
      };
      expect(await refusal(() => p.wallet.countersign.accept(view))).toStartWith("not the wallet's: "); // the phone's own error, for the app that knows it
      await nothingLeft(p);
      const [made] = await coreOf(p.wallet).keys.list();
      const done = await accepted(p, view);
      expect(done.countersignerDid).toBe(made!.keyId);
      expect((await coreOf(p.wallet).keys.list()).length).toBe(1);
      expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
    }
  });
});

describe("only what was shown is signed for", () => {
  test("a view that was changed, copied, made by hand, or is another wallet's signs nothing", async () => {
    const p = await aPhone({ seed: "views" });
    const q = await aPhone({ seed: "another wallet" });
    const open = () => shown(p);
    const changed = async (how: (v: Record<string, any>) => unknown): Promise<unknown> => {
      const v = await open();
      how(v as never);
      return v;
    };
    const views: [string, unknown][] = [
      ["a copy", { ...(await open()) }],
      ["a deep copy", structuredClone(await open())],
      ["another wallet's", await shown(q)],
      ["the statement changed", await changed((v) => (v.statement = "I also owe a third night."))],
      ["a line added", await changed((v) => v.lines.push({ label: "A third night", value: "owed" }))],
      ["the record's words changed", await changed((v) => (v.record.payload.status = "nine nights"))],
      ["the place changed", await changed((v) => (v.counterparty = "https://cafe.example"))],
      ["a member added", await changed((v) => (v.note = "one more thing"))],
      ["a member that goes round", await changed((v) => (v.self = v))],
      ["a member that throws", await changed((v) => Object.defineProperty(v, "statement", { enumerable: true, get: () => { throw new TypeError("no"); } }))],
      ["nothing", undefined],
      ["null", null],
      ["a text", "yes"],
      ["an empty object", {}],
      ["the request itself", await askFor(host, record)],
    ];
    const before = p.stored();
    for (const [name, view] of views) expect([name, await refusal(() => p.wallet.countersign.accept(view as CountersignView))]).toEqual([name, "REQUEST_INVALID"]);
    expect(p.stored() === before).toBe(true);
    await nothingLeft(p);
  });

  test("what an app does afterwards to the request and the record it gave changes nothing that is signed", async () => {
    const p = await aPhone({ seed: "its own copy" });
    await p.wallet.proof.set(host.did, "on");
    const request = await askFor(host, record);
    const about = structuredClone(record) as { payload: string; signatures: unknown[] } & DsseEnvelope;
    const view = await p.wallet.countersign.open(request, about);
    (request.body as { statement: string }).statement = "I also owe a third night.";
    about.payload = (await recordOf(host, stay({ status: "nine nights" }))).payload;
    about.signatures.length = 0;
    const done = await accepted(p, view);
    expect(done.body.request.body.statement).toBe(ACCEPTED);
    expect(done.body.envelope.payload).toBe(record.payload);
    expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
  });

  test("a view kept past its window, or a clock set back before it, signs nothing", async () => {
    const p = await aPhone({ seed: "past its window" });
    const view = await shown(p, host, record, { issuedAtUnix: T0, expiresAtUnix: T0 + HOUR });
    const before = p.stored();
    for (const [t, word] of [[T0 + HOUR + 1, "REQUEST_EXPIRED"], [T0 - 1, "REQUEST_NOT_YET_VALID"]] as const) {
      p.clock.t = t;
      expect(await refusal(() => p.wallet.countersign.accept(view))).toBe(word);
    }
    expect(p.stored() === before).toBe(true);
    p.clock.t = T0 + HOUR;
    expect((await accepted(p, view)).body.acceptance.body.signedAtUnix).toBe(T0 + HOUR);
  });

  test("a window that closes while the person is being asked ends it: nothing is handed out, kept or logged", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "closes meanwhile", chip });
    const view = await shown(p, host, record, { expiresAtUnix: T0 + HOUR });
    seen.beforeSign = async () => {
      p.clock.t = T0 + HOUR + 1;
    };
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("REQUEST_EXPIRED");
    expect(seen.signs).toBe(1);
    await nothingLeft(p);
  });

  test("where what the view said is no longer so, the request is opened again first: a list that pauses them now, a place known by another name now", async () => {
    const p = await aPhone({ seed: "no longer so" });
    const view = await shown(p);
    await p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK], standing: "suspended" }]));
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("REQUEST_INVALID");
    const again = await shown(p);
    expect(again.words[0]).toContain("paused");
    expect((await accepted(p, again)).status).toBe("signed");

    // Opened before the wallet knew the café signs with this key: its key for the café is the one to sign with, never a second one.
    const q = await aPhone({ seed: "another name" });
    const request = await askFor(host, record);
    const early = await q.wallet.countersign.open(request, record);
    const { relationships, keys } = coreOf(q.wallet);
    await relationships.learnTheirDid(await q.wallet.proof.set("https://cafe.example", "on", "The corner café"), host.did);
    expect(await refusal(() => q.wallet.countersign.accept(early))).toBe("REQUEST_INVALID");
    expect((await accepted(q, await q.wallet.countersign.open(request, record))).counterparty).toBe("https://cafe.example");
    expect((await keys.list()).length).toBe(1);

    // The same, before they were asked about the café: they are not asked under the old name, which would make a second place of it.
    const r = await aPhone({ seed: "another name, not asked" });
    const unasked = await r.wallet.countersign.open(request, record);
    const places = coreOf(r.wallet).relationships;
    await places.learnTheirDid(await places.ensure("https://cafe.example", "The corner café"), host.did);
    expect(await refusal(() => r.wallet.countersign.accept(unasked))).toBe("REQUEST_INVALID");
    expect(await r.wallet.countersign.accept(await r.wallet.countersign.open(request, record))).toEqual({ status: "needs-choice", counterparty: "https://cafe.example" });
  });
});

describe("one record is signed once", () => {
  test("two calls at once with one view give one answer and two signatures in all; a later one gives it again, even past the window", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "at once", chip });
    const view = await shown(p);
    const [a, b] = await Promise.all([accepted(p, view), accepted(p, view)]);
    expect(b).toEqual(a);
    expect(seen.signs).toBe(2);
    for (const t of [T0 + HOUR, T0 + 30 * DAY]) {
      p.clock.t = t;
      expect((await accepted(p, view)).body).toEqual(a.body);
    }
    expect(seen.signs).toBe(2);
  });

  test("two calls at once, the first ended at its prompt: the second is asked for itself, and signs", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "the first ended", chip });
    const view = await shown(p);
    seen.beforeSign = async (n) => {
      if (n === 1) throw new Error("the prompt was closed");
    };
    const [first, second] = await Promise.allSettled([accepted(p, view), accepted(p, view)]);
    expect([first.status, second.status]).toEqual(["rejected", "fulfilled"]);
    expect(seen.signs).toBe(3);
    expect((await p.wallet.records.list()).length).toBe(1);
  });

  test("two views of one request, at once, are one acceptance", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "two views", chip });
    await p.wallet.proof.set(host.did, "on");
    const request = await askFor(host, record);
    const [one, two] = [await p.wallet.countersign.open(request, record), await p.wallet.countersign.open(request, record)];
    const [a, b] = await Promise.all([accepted(p, one), accepted(p, two)]);
    expect(b.body).toEqual(a.body);
    expect(seen.signs).toBe(2);
  });

  test("two requests for one record, at once: one is signed, the other is refused, and stays refused", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "two requests", chip });
    const views = [await shown(p), await shown(p)];
    const words = await Promise.all(views.map((v) => refusal(() => accepted(p, v))));
    expect(words).toEqual(["no refusal", "ALREADY_COUNTERSIGNED"]);
    expect(seen.signs).toBe(2);
    expect(await refusal(() => p.wallet.countersign.accept(views[1]!))).toBe("ALREADY_COUNTERSIGNED");
    expect(await refusal(() => shown(p))).toBe("ALREADY_COUNTERSIGNED");
  });

  test("a record two hosts signed, or one signed again by another host: one of the person's keys is on those bytes, never two", async () => {
    const other = await party();
    const both = await alsoSignedBy(record, other);
    const copied = { ...record, signatures: (await recordOf(other)).signatures };
    for (const theirs of [both, copied]) {
      const p = await aPhone({ seed: `two hosts ${theirs.signatures.length}` });
      const [first, second] = [await shown(p, host, theirs === both ? both : record), await shown(p, other, theirs)];
      const done = await accepted(p, first);
      expect(await refusal(() => p.wallet.countersign.accept(second))).toBe("ALREADY_COUNTERSIGNED");
      expect(done.body.envelope.signatures.at(-1)!.keyid).toBe(done.countersignerDid);
      expect((await coreOf(p.wallet).keys.list()).length).toBe(1);
    }
  });

  test("the same bytes signed as another kind are another record, which is accepted for itself", async () => {
    const p = await aPhone({ seed: "two kinds" });
    const other = await recordOf(host, stay(), AGENT_RECEIPT);
    expect(other.payload).toBe(record.payload);
    const [a, b] = [await accepted(p, await shown(p)), await accepted(p, await shown(p, host, other))];
    expect([a.body.envelope.payloadType, b.body.envelope.payloadType]).toEqual([WORK, AGENT_RECEIPT]);
    for (const done of [a, b]) expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
  });

  test("two records of one new place, at once: one key, and an acceptance each", async () => {
    const p = await aPhone({ seed: "two records" });
    const second = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW200000SECOND" }));
    const [one, two] = [await shown(p), await shown(p, host, second)];
    const [a, b] = await Promise.all([accepted(p, one), accepted(p, two)]);
    expect(a.countersignerDid).toBe(b.countersignerDid);
    expect(a.body.envelope.payload === b.body.envelope.payload).toBe(false);
    for (const done of [a, b]) expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
  });

  test("what the app does to an answer changes nothing of the next one", async () => {
    const p = await aPhone({ seed: "its answer" });
    const view = await shown(p);
    const first = await accepted(p, view);
    const as = JSON.stringify(first.body);
    (first.body.acceptance.body as { signedAtUnix: number }).signedAtUnix = 7;
    (first.body.envelope.signatures as unknown[]).length = 0;
    expect(JSON.stringify((await accepted(p, view)).body)).toBe(as);
  });
});

describe("the person's choice, as it is when they sign", () => {
  test("turned off after the view was opened: off, and nothing is made", async () => {
    const p = await aPhone({ seed: "off after" });
    const view = await shown(p);
    await p.wallet.proof.set(host.did, "off");
    const before = p.stored();
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect(p.stored() === before).toBe(true);
    await nothingLeft(p);
  });

  test("turned off while the request is being checked once more: it stays off, and no key is made for the place", async () => {
    const p = await aPhone({ seed: "off while checked" });
    const view = await shown(p);
    const { log, keys } = coreOf(p.wallet);
    const list = log.list.bind(log);
    // The log is read in the check, after the first look at the person's choice and before the signing.
    log.list = async () => {
      log.list = list;
      await p.wallet.proof.set(host.did, "off");
      return list();
    };
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect((await p.wallet.relationships.list()).map((r) => [r.proof, r.keyId])).toEqual([["off", null]]);
    expect(await keys.list()).toEqual([]);
    await nothingLeft(p);
  });

  test("turned off while the key is being made: it stays off, and nothing is signed", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "off meanwhile", chip });
    const view = await shown(p);
    seen.beforeKey = async () => {
      await p.wallet.proof.set(host.did, "off");
    };
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect(await p.wallet.proof.get(host.did)).toBe("off");
    expect(seen.signs).toBe(0);
    await nothingLeft(p);
  });
});

describe("a wallet that is locked, or closed", () => {
  test("says so, and one locked between the two signatures hands out nothing", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "locks", chip });
    const view = await shown(p);
    p.wallet.lock();
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("LOCKED");
    await p.wallet.unlock();
    seen.beforeSign = async (n) => {
      if (n === 1) p.wallet.lock();
    };
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("LOCKED");
    await p.wallet.unlock();
    await nothingLeft(p);
    expect((await accepted(p, view)).status).toBe("signed");
    await p.wallet.close();
    expect(await refusal(() => p.wallet.countersign.accept(view))).toMatch(/^(CLOSED|LOCKED)$/);
  });
});
