/**
 * KS-W2 step 4: what accept keeps is only what a stranger can check: the bundle, bare, under the place and bound to the
 * key that signed. The wallet's log has its line first. Whatever fails between, one request is never answered by two
 * different acceptances.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { COUNTERSIGN_BUNDLE_FORMAT, countersignRequestDigest, DST_COUNTERSIGN_WITHDRAWAL, verifyCountersignBundle, type CountersignBundle, type SignedCountersignRequest } from "@kashscript/attest/countersign";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { verifyHeldRecord } from "@kashscript/attest/holder";
import { signEventWith } from "@kashscript/identity-core";
import { assembleCountersignBundle } from "../../identity-server/src/countersign";
import type { CountersignView } from "../src/index";
import { acceptAndHold, practiceWorld } from "./helpers";
import { accepted, aPhone, askFor, bundleOf, coreOf, DAY, HOUR, party, recordOf, refusal, stay, T0, watchedChip, withoutEd25519, type Party, type Phone } from "./ks-w2-host";

const LABEL = "The garden guesthouse";
let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

/** A request open before a person who keeps records with this host. */
async function shown(p: Phone, about: DsseEnvelope = record, over: Readonly<Record<string, unknown>> = {}): Promise<{ request: SignedCountersignRequest; view: CountersignView }> {
  await p.wallet.proof.set(host.did, "on", LABEL);
  const request = await askFor(host, about, over);
  return { request, view: await p.wallet.countersign.open(request, about) };
}

/** The names written to a phone's store from now on, in order; `refuses` makes the store refuse one. */
function writesOf(p: Phone): { readonly names: string[]; refuses: ((name: string) => boolean) | null } {
  const put = p.store.put.bind(p.store);
  const seen: { readonly names: string[]; refuses: ((name: string) => boolean) | null } = { names: [], refuses: null };
  p.store.put = async (name, bytes) => {
    if (seen.refuses?.(name) === true) throw new Error("the store refused the write");
    seen.names.push(name);
    return put(name, bytes);
  };
  return seen;
}

describe("what is kept is what a stranger can check", () => {
  test("the bundle, bare, under the place and bound to the key that signed", async () => {
    const p = await aPhone({ seed: "kept" });
    await p.wallet.proof.set(host.did, "on", LABEL);
    const request = await askFor(host, record);
    // What no one signed comes with both, and is not kept.
    const view = await p.wallet.countersign.open({ ...request, note: "said by no one" }, { ...record, note: "said by no one", signatures: record.signatures.map((s) => ({ ...s, cert: "x" })) });
    const done = await accepted(p, view);

    const [kept, ...more] = await p.wallet.records.list();
    expect(more).toEqual([]);
    expect(kept!.slot).toBe(done.slot);
    expect<unknown>(kept!.artifact).toEqual({ kind: "countersign-bundle", value: { formatVersion: COUNTERSIGN_BUNDLE_FORMAT, subject: done.body.envelope, request, acceptances: [done.body.acceptance] } });
    expect(kept!.manifest).toMatchObject({ issuer: host.did, relationship: done.countersignerDid, listing: "unlisted", receivedAtUnix: T0, keptUnlistedAtUnix: T0, type: { attestation: "countersigned" } });
    expect(kept!.local).toEqual({ counterparty: host.did, boundKey: done.countersignerDid, copyGroup: null, assignedVerifier: null });

    expect((await verifyHeldRecord(kept!, await coreOf(p.wallet).trust.context())).ok).toBe(true);
    const report = await verifyCountersignBundle(kept!.artifact.value as CountersignBundle);
    expect(report).toMatchObject({ ok: true, twoSignatureProof: true });
    expect((await p.wallet.check(kept!.artifact.value)).state).toBe("signed-by-both");
  });

  test("set beside the bundle identity-server assembles: the one difference is its `withdrawal: null`, which says what leaving it out says", async () => {
    const p = await aPhone({ seed: "beside, kept" });
    const { request, view } = await shown(p);
    const done = await accepted(p, view);
    const kept = (await p.wallet.records.get(done.slot))!.artifact.value as CountersignBundle;
    const theirs = assembleCountersignBundle({ subject: done.body.envelope, request, acceptances: [done.body.acceptance] });
    expect<unknown>({ ...kept, withdrawal: null }).toEqual(theirs);
    expect("withdrawal" in kept).toBe(false);
    const [a, b] = [await verifyCountersignBundle(kept), await verifyCountersignBundle(theirs)];
    expect(a).toEqual(b);
  });

  test("one that does not read as signed by both is not handed out, kept or logged", async () => {
    const elsewhere = await aPhone({ seed: "a chip gone wrong, elsewhere", chip: true });
    for (const wrong of [1, 2]) {
      const { seen, chip } = watchedChip();
      let other: Uint8Array | null = null;
      const p = await aPhone({
        seed: `a chip gone wrong ${wrong}`,
        chip: (c) => {
          const w = chip(c);
          return { ...w, sign: async (h, m, prompt) => ((await w.sign(h, m, prompt)), seen.signs === wrong && other !== null ? other : c.sign(h, m, prompt)) };
        },
      });
      const { view } = await shown(p);
      // A good signature of another key: what a chip that mixed up its handles would give.
      const e = await shown(elsewhere, await recordOf(host, stay({ receiptId: `01JDPRACT1CEKSW2000ELSE${wrong}` })));
      const { subject } = bundleOf((await accepted(elsewhere, e.view)).body);
      other = Uint8Array.from(atob(subject.signatures[1]!.sig), (x) => x.charCodeAt(0));
      expect([wrong, await refusal(() => p.wallet.countersign.accept(view))]).toEqual([wrong, "RECORD_REFUSED"]);
      expect(await p.wallet.records.list()).toEqual([]);
      expect(await p.wallet.log.list()).toEqual([]);
    }
  });

  test("nor one this runtime cannot check once it is signed; where it can, the same view is accepted", async () => {
    const p = await aPhone({ seed: "signs, and cannot check" });
    const newer = await party("ES256");
    const theirs = await recordOf(newer);
    await p.wallet.proof.set(newer.did, "on", LABEL);
    const view = await p.wallet.countersign.open(await askFor(newer, theirs), theirs);
    expect(await withoutEd25519(() => refusal(() => p.wallet.countersign.accept(view)))).toBe("RUNTIME_UNSUPPORTED");
    expect([await p.wallet.records.list(), await p.wallet.log.list()]).toEqual([[], []]);
    expect((await accepted(p, view)).countersignerDid).toStartWith("did:kash:");
  });
});

describe("the log's line", () => {
  test("is written before the record, and says when, to whom, under which key, for which request, and which record", async () => {
    const p = await aPhone({ seed: "line" });
    const { request, view } = await shown(p);
    const writes = writesOf(p);
    const done = await accepted(p, view);
    const at = (prefix: string): number => writes.names.findIndex((n) => n.startsWith(prefix));
    expect(at("w.log")).toBeGreaterThan(-1);
    expect(at("w.log")).toBeLessThan(at("w.c."));
    expect(at("w.log")).toBeLessThan(at("w.d."));

    const kept = (await p.wallet.records.get(done.slot))!;
    expect(await p.wallet.log.list()).toEqual([
      {
        kind: "presentation",
        atUnix: T0,
        verifier: host.did,
        relationship: done.countersignerDid,
        ask: { key: "countersign-request", version: 1, sha256: await countersignRequestDigest(request) },
        credentials: [],
        disclosed: [],
        attachedRecordIds: [kept.manifest.recordId],
        linkedByHolder: false,
      },
    ]);
  });

  test("never holds the statement's words, a line's, the context, the record's, or a name", async () => {
    const p = await aPhone({ seed: "never in the line" });
    const { view } = await shown(p, record, { statement: "I accept the seventh night too.", disclosures: [{ label: "Owed by", value: "Nobody in particular" }], relationshipContext: "a quiet word" });
    await accepted(p, view);
    expect((await p.wallet.log.list()).length).toBe(1);
    const line = JSON.stringify(await p.wallet.log.list()).toLowerCase();
    for (const word of ["seventh", "night", "owed", "nobody", "quiet", "room over the garden", "guesthouse", "booking"]) expect([word, line.includes(word)]).toEqual([word, false]);
  });
});

describe("a store that refuses, or an app that stops, between the signing and the keeping", () => {
  test("the next accept finishes with the pair already signed: one line, one record, no third signature", async () => {
    for (const where of ["w.log", "w.c.", "w.d."]) {
      const { seen, chip } = watchedChip();
      const p = await aPhone({ seed: `refuses ${where}`, chip });
      const { request, view } = await shown(p);
      const writes = writesOf(p);
      writes.refuses = (name) => name.startsWith(where);
      expect([where, await refusal(() => p.wallet.countersign.accept(view))]).toEqual([where, "not the wallet's: Error: the store refused the write"]);
      expect(await p.wallet.records.list()).toEqual([]);
      expect(await p.wallet.countersign.signed(request)).toBe(null);

      // Another request about this record waits behind the one already signed for.
      expect(await refusal(async () => p.wallet.countersign.open(await askFor(host, record), record))).toBe("ALREADY_COUNTERSIGNED");
      // Refused again, and then the store takes it. The request can be opened meanwhile, and its first view still serves.
      expect(await refusal(() => p.wallet.countersign.accept(view))).toContain("the store refused the write");
      const again = await p.wallet.countersign.open(request, record);
      writes.refuses = null;
      const done = await accepted(p, again);
      expect(await accepted(p, view)).toEqual(done);
      expect(seen.signs).toBe(2);
      expect((await p.wallet.log.list()).length).toBe(1);
      expect((await p.wallet.records.list()).map((e) => e.slot)).toEqual([done.slot]);
      expect((await verifyCountersignBundle(bundleOf(done.body))).ok).toBe(true);
    }
  });

  test("turned off before it was kept, it is not kept; turned on again, the next accept finishes with the same pair; turned off after, accept answers off", async () => {
    const { seen, chip } = watchedChip();
    const p = await aPhone({ seed: "off before it was kept", chip });
    const { request, view } = await shown(p);
    const writes = writesOf(p);
    writes.refuses = (name) => name.startsWith("w.log");
    expect(await refusal(() => p.wallet.countersign.accept(view))).toContain("the store refused the write");
    writes.refuses = null;
    await p.wallet.proof.set(host.did, "off");
    const before = p.stored();
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect(p.stored() === before).toBe(true);
    expect(await p.wallet.log.list()).toEqual([]);
    expect(await p.wallet.records.list()).toEqual([]);

    await p.wallet.proof.set(host.did, "on");
    const done = await accepted(p, view);
    expect(seen.signs).toBe(2);
    await p.wallet.proof.set(host.did, "off");
    expect(await p.wallet.countersign.accept(view)).toEqual({ status: "off" });
    expect(await p.wallet.countersign.signed(request)).toEqual(done);
  });

  test("one whose record came to its own end before it was kept is not kept, and says so", async () => {
    const p = await aPhone({ seed: "ended before it was kept" });
    const { view } = await shown(p, await recordOf(host, stay({ expiresAtUnix: T0 + HOUR })));
    const writes = writesOf(p);
    writes.refuses = (name) => name.startsWith("w.log");
    expect(await refusal(() => p.wallet.countersign.accept(view))).toContain("the store refused the write");
    writes.refuses = null;
    p.clock.t = T0 + HOUR + 1;
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("RECORD_REFUSED");
    expect(await p.wallet.log.list()).toEqual([]);
    expect(await p.wallet.records.list()).toEqual([]);
  });

  test("an app that stopped between the line and the record accepts that request no more, and a new one for the record it does", async () => {
    const p = await aPhone({ seed: "stopped between" });
    const { request, view } = await shown(p);
    const writes = writesOf(p);
    writes.refuses = (name) => name.startsWith("w.c.");
    expect(await refusal(() => p.wallet.countersign.accept(view))).toContain("the store refused the write");
    writes.refuses = null;
    const wallet = await p.reopen();
    expect(await wallet.countersign.signed(request)).toBe(null);
    expect(await refusal(() => wallet.countersign.open(request, record))).toBe("ALREADY_COUNTERSIGNED");
    const next = await accepted({ ...p, wallet }, await wallet.countersign.open(await askFor(host, record), record));
    expect((await verifyCountersignBundle(bundleOf(next.body))).ok).toBe(true);
    expect((await wallet.log.list()).length).toBe(2);
  });
});

describe("signed(request) finds what this wallet accepted for that very request", () => {
  test("after the app was closed and opened, the same bytes; for another request nothing; and it only reads", async () => {
    const p = await aPhone({ seed: "found again", chip: true });
    const { request, view } = await shown(p);
    expect(await p.wallet.countersign.signed(request)).toBe(null);
    const done = await accepted(p, view);
    const wallet = await p.reopen();
    p.clock.t = T0 + 30 * DAY; // long past its window
    const before = p.stored();
    expect(await wallet.countersign.signed(request)).toEqual(done);
    expect(await wallet.countersign.signed(await askFor(host, record))).toBe(null);
    for (const odd of [undefined, null, "eyJ0eXAi", {}, { ...request, body: { ...request.body, alsoAgreed: "x" } }]) expect(await refusal(() => wallet.countersign.signed(odd))).toBe("REQUEST_INVALID");
    expect(p.stored() === before).toBe(true);
    expect(p.sent).toEqual([]);
  });

  test("a bundle an app built and kept itself, before the wallet had this call, is found as one the wallet's own call kept", async () => {
    const p = await aPhone({ seed: "kept by a reach" });
    await p.wallet.proof.set(host.did, "on", LABEL);
    const request = await askFor(host, record);
    const { bundle, keyId } = await acceptAndHold(p.wallet, { host, subject: record, request } as never, T0);
    const found = await p.wallet.countersign.signed(request);
    expect(found).toMatchObject({ status: "signed", countersignerDid: keyId, counterparty: host.did });
    expect<unknown>(found!.body).toEqual({ request, acceptance: bundle.acceptances[0], envelope: bundle.subject });
  });

  test("one kept with no place named beside it, as another wallet's file may carry it, is known by the key that signed it", async () => {
    const p = await aPhone({ seed: "no place named" });
    const { request, view } = await shown(p);
    const done = await accepted(p, view);
    await p.wallet.records.remove(done.slot);
    const { records } = coreOf(p.wallet);
    const built = await records.build({ kind: "countersign-bundle", value: bundleOf(done.body) }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error("not built");
    expect(built.record.manifest.relationship).toBe(null);
    const slot = await records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
    expect(await p.wallet.countersign.signed(request)).toEqual({ ...done, slot });
  });

  test("the person's own removal is theirs: that request is never accepted again, and a new one about the record is", async () => {
    const p = await aPhone({ seed: "removed" });
    const { request, view } = await shown(p);
    const done = await accepted(p, view);
    await p.wallet.records.remove(done.slot);
    expect(await p.wallet.countersign.signed(request)).toBe(null);
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("ALREADY_COUNTERSIGNED");
    expect(await refusal(() => p.wallet.countersign.open(request, record))).toBe("ALREADY_COUNTERSIGNED");
    const next = await accepted(p, (await shown(p)).view);
    expect(next.countersignerDid).toBe(done.countersignerDid);
    expect((await p.wallet.log.list()).length).toBe(2);
  });

  test("the person's file carries it: brought in on another phone, where the key did not come, the record is still one they signed", async () => {
    const p = await aPhone({ seed: "the lost phone", chip: true });
    const { request, view } = await shown(p);
    const done = await accepted(p, view);
    const file = await p.wallet.exportAll();
    expect(file.leftOut).toEqual([]);
    const q = await aPhone({ seed: "the new phone" });
    expect((await q.wallet.importAll(file.text)).records).toBe(1);
    expect(await q.wallet.log.list()).toEqual(await p.wallet.log.list());
    const found = await q.wallet.countersign.signed(request);
    expect(found).toMatchObject({ status: "signed", countersignerDid: done.countersignerDid, counterparty: host.did, body: done.body });
    for (const about of [request, await askFor(host, record)]) expect(await refusal(() => q.wallet.countersign.open(about, record))).toBe("ALREADY_COUNTERSIGNED");
  });
});

describe("a record kept here that this call did not make", () => {
  /** Kept as an import or a handoff keeps one: by what attest reads of it, and no further. */
  async function keptAsIs(p: Phone, value: CountersignBundle): Promise<string> {
    const { records } = coreOf(p.wallet);
    const built = await records.build({ kind: "countersign-bundle", value }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    return records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
  }

  test("attest stops at the first fault, so one after a withdrawal may be no acceptance at all: it never stops another receipt, nor a check", async () => {
    const elsewhere = await aPhone({ seed: "someone else's receipt" });
    const theirs = await shown(elsewhere, await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW20WITHDRAWN" })));
    const bundle = bundleOf((await accepted(elsewhere, theirs.view)).body);
    const body = { act: "withdraw", requestId: theirs.request.body.requestId, requestDigestSha256: await countersignRequestDigest(theirs.request), withdrawnAtUnix: T0 - 60 };
    const header = { typ: "countersign-withdrawal", v: 1 };
    const withdrawal = { header, body, signature: await signEventWith(header, body, host.event, { dst: DST_COUNTERSIGN_WITHDRAWAL }) };
    // JSON holds what JavaScript cannot write as text.
    const nobody = JSON.parse(`{"header":{},"body":{"countersignerDid":{"toString":1,"valueOf":1}},"signature":{}}`);
    const odd = { ...bundle, acceptances: [...bundle.acceptances, nobody], withdrawal } as unknown as CountersignBundle;
    expect(await verifyCountersignBundle(odd)).toMatchObject({ reason: "WITHDRAWN_BEFORE_SIGNING", twoSignatureProof: true });

    for (const strength of ["browser", "practice"] as const) {
      const p = await aPhone({ seed: `beside an odd one ${strength}`, strength });
      const slot = await keptAsIs(p, odd);
      const { request, view } = await shown(p);
      const done = await accepted(p, view);
      expect((await p.wallet.countersign.signed(request))?.slot).toBe(done.slot);
      expect(await refusal(() => p.wallet.countersign.send({ slot }))).toBe("NOT_FOUND");
      expect((await p.wallet.check(odd)).practice).toBe(false);
    }
  });

  test("an app's own bundle over a request with no lines to read is sent nowhere, in words", async () => {
    for (const disclosures of [undefined, null, "none", [null], [{ label: { toString: 1 } }]]) {
      const p = await aPhone({ seed: `no lines ${JSON.stringify(disclosures)}` });
      await p.wallet.proof.set(host.did, "on", LABEL);
      const request = await askFor(host, record, { disclosures });
      await acceptAndHold(p.wallet, { host, subject: record, request } as never, T0);
      const [kept] = await p.wallet.records.list();
      expect([disclosures, await refusal(() => p.wallet.countersign.send({ slot: kept!.slot }))]).toEqual([disclosures, "NOWHERE_TO_SEND"]);
    }
  });
});

describe("one key under two names of one place, in the log", () => {
  /** The practice café gives a thank-you to the key it knows the person by, and signs its receipts with another key of its own. */
  async function cafe() {
    const w = await practiceWorld("two names");
    await w.wallet.proof.set(w.cafe.origin, "on", w.cafe.name);
    const place = (await w.wallet.relationships.list()).find((r) => r.counterparty === w.cafe.origin)!;
    await coreOf(w.wallet).relationships.learnTheirDid(place, host.did);
    const given = await w.wallet.receive.accept(await w.wallet.receive.open(w.cafe.issuer.offer(["practice-thank-you"])));
    expect(given.status).toBe("stored");
    const [note] = await w.wallet.thankYous.list();
    const receipt = async () => w.wallet.countersign.accept(await w.wallet.countersign.open(await askFor(host, record), record));
    const thanks = () => w.wallet.thankYous.redeem(note!.id, { client_id: w.cafe.issuer.did, nonce: "n" });
    const lines = async () => (await w.wallet.log.list()).map((e) => (e.kind === "presentation" ? [e.verifier === host.did ? "receipt" : "thank-you", e.relationship, e.linkedByHolder] : []));
    return { w, receipt, thanks, lines };
  }

  test("a thank-you used after a receipt was accepted, and a receipt accepted after one: both go through, and the later line says it links them", async () => {
    const first = await cafe();
    expect((await first.receipt()).status).toBe("signed");
    await first.thanks();
    const [a, b] = await first.lines();
    expect([a![0], a![2], b![0], b![2], a![1] === b![1]]).toEqual(["receipt", false, "thank-you", true, true]);

    const second = await cafe();
    await second.thanks();
    expect((await second.receipt()).status).toBe("signed");
    const [c, d] = await second.lines();
    expect([c![0], c![2], d![0], d![2], c![1] === d![1]]).toEqual(["thank-you", false, "receipt", true, true]);
    expect((await second.w.wallet.exportAll()).leftOut).toEqual([]);
  });

  test("a line under the same name says nothing of a link", async () => {
    const p = await aPhone({ seed: "one name" });
    await accepted(p, (await shown(p)).view);
    await accepted(p, (await shown(p, await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW200000SECOND" })))).view);
    expect((await p.wallet.log.list()).map((e) => e.kind === "presentation" && e.linkedByHolder)).toEqual([false, false]);
  });

  test("a receipt shown at a door before its place's first line here: the accept still goes through", async () => {
    // An app that built and kept a bundle itself wrote no line. The first line for that key is a door's, which links by the person's choice.
    const p = await aPhone({ seed: "a door first" });
    await p.wallet.proof.set(host.did, "on", LABEL);
    const old = await recordOf(host, stay({ receiptId: "01JDPRACT1CEKSW20000000OLD" }));
    const { keyId } = await acceptAndHold(p.wallet, { host, subject: old, request: await askFor(host, old) } as never, T0);
    await coreOf(p.wallet).log.append({ kind: "presentation", atUnix: T0, verifier: "did:web:desk.example", relationship: keyId, ask: null, credentials: [], disclosed: [], attachedRecordIds: ["sha256:old"], linkedByHolder: true });
    p.clock.t += HOUR;
    const done = await accepted(p, (await shown(p)).view);
    expect(done.countersignerDid).toBe(keyId);
    expect((await p.wallet.log.list()).map((e) => e.kind === "presentation" && [e.verifier, e.linkedByHolder])).toEqual([["did:web:desk.example", true], [host.did, true]]);
  });
});
