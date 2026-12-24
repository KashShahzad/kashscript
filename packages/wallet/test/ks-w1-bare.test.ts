/**
 * KS-W1, step 2: what the wallet keeps is the bare artifact (attest's `bareArtifact`, KS-A1b): the members DSSE defines
 * and nothing more, on every way in. And a record the last version kept with more is read bare, listed, shown and
 * exported, and written bare the next time it is written, in the slot it had.
 */

import { describe, expect, test } from "bun:test";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { bareArtifact, recordIdOf, verifyHolderExport, type HeldArtifact, type HolderExport, type HoldingManifest } from "@kashscript/attest/holder";
import { canonicalize, deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { WORK_RECORD_TYPE } from "@kashscript/predicate/fixtures";
import { sha256Hex } from "@kashscript/attest/chain";
import { createHeadlessWallet, type HeadlessWallet } from "../src/headless";
import type { WalletCore } from "../src/core";
import type { Wallet } from "../src/index";
import type { RecordLocal } from "../src/records";
import { acceptAndHold, hostBooking, practiceWorld, receiveYes, type World } from "./helpers";

const EXTRA = "nobody-signed-this";
const DAY = 86_400;
const coreOf = (w: Wallet): WalletCore => (w as unknown as { core: WalletCore }).core;
const local: RecordLocal = { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null };

/** An envelope with members DSSE does not define: beside its own, and in a signature. */
const dressed = (e: DsseEnvelope): DsseEnvelope => ({ ...e, note: EXTRA, signatures: e.signatures.map((s) => ({ ...s, note: EXTRA })) }) as unknown as DsseEnvelope;
const oldId = (value: unknown): Promise<string> => sha256Hex(new TextEncoder().encode(canonicalize(value)));

/** Every record in the store, opened: the vault's own reading, before `records` restates anything. */
async function stored(w: Wallet): Promise<string> {
  const vault = coreOf(w).vault;
  const out: unknown[] = [];
  for (const slot of await vault.recordSlots()) out.push(await vault.getRecord(slot));
  return JSON.stringify(out);
}

/** A work record, signed by an organisation of its own. */
async function workRecord(t: number): Promise<DsseEnvelope> {
  const kp = await generateKeyPair();
  const did = deriveDid(kp.publicKey);
  return signEnvelope({ spec: "practice-work/1", practice: true, atUnix: t }, WORK_RECORD_TYPE, { ...kp, did, keyid: did } as never, { canonical: true });
}

async function sessionOf(w: World) {
  await w.wallet.proof.set(w.cafe.origin, "on");
  const j = await w.wallet.sessions.join(w.cafe.origin);
  if (j.status !== "joined") throw new Error("join");
  for (const line of [await w.cafe.open(j.personDid), await w.cafe.flow(j.personDid, { label: "tea", amount: "300.00" }), await w.cafe.close(j.personDid, { amount: "300.00", currency: "PKR" }, 1)]) {
    const r = await w.wallet.sessions.cosign(w.cafe.origin, dressed(line));
    if (r.status !== "signed") throw new Error("cosign");
    expect(JSON.stringify(r.line).includes(EXTRA)).toBe(false); // what the person's key signed goes back bare
    w.cafe.accept(j.personDid, r.line);
  }
  return w.cafe.receipt(j.personDid);
}

/** The manifest the last version wrote beside an artifact: named by every member it had. */
async function manifestOfOld(w: Wallet, artifact: HeldArtifact): Promise<HoldingManifest> {
  const built = await coreOf(w).records.build(bareArtifact(artifact), { relationship: null, declaredRetention: null, keepUnlisted: true });
  if (built.status !== "ready") throw new Error(`old: ${built.status}`);
  return { ...built.record.manifest, recordId: await oldId(artifact.value) };
}

describe("KS-W1 step 2: what comes in is kept bare", () => {
  test("a record from a handoff, a session kept, a countersigned record: no member DSSE does not define is in the vault, a list or the export", async () => {
    const w = await practiceWorld("ks-w1-bare-in");
    const session = await sessionOf(w);
    const sessionSlot = await w.wallet.sessions.keep(w.cafe.origin, { ...session, events: session.events.map(dressed) });
    // The handoff's own path: an issuer hands an envelope with a member of its own over.
    await w.wallet.proof.set(w.issuer.origin, "on");
    const record = await workRecord(w.clock.t);
    const inner = w.issuer.handler;
    w.net.mount(w.issuer.origin, async (req) => (new URL(req.url).pathname === "/credential" ? { status: 200, text: JSON.stringify({ credentials: [{ credential: dressed(record) }] }) } : inner(req)));
    const got = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-visit"])));
    expect(got.status).toBe("needs-keep-choice");
    if (got.status !== "needs-keep-choice") return;
    expect(JSON.stringify(got.pending).includes(EXTRA)).toBe(false);
    const kept = await w.wallet.receive.keep(got.pending);
    if (kept.status !== "stored") throw new Error(kept.status);

    expect(await stored(w.wallet)).not.toContain(EXTRA);
    expect((await w.wallet.records.get(kept.slots[0]!))!.artifact.value).toEqual(record);
    expect((await w.wallet.records.get(sessionSlot))!.manifest.recordId).toBe(await recordIdOf({ kind: "session-receipt", value: session }));
    expect((await w.wallet.exportAll()).text).not.toContain(EXTRA);
  });

  test("one record with a member and without it is one record, held once", async () => {
    const { wallet } = await createHeadlessWallet({ practice: true, seed: "ks-w1-once", now: () => 1_800_000_000 });
    const core = coreOf(wallet);
    const record = await workRecord(1_800_000_000);
    const slots: string[] = [];
    for (const value of [record, dressed(record)]) {
      const built = await core.records.build({ kind: "dsse", value }, { relationship: null, declaredRetention: null, keepUnlisted: true });
      if (built.status !== "ready") throw new Error(built.status);
      slots.push(await core.records.hold(built.record, local));
    }
    expect(slots[1]).toBe(slots[0]!);
  });

  test("a trust list and a status list are kept bare", async () => {
    const w = await practiceWorld("ks-w1-lists");
    const newer = await w.publisher.list([{ did: w.issuer.did, label: "A practice records desk, again", dsts: ["kash-record-v1\n"] }]);
    expect((await w.wallet.trust.add(dressed(newer))).ok).toBe(true);
    expect((await w.wallet.status.carry(dressed(await w.issuer.statusList()))).ok).toBe(true);
    const { vault } = coreOf(w.wallet);
    const kept = [...(await vault.all("w.t.")), ...(await vault.all("w.s."))];
    expect(kept.length).toBe(2);
    expect(JSON.stringify(kept)).not.toContain(EXTRA);
  });

  test("an import keeps bare too, and a file the last version wrote, whose ids name the extra members, is brought in under the ids they have now", async () => {
    const from = await createHeadlessWallet({ practice: true, seed: "ks-w1-import-from", now: () => 1_800_000_000 });
    const record = await workRecord(1_800_000_000);
    const built = await coreOf(from.wallet).records.build({ kind: "dsse", value: record }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    await coreOf(from.wallet).records.hold(built.record, local);
    const file = JSON.parse((await from.wallet.exportAll()).text) as HolderExport;
    const old = dressed(record);
    const asOld = (recordId: string): string => canonicalize({ ...file, records: [{ manifest: { ...file.records[0]!.manifest, recordId }, artifact: { kind: "dsse", value: old } }] });

    const to = await createHeadlessWallet({ practice: true, seed: "ks-w1-import-to", now: () => 1_800_000_000 });
    expect((await to.wallet.importAll(asOld(await oldId(old)))).records).toBe(1);
    expect(await stored(to.wallet)).not.toContain(EXTRA);
    const [held] = await to.wallet.records.list();
    expect(held!.manifest.recordId).toBe(await recordIdOf({ kind: "dsse", value: record }));

    // The one record named both ways in one file, as two holdings of the last version could be, is brought in once.
    const twice = await createHeadlessWallet({ practice: true, seed: "ks-w1-import-twice", now: () => 1_800_000_000 });
    const named = { manifest: { ...file.records[0]!.manifest, recordId: await oldId(old) }, artifact: { kind: "dsse", value: old } };
    for (const records of [[file.records[0], named], [named, file.records[0]]]) await twice.wallet.importAll(canonicalize({ ...file, records } as never));
    expect((await twice.wallet.records.list()).length).toBe(1);

    // Only the older name of that very artifact is restated: any other wrong name is refused, as before.
    const third = await createHeadlessWallet({ practice: true, seed: "ks-w1-import-third", now: () => 1_800_000_000 });
    expect(await third.wallet.importAll(asOld("00".repeat(32))).then(() => "in", (e) => e.code)).toBe("IMPORT_INVALID");
  });
});

describe("KS-W1 steps 1 and 2: a record the last version kept with more", () => {
  /** A person's wallet holding, as the last version wrote them, one record of each kind that carries an envelope. */
  async function oldWallet(): Promise<{ h: HeadlessWallet; w: World; slots: Record<"dsse" | "countersign-bundle" | "session-receipt", string> }> {
    const w = await practiceWorld("ks-w1-old");
    const { vault } = coreOf(w.wallet);
    const session = await sessionOf(w);
    const { bundle } = await acceptAndHold(w.wallet, await hostBooking(w.clock.t), w.clock.t - 3 * DAY);
    for (const e of await w.wallet.records.list()) await w.wallet.records.remove(e.slot);
    const artifacts = {
      dsse: { kind: "dsse", value: dressed(await workRecord(w.clock.t)) },
      "countersign-bundle": { kind: "countersign-bundle", value: { ...bundle, subject: dressed(bundle.subject) } },
      "session-receipt": { kind: "session-receipt", value: { ...session, events: session.events.map(dressed) } },
    } as const;
    const slots = {} as Record<keyof typeof artifacts, string>;
    for (const [kind, artifact] of Object.entries(artifacts) as [keyof typeof artifacts, HeldArtifact][]) {
      slots[kind] = await vault.newSlot();
      await vault.putRecord(slots[kind], { manifest: await manifestOfOld(w.wallet, artifact), artifact, local });
    }
    return { h: w.person, w, slots };
  }

  test("lists, shows and exports, bare, in its own slot, under the id attest gives it, which baring does not move", async () => {
    const { h, slots } = await oldWallet();
    const list = await h.wallet.records.list();
    expect(list.map((e) => e.slot).sort()).toEqual(Object.values(slots).sort());
    expect(JSON.stringify(list)).not.toContain(EXTRA);
    for (const [kind, slot] of Object.entries(slots)) {
      const e = (await h.wallet.records.get(slot))!;
      const raw = (await coreOf(h.wallet).vault.getRecord<{ artifact: HeldArtifact }>(slot))!;
      expect([kind, e.artifact.kind as string]).toEqual([kind, kind]);
      expect(e.manifest.recordId).toBe(await recordIdOf(raw.artifact)); // the same id for the record with the members and without
      expect((await h.wallet.check(e.artifact.value)).state).toBe(kind === "dsse" ? "signed" : "signed-by-both");
    }
    const file = await h.wallet.exportAll();
    expect(file.records).toBe(3);
    expect(file.text).not.toContain(EXTRA);
    expect((await verifyHolderExport(JSON.parse(file.text), { rawText: file.text, nowSec: file.report.exportedAtUnix! })).ok).toBe(true);
  });

  test("reading it writes nothing; its next writing writes it bare, in the same slot", async () => {
    const { h, slots } = await oldWallet();
    const before = h.inspect.snapshot();
    await h.wallet.records.list();
    await h.wallet.exportAll();
    expect(h.inspect.snapshot()).toBe(before);
    expect(await stored(h.wallet)).toContain(EXTRA);
    const { records } = coreOf(h.wallet);
    for (const slot of Object.values(slots)) await records.updateLocal(slot, { ...local, counterparty: "https://place.practice.invalid" });
    expect(await stored(h.wallet)).not.toContain(EXTRA);
    expect((await h.wallet.records.list()).map((e) => e.slot).sort()).toEqual(Object.values(slots).sort());
  });

  test("the same record arriving again is the one already held", async () => {
    const { h, slots } = await oldWallet();
    const e = (await h.wallet.records.get(slots.dsse))!;
    const { records } = coreOf(h.wallet);
    const built = await records.build(e.artifact, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    expect(await records.hold(built.record, local)).toBe(slots.dsse);
  });

  test("one the last version held twice, with the members and without, is in the export once, and nothing is left out", async () => {
    const { h, slots } = await oldWallet();
    const { vault } = coreOf(h.wallet);
    const e = (await h.wallet.records.get(slots.dsse))!;
    await vault.putRecord(await vault.newSlot(), { manifest: e.manifest, artifact: e.artifact, local });
    expect((await h.wallet.records.list()).length).toBe(4);
    const file = await h.wallet.exportAll();
    expect([file.records, file.leftOut]).toEqual([3, []]);
  });

  test("a door reads it bare: the packet carries no member nobody signed", async () => {
    const { h } = await oldWallet();
    const doors = h.wallet.doors as unknown as { held(door: string, signed: boolean): Promise<{ held: { value: unknown }[] }> };
    const { held } = await doors.held("did:kash:practice-door", true);
    expect(held.length).toBeGreaterThan(0);
    expect(JSON.stringify(held)).not.toContain(EXTRA);
  });

  test("lists the last version kept with more are read and exported bare", async () => {
    const w = await practiceWorld("ks-w1-old-lists");
    await receiveYes(w);
    const { vault } = coreOf(w.wallet);
    for (const { name, value } of await vault.all<DsseEnvelope>("w.t.")) await vault.put(name, dressed(value));
    await vault.put(`w.s.${await vault.newSlot()}`, dressed(await w.issuer.statusList()));
    const file = await w.wallet.exportAll();
    expect(file.text).not.toContain(EXTRA);
    expect(file.report.statusLists.length).toBe(1);
    expect(JSON.stringify(await coreOf(w.wallet).trust.trustEnvelopes())).not.toContain(EXTRA);
    expect(JSON.stringify(await coreOf(w.wallet).trust.statusEnvelopes())).not.toContain(EXTRA);
  });
});
