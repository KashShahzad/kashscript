/**
 * KS-W1, step 3: a copy's `exp` and `nbf` are read as attest reads them wherever the wallet offers, shows or counts one:
 * a fraction of a second, a time not yet come, and one that is no number. What the wallet does is held here to what
 * attest's own reader says of the same credential at the same second, never to a table of our own.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { PREDICATE_VCT } from "@kashscript/attest/exchange";
import { verifyTrustList } from "@kashscript/attest/holder";
import { issueSdJwt, jwkOf, verifySdJwt } from "@kashscript/attest/sd-jwt";
import { cpdRule, PRACTICE_VCT, registerPracticeTypes } from "@kashscript/predicate/fixtures";
import { makeKeyResolver } from "@kashscript/attest/holder";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PracticeVerifier, PRACTICE_T0 } from "../src/headless";
import type { WalletCore } from "../src/core";
import type { Wallet } from "../src/index";

setDefaultTimeout(30_000);
const DAY = 86_400;
const T = PRACTICE_T0;
const iso = (t: number): string => new Date(t * 1000).toISOString();
const coreOf = (w: Wallet): WalletCore => (w as unknown as { core: WalletCore }).core;

type Times = Readonly<Record<string, unknown>>;

/** An issuer of yeses, and of activity receipts, whose times are what the offer says; a verifier; a door; and a person. */
async function world(seed: string) {
  registerPracticeTypes();
  const clock = { t: T };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const issuer = await PracticeIssuer.create({
    origin: "https://times.practice.invalid",
    name: "A practice issuer of times",
    now,
    batchSize: 1,
    extra: {
      yes: {
        vct: PREDICATE_VCT,
        issue: async ({ holder, context, signer }) =>
          issueSdJwt({
            header: { kid: signer.did },
            claims: {
              iss: signer.did,
              iat: T - DAY,
              ...(context as Times),
              vct: PREDICATE_VCT,
              cnf: { jwk: jwkOf(holder) },
              predicate: { kind: "practice-rule-followed", answer: true, rule: { id: "practice-rule-1", version: "1", hash: "ab".repeat(32) }, window: { from: iso(T - 30 * DAY), to: iso(T - DAY) } },
            },
            signer,
          }),
      },
      hours: {
        vct: PRACTICE_VCT.cpdRecord,
        issue: async ({ holder, context, signer }) => {
          const { recordId, ...times } = context as Times & { recordId: string };
          return issueSdJwt({
            header: { kid: signer.did },
            claims: { iss: signer.did, iat: T - DAY, ...times, vct: PRACTICE_VCT.cpdRecord, cnf: { jwk: jwkOf(holder) }, practice: true },
            sdProperties: { recordId, hours: 60, structured: true, completedOn: iso(T - 100 * DAY).slice(0, 10) },
            signer,
          });
        },
      },
    },
  });
  const verifier = await PracticeVerifier.create({ origin: "https://verifier.practice.invalid", name: "A practice insurer", now });
  const desk = await PracticeDesk.create({ origin: "https://body.practice.invalid", name: "A practice professional body", now });
  for (const h of [issuer, verifier, desk]) net.mount(h.origin, h.handler);
  const list = await publisher.list([{ did: issuer.did, label: issuer.name, dsts: [PREDICATE_VCT, PRACTICE_VCT.cpdRecord] }]);
  const report = await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: T });
  desk.trustLists = [report];
  await desk.publish(cpdRule({ body: desk.did, providerList: `${publisher.did}#${report.listId}` }, { dates: { published: iso(T - 10 * DAY), renewBy: iso(T + 300 * DAY), endsAt: iso(T + 700 * DAY) } }));
  const person = await createHeadlessWallet({ practice: true, seed, now, transport: net.transport, pinnedPublishers: [publisher.did] });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(issuer.origin, "on", issuer.name);
  const receive = async (config: "yes" | "hours", context: Times): Promise<string> => {
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(issuer.offer([config], context))).catch((e) => ({ status: String(e.code), slots: [] as string[] }));
    if (r.status !== "stored") throw new Error(`receive: ${r.status} ${(r as { detail?: string }).detail ?? ""}`);
    return (r as { slots: readonly string[] }).slots[0]!;
  };
  /** What attest's own reader says of the held copy now, its times judged. */
  const reads = async (slot: string): Promise<string> => {
    const e = await person.wallet.records.get(slot);
    const r = await verifySdJwt(e!.artifact.value as string, { resolveKey: makeKeyResolver(new Map(), new Map()), requireKeyBinding: false, nowSec: clock.t });
    return r.ok ? "ok" : r.reason!;
  };
  return { clock, wallet: person.wallet, issuer, verifier, desk, receive, reads };
}

const END = T + 1_000;
/** When each is asked about, and the times it has. Whole seconds and fractions, either side of the edge. */
const CASES: readonly (readonly [string, Times, readonly number[]])[] = [
  ["exp a fraction", { exp: END + 0.5 }, [END - 1, END, END + 1]],
  ["exp a whole second", { exp: END }, [END - 1, END]],
  ["nbf ahead", { exp: END, nbf: T + 500 }, [T, T + 499, T + 500]],
  ["nbf a fraction ahead", { exp: END, nbf: T + 500.5 }, [T + 500, T + 501]],
];

describe("KS-W1 step 3: a copy's times, as attest reads them", () => {
  for (const [what, times, at] of CASES) {
    test(`${what}: a request is offered the copy at the seconds attest says it is good, and at no other`, async () => {
      const w = await world(`ks-w1-ask-${what}`);
      const slot = await w.receive("yes", times);
      const seen: string[] = [];
      for (const t of at) {
        w.clock.t = t;
        const good = await w.reads(slot);
        const view = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-times")));
        expect([t - T, good, view.answerable]).toEqual([t - T, good, good === "ok"]);
        seen.push(good);
      }
      expect(new Set(seen).size).toBe(2); // the edge was crossed, so both answers were seen
    });

    test(`${what}: the checker's words say the same`, async () => {
      const w = await world(`ks-w1-check-${what}`);
      const slot = await w.receive("yes", times);
      const value = (await w.wallet.records.get(slot))!.artifact.value;
      for (const t of at) {
        w.clock.t = t;
        const good = await w.reads(slot);
        const state = (await w.wallet.check(value)).state;
        expect([t - T, state as string]).toEqual([t - T, ({ ok: "signed", CREDENTIAL_EXPIRED: "expired", CREDENTIAL_NOT_YET_VALID: "not-yet" } as Record<string, string>)[good]!]);
      }
    });

    test(`${what}: a door's checklist counts it at the same seconds`, async () => {
      const w = await world(`ks-w1-door-${what}`);
      const slot = await w.receive("hours", { recordId: "a-1", ...times });
      await w.receive("hours", { recordId: "a-2", exp: T + 365 * DAY });
      for (const t of at) {
        w.clock.t = t;
        const good = await w.reads(slot);
        const row = (await w.wallet.doors.open(await w.desk.request())).checklist.rows.find((r) => r.criterion === "cycle-hours")!;
        expect([t - T, row.state as string]).toEqual([t - T, good === "ok" ? "answered" : "missing"]); // 120 hours are asked, 60 in each
      }
    });
  }

  test("a yes said to a view opened before the end is not sent after it", async () => {
    const w = await world("ks-w1-late-yes");
    await w.receive("yes", { exp: END + 0.5 });
    const view = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-late")));
    expect(view.answerable).toBe(true);
    w.clock.t = END + 1;
    expect(await w.wallet.present.yes(view).then(() => "sent", (e) => e.code)).toBe("NOT_ANSWERABLE");
    expect(w.verifier.received.length).toBe(0);
  });

  test("the wallet keeps such a copy to the whole second its exp allows, whatever the issuer declares beside it, and exports it", async () => {
    const w = await world("ks-w1-end");
    const slot = await w.receive("yes", { exp: END + 0.5 });
    const e = (await w.wallet.records.get(slot))!;
    expect([e.manifest.expiresAtUnix, e.manifest.retentionSource]).toEqual([END, "record"]);
    expect((await w.wallet.exportAll()).records).toBe(1);
    const built = await coreOf(w.wallet).records.build(e.artifact, { relationship: null, declaredRetention: END + 90, keepUnlisted: true });
    expect(built.status === "ready" ? built.record.manifest.expiresAtUnix : built).toBe(END);
  });

  test("one the last version kept past such an end, or with none, is read with the end it has, and exports", async () => {
    const w = await world("ks-w1-old-end");
    const slot = await w.receive("yes", { exp: END + 0.5 });
    const { vault } = coreOf(w.wallet);
    const raw = (await vault.getRecord<{ manifest: object }>(slot))!;
    for (const old of [{ expiresAtUnix: null, retentionSource: "none-declared" }, { expiresAtUnix: END + 900, retentionSource: "issuer-declared" }]) {
      await vault.rewriteRecord(slot, { ...raw, manifest: { ...raw.manifest, ...old } });
      expect((await w.wallet.records.get(slot))!.manifest.expiresAtUnix).toBe(END);
      expect((await w.wallet.exportAll()).records).toBe(1);
    }
    // An end the issuer declared before it stands.
    await vault.rewriteRecord(slot, { ...raw, manifest: { ...raw.manifest, expiresAtUnix: END - 10, retentionSource: "issuer-declared" } });
    expect((await w.wallet.records.get(slot))!.manifest).toMatchObject({ expiresAtUnix: END - 10, retentionSource: "issuer-declared" });
  });

  test("a copy whose exp or nbf is no number is not taken at a handoff; one kept before is not offered, and does not check", async () => {
    const w = await world("ks-w1-no-number");
    for (const times of [{ exp: String(END) }, { exp: null }, { exp: END, nbf: "soon" }]) expect(await w.receive("yes", times).then(() => "kept", (e) => e.message)).toContain("RECORD_REFUSED");
    // As an earlier version could keep one: the vault's own write, under a slot the wallet lists.
    const slot = await w.receive("yes", { exp: END });
    const { vault } = coreOf(w.wallet);
    const raw = (await vault.getRecord<{ artifact: { value: string }; local: { boundKey: string } }>(slot))!;
    const issuerKey = (w.issuer as unknown as { key: { privateKey: Uint8Array; publicKey: Uint8Array } }).key;
    const [, body] = raw.artifact.value.split(".");
    const claims = JSON.parse(Buffer.from(body!, "base64url").toString()) as Record<string, unknown>;
    for (const times of [{ exp: String(END) }, { exp: null }, { nbf: null }]) {
      const value = await issueSdJwt({ header: { kid: w.issuer.did }, claims: { ...claims, ...times }, signer: issuerKey });
      await vault.rewriteRecord(slot, { ...raw, artifact: { kind: "sd-jwt", value } });
      expect(await w.reads(slot)).toBe("TIME_CLAIM_INVALID");
      expect((await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-none")))).answerable).toBe(false);
      expect((await w.wallet.check(value)).state).toBe("doesnt-match");
      expect((await w.wallet.records.list()).map((e) => e.slot)).toEqual([slot]); // it is still the person's, and listed
    }
  });
});
