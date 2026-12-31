/**
 * KS-W1, step 1: what the wallet does with each thing attest's and predicate's readers refuse since KS-A1b: at the
 * handoff, for a record it held already, in its export, at a door, and in a request object it reads itself. Nothing a
 * person holds becomes unreadable, and one record a reader refuses today never keeps the others from leaving.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { signEnvelope, type DsseEnvelope } from "@kashscript/attest/dsse";
import { askRequest, PREDICATE_VCT } from "@kashscript/attest/exchange";
import { STATUS_LIST_MAX_BYTES, verifyHolderExport, type HeldArtifact } from "@kashscript/attest/holder";
import { jwkOf } from "@kashscript/attest/sd-jwt";
import { deriveDid, generateKeyPair, parseDid, signEvent } from "@kashscript/identity-core";
import { validateRule } from "@kashscript/predicate";
import { cpdRule } from "@kashscript/predicate/fixtures";
import type { WalletCore } from "../src/core";
import type { Wallet } from "../src/index";
import { MAX_SIGNED_PAYLOAD_BYTES } from "../src/sign";
import { practiceWorld, receiveYes, type World } from "./helpers";
import { OWN_WORD, practiceDoor } from "./ks-w1-door";
import { makeTestVerifier } from "./x509-builder";

setDefaultTimeout(120_000);
const DAY = 86_400;
const coreOf = (w: Wallet): WalletCore => (w as unknown as { core: WalletCore }).core;
const b64u = (v: string | Uint8Array): string => Buffer.from(v as never).toString("base64url");

const keyOf = (w: World) => (w.issuer as unknown as { key: { privateKey: Uint8Array; publicKey: Uint8Array } }).key;

/** A signed token whose payload is exactly this text, whatever it says twice or how deep it goes. */
async function tokenOf(w: World, payload: string, disclosures: readonly string[] = [], header: object = { typ: "dc+sd-jwt", alg: "EdDSA", kid: w.issuer.did }): Promise<string> {
  // signJws writes the JSON itself, so a text no JSON.stringify writes is signed over its own bytes here.
  const { signBytes } = await import("@kashscript/attest/signing");
  const input = `${b64u(JSON.stringify(header))}.${b64u(payload)}`;
  const sig = (await signBytes({ ...keyOf(w), did: w.issuer.did } as never, new TextEncoder().encode(input), "raw")) as Uint8Array;
  return `${input}.${b64u(sig)}~${disclosures.map((d) => `${d}~`).join("")}`;
}

/** Each a token attest refuses today, but for the first two, by what KS-A1b's to KS-A1e's lists call it, with the claims every one of them has. */
const REFUSED: readonly (readonly [string, (base: string, w: World) => Promise<string>])[] = [
  ["none: one no reader refuses", async (b, w) => tokenOf(w, `{${b}}`)],
  ["2: nbf ahead of the clock", async (b, w) => tokenOf(w, `{${b},"nbf":${w.clock.t + 500}}`)],
  ["3: an nbf that is a text", async (b, w) => tokenOf(w, `{${b},"nbf":"soon"}`)],
  ["4: exp disclosed", async (b, w) => {
    const d = b64u(JSON.stringify(["a-salt-of-sixteen", "exp", w.clock.t + DAY]));
    const digest = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(d))));
    return tokenOf(w, `{${b.replace(/"exp":\d+,/, "")},"_sd":["${digest}"],"_sd_alg":"sha-256"}`, [d]);
  }],
  ["4: vct disclosed", async (b, w) => {
    const d = b64u(JSON.stringify(["a-salt-of-sixteen", "vct", PREDICATE_VCT]));
    const digest = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(d))));
    return tokenOf(w, `{${b.replace(/"vct":"[^"]*",/, "")},"_sd":["${digest}"],"_sd_alg":"sha-256"}`, [d]);
  }],
  ["5: a member named twice", async (b, w) => tokenOf(w, `{${b},"iat":1}`)],
  ["18: nested past the bound", async (b, w) => tokenOf(w, `{${b},"deep":${"[".repeat(100)}${"]".repeat(100)}}`)],
  ["19: an alg that is no text", async (b, w) => tokenOf(w, `{${b}}`, [], { typ: "dc+sd-jwt", alg: { toString: 1 }, kid: w.issuer.did })],
  ["29: a signature spelled another way", async (b, w) => (await tokenOf(w, `{${b}}`)).replace(/~$/, "=~")],
];
const baseOf = (w: World, holder: Uint8Array): string =>
  `"iss":"${w.issuer.did}","iat":${w.clock.t - DAY},"exp":${w.clock.t + 300 * DAY},"vct":"${PREDICATE_VCT}","cnf":{"jwk":${JSON.stringify(jwkOf({ type: "Ed25519", publicKey: holder } as never))}},"predicate":{"kind":"practice-rule-followed","answer":true,"rule":{"id":"practice-rule-1","version":"1","hash":"${"ab".repeat(32)}"},"window":{"from":"2026-01-01T00:00:00Z","to":"2026-02-01T00:00:00Z"}}`;

/** A record as an earlier version, whose reader took it, wrote it: the manifest of an honest one, over these bytes. */
async function heldBefore(w: World, artifact: HeldArtifact): Promise<string> {
  const { vault, records } = coreOf(w.wallet);
  const like = (await records.list()).find((e) => e.artifact.kind === artifact.kind) ?? (await records.list())[0]!;
  const { sha256Hex } = await import("@kashscript/attest/chain");
  const slot = await vault.newSlot();
  const id = await sha256Hex(new TextEncoder().encode(typeof artifact.value === "string" ? artifact.value : JSON.stringify(artifact.value)));
  await vault.putRecord(slot, { manifest: { ...like.manifest, recordId: id }, artifact, local: { counterparty: w.issuer.origin, boundKey: null, copyGroup: null, assignedVerifier: null } });
  return slot;
}

async function holdNow(w: World, value: string): Promise<string> {
  const { records } = coreOf(w.wallet);
  const built = await records.build({ kind: "sd-jwt", value }, { relationship: null, declaredRetention: null, keepUnlisted: true });
  if (built.status !== "ready") throw new Error(built.status);
  return records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
}

/** The record id a practice provider's hours say they are of. */
async function hoursOf(token: string): Promise<unknown> {
  for (const d of token.split("~").slice(1)) {
    if (d === "") continue;
    const [, name, value] = JSON.parse(Buffer.from(d, "base64url").toString()) as [string, string, unknown];
    if (name === "recordId") return value;
  }
  return null;
}

const passes = async (text: string, w: World) => {
  const r = await verifyHolderExport(JSON.parse(text), { pinnedPublishers: [w.publisher.did], rawText: text, nowSec: w.clock.t });
  return [r.ok, r.canonical, r.reasons];
};

describe("KS-W1 step 1: a token attest refuses today", () => {
  for (const [what, make] of REFUSED) {
    test(`${what}: at the handoff as attest reads it, and nothing kept where it is refused; one held before still lists and shows, and the export is made without it and says so`, async () => {
      const w = await practiceWorld(`ks-w1-refused-${what}`);
      await receiveYes(w);
      const before = await w.wallet.records.list();
      const inner = w.issuer.handler;
      w.net.mount(w.issuer.origin, async (req) => {
        if (new URL(req.url).pathname !== "/credential") return inner(req);
        const proof = (JSON.parse(req.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!;
        const kid = JSON.parse(Buffer.from(proof.split(".")[0]!, "base64url").toString()).kid as string;
        return { status: 200, text: JSON.stringify({ credentials: [{ credential: await make(baseOf(w, parseDid(kid)), w) }] }) };
      });
      const got = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"]))).then((r) => r.status, (e) => `${e.code} ${e.detail}`);
      // Attest takes a token whose beginning has not come as held: it is a record all the same, and answers later.
      const good = what.startsWith("none") || what.startsWith("2:");
      expect([got.split(" ")[0]!, (await w.wallet.records.list()).length]).toEqual(good ? ["stored", before.length + 1] : ["RECORD_REFUSED", before.length]);
      for (const e of (await w.wallet.records.list())) if (!before.some((b) => b.slot === e.slot)) await w.wallet.records.remove(e.slot);

      const token = await make(baseOf(w, (await generateKeyPair()).publicKey), w);
      const slot = good ? await holdNow(w, token) : await heldBefore(w, { kind: "sd-jwt", value: token });
      expect((await w.wallet.records.list()).length).toBe(before.length + 1);
      expect((await w.wallet.records.get(slot))!.artifact.value).toBe(token); // the person still has its bytes
      const said = await w.wallet.check(token).then((c) => c.state as string, (e) => e.code as string);
      expect(["not-yet", "doesnt-match", "REQUEST_INVALID", ...(what.startsWith("none") ? ["practice", "signed"] : [])]).toContain(said);
      // It answers nothing, and stops nothing: a request is still answered from the others.
      const view = await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-beside")));
      expect(view.answerable).toBe(true);
      expect(JSON.stringify(view)).not.toContain(slot);

      const file = await w.wallet.exportAll();
      const kept = good ? 1 : 0;
      expect(file.records).toBe(before.length + kept);
      expect(file.leftOut.map((l) => [l.kind, l.id, l.reasons.length > 0])).toEqual(kept === 1 ? [] : [["record", slot, true]]);
      expect(await passes(file.text, w)).toEqual([true, true, []]);
      expect(await w.wallet.records.get(slot)).not.toBeNull();
    });
  }
});

describe("KS-W1 step 1: what names every object has", () => {
  test("a copy whose holder's key stands only inside a member named __proto__ is bound to no key, and is not kept (7)", async () => {
    const w = await practiceWorld("ks-w1-proto");
    await w.wallet.proof.set(w.issuer.origin, "on");
    const inner = w.issuer.handler;
    const answer = (change: (payload: string) => string) =>
      w.net.mount(w.issuer.origin, async (req) => {
        if (new URL(req.url).pathname !== "/credential") return inner(req);
        const kid = JSON.parse(Buffer.from((JSON.parse(req.body!) as { proofs: { jwt: string[] } }).proofs.jwt[0]!.split(".")[0]!, "base64url").toString()).kid as string;
        return { status: 200, text: JSON.stringify({ credentials: [{ credential: await tokenOf(w, change(`{${baseOf(w, parseDid(kid))}}`)) }] }) };
      });
    const got = async () => w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-yes"]))).then((r) => r.status as string, (e) => e.code as string);
    answer((p) => p.replace(/"cnf":(\{"jwk":\{[^}]*\}\})/, '"__proto__":{"cnf":$1}'));
    expect([await got(), (await w.wallet.records.list()).length]).toEqual(["RECORD_REFUSED", 0]);
    answer((p) => p);
    expect(await got()).toBe("stored");
  });

  test("a scan token under a prefix every object has, or spelled another way, is nothing the checker knows (26, 29)", async () => {
    const w = await practiceWorld("ks-w1-scan");
    const part = b64u("{}");
    for (const token of [`toString.${part}.${part}.AAAA`, `constructor.${part}.${part}.AAAA`, `IPOE1.${b64u("null")}.${part}.AAAA`, `IPOE1.${part}=.${part}.AAAA`, `IPOE1.${part}.${part}.AAA=`])
      expect([token, await w.wallet.check(token).then((c) => c.state as string, (e) => e.code as string)]).toEqual([token, "REQUEST_INVALID"]);
    expect((await w.wallet.check(`IPOE1.${part}.${part}.AAAA`)).state).toBe("doesnt-match");
  });
});

describe("KS-W1 step 1: an export is never stopped by one thing in it", () => {
  /** An event an issuer signs with whatever body it likes. */
  async function eventOf(w: World, body: object): Promise<HeldArtifact> {
    const e = (await w.wallet.records.list()).find((r) => r.artifact.kind === "kash-event")!.artifact.value as { header: object; body: object };
    const merged = { ...e.body, ...body };
    return { kind: "kash-event", value: { header: e.header, body: merged, signature: await signEvent(e.header as never, merged as never, keyOf(w).privateKey, { kid: w.issuer.did }) } };
  }

  test("a record with a member an export may only have inside its encrypted backup is left out, and the rest go", async () => {
    const w = await practiceWorld("ks-w1-seeded");
    await receiveYes(w);
    const n = (await w.wallet.records.list()).length;
    const slot = await heldBefore(w, await eventOf(w, { seed: "a word an issuer chose, and no key" }));
    const { vault } = coreOf(w.wallet);
    const raw = (await vault.getRecord<{ manifest: { recordId: string }; artifact: HeldArtifact }>(slot))!;
    const { recordIdOf } = await import("@kashscript/attest/holder");
    await vault.putRecord(slot, { ...raw, manifest: { ...raw.manifest, recordId: await recordIdOf(raw.artifact) } });
    const file = await w.wallet.exportAll();
    expect([file.records, file.leftOut.map((l) => [l.kind, l.id])]).toEqual([n, [["record", slot]]]);
    expect(await passes(file.text, w)).toEqual([true, true, []]);
  });

  test("a record nested past what any reader walks, and a list whose signature does not hold, are left out by name", async () => {
    const w = await practiceWorld("ks-w1-deep");
    await receiveYes(w);
    const n = (await w.wallet.records.list()).length;
    const slot = await heldBefore(w, await eventOf(w, { deep: JSON.parse("[".repeat(3_000) + "]".repeat(3_000)) }).catch(async () => ({ kind: "kash-event", value: { header: { typ: "x", v: 1 }, body: { deep: JSON.parse("[".repeat(3_000) + "]".repeat(3_000)) }, signature: { alg: "Ed25519", value: "AA" } } }) as HeldArtifact));
    const { vault } = coreOf(w.wallet);
    const status = await w.issuer.statusList();
    await vault.put(`w.s.${await vault.newSlot()}`, { ...status, signatures: status.signatures.map((s) => ({ ...s, sig: "AAAA" })) });
    const [list] = await vault.all<DsseEnvelope>("w.t.");
    await vault.put(`w.t.${await vault.newSlot()}`, { ...list!.value, signatures: list!.value.signatures.map((s) => ({ ...s, sig: "AAAA" })) });
    const file = await w.wallet.exportAll();
    expect(file.records).toBe(n);
    expect(file.leftOut.map((l) => l.kind).sort()).toEqual(["record", "status-list", "trust-list"]);
    expect(file.leftOut.find((l) => l.kind === "record")!.id).toBe(slot);
    expect([file.report.trustLists.length, file.report.statusLists.length]).toEqual([1, 0]);
    expect(await passes(file.text, w)).toEqual([true, true, []]);
  });

  test("status lists that come to more together than one file may carry: those past it are left out and the file is made (35)", async () => {
    const w = await practiceWorld("ks-w1-many-lists");
    await receiveYes(w);
    const { vault } = coreOf(w.wallet);
    const kp = await generateKeyPair();
    const did = deriveDid(kp.publicKey);
    const honest = JSON.parse(Buffer.from((await w.issuer.statusList()).payload, "base64").toString()) as object;
    const encodedList = `u${b64u(gzipSync(new Uint8Array(STATUS_LIST_MAX_BYTES)))}`;
    for (let i = 0; i < 66; i++) {
      const id = `https://lists.practice.invalid/${i}`;
      const payload = { ...honest, id, issuer: did, encodedList };
      await vault.put(`w.s.${await vault.newSlot()}`, await signEnvelope(payload, (await w.issuer.statusList()).payloadType, { ...kp, did, keyid: did } as never, { canonical: true }));
    }
    const file = await w.wallet.exportAll();
    expect([file.report.ok, file.report.statusLists.length]).toEqual([true, 64]);
    expect(file.leftOut.map((l) => [l.kind, l.id.startsWith("https://lists.practice.invalid/")])).toEqual([["status-list", true], ["status-list", true]]);
  });

  test("a wallet with nothing any reader refuses leaves nothing out", async () => {
    const w = await practiceWorld("ks-w1-nothing-out");
    await receiveYes(w);
    expect((await w.wallet.exportAll({ passphrase: "a practice passphrase" })).leftOut).toEqual([]);
  });
});

describe("KS-W1 step 1: at a door", () => {
  test("two receipts of one record are one on the checklist, whatever each says (32)", async () => {
    const d = await practiceDoor("ks-w1-one-record");
    const ready = async (): Promise<boolean> => (await d.wallet.doors.open(await d.desk.request(), OWN_WORD)).checklist.ready;
    expect(await ready()).toBe(true); // 70 hours of one record and 60 of another
    for (const e of await d.wallet.records.list()) if (e.artifact.kind === "sd-jwt" && (await hoursOf(e.artifact.value as string)) === "b") await d.wallet.records.remove(e.slot);
    expect(await ready()).toBe(false);
    const again = { recordId: "a", hours: 60, structured: true, completedOn: "2026-06-20" };
    expect((await d.wallet.receive.accept(await d.wallet.receive.open(d.provider.offer(["hours"], again)))).status).toBe("stored");
    expect(await ready()).toBe(false); // the same record again, which says 60
  });

  test("a rule that could count one record's copies as several is refused when the door is opened (31)", async () => {
    const d = await practiceDoor("ks-w1-counts-copies");
    const req = (await d.desk.unsignedRequest()) as unknown as Record<string, unknown>;
    const rule = cpdRule({ body: d.desk.did, providerList: `${d.publisher.did}#a` });
    const [first, ...rest] = rule.criteria as unknown as { answer: { query: { id: string; claims: { path: string[] }[] }[] } }[];
    const q = first!.answer.query[0]!;
    const blind = { ...q, claims: q.claims.filter((c) => !c.path.includes("recordId")) };
    const body = { ...rule, criteria: [{ ...first!, answer: { ...first!.answer, query: [blind, { ...blind, id: "cycle-hours-2" }] } }, ...rest] };
    expect(validateRule(body as never).ok).toBe(false);
    const key = (d.desk as unknown as { key: { privateKey: Uint8Array; publicKey: Uint8Array } }).key;
    const field = Object.keys(req).find((k) => typeof req[k] === "object" && req[k] !== null && "payload" in (req[k] as object))!;
    const signed = await signEnvelope(body, (req[field] as DsseEnvelope).payloadType, { ...key, did: d.desk.did, keyid: d.desk.did } as never, { canonical: true });
    expect(await d.wallet.doors.open({ ...req, [field]: signed } as never).then(() => "opened", (e) => e.code)).toBe("DOOR_REFUSED");
  });

  test("an honest door's request still opens, its row is answered and its yes is sent", async () => {
    const d = await practiceDoor("ks-w1-honest-door");
    const sent = await d.send();
    expect(sent.status).toBe("sent");
    expect((await d.wallet.doors.open(await d.desk.request(), OWN_WORD)).checklist.ready).toBe(true);
  });
});

describe("KS-W1 step 1: a signed request the wallet reads itself is read in the one spelling (29)", () => {
  test("its header, its claims or its signature spelled any other way is no request object", async () => {
    const w = await practiceWorld("ks-w1-spelling");
    await receiveYes(w);
    const v = await makeTestVerifier(["verifier.practice.invalid"]);
    const clientId = `x509_hash:${v.hash}`;
    const ask = w.verifier.ask("ask:practice-spelling");
    const claims = await askRequest({ ...ask, who: { ...ask.who, id: clientId } }, { nonce: "a-signed-ask-nonce-0123456789", responseUri: "https://verifier.practice.invalid/response" });
    const request = await v.sign({}, { ...claims });
    const honest = await w.wallet.present.read({ client_id: clientId, request });
    expect(honest.kind).toBe("ask");
    const [h, p, s] = request.split(".") as [string, string, string];
    /** The last character changed in the bits no byte has. */
    const stray = (part: string): string => {
      const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      for (const c of abc) {
        const other = part.slice(0, -1) + c;
        if (other !== part && Buffer.from(other, "base64url").equals(Buffer.from(part, "base64url"))) return other;
      }
      return part;
    };
    const spelled = { "a padded signature": `${h}.${p}.${s}=`, "stray bits in the signature": `${h}.${p}.${stray(s)}`, "a space in the signature": `${h}.${p}.${s.slice(0, 4)} ${s.slice(4)}`, "a padded header": `${h}=.${p}.${s}`, "padded claims": `${h}.${p}=.${s}` };
    for (const [what, other] of Object.entries(spelled)) {
      expect([what, other !== request]).toEqual([what, true]);
      expect([what, (await w.wallet.present.read({ client_id: clientId, request: other })).kind]).toEqual([what, "untrusted"]);
    }
  });
});

describe("KS-W1 step 1: half a character at the end of a text is encoded as every runtime encodes it", () => {
  test("the wallet's encoder makes the text whole first, and gives the bytes every other text has", async () => {
    const { utf8 } = await import("../src/crypto/bytes");
    const inner = TextEncoder.prototype.encode;
    const given: string[] = [];
    TextEncoder.prototype.encode = function (s?: string) {
      given.push(s ?? "");
      return inner.call(this, s);
    };
    try {
      expect([...utf8("a\ud83d")]).toEqual([0x61, 0xef, 0xbf, 0xbd]);
      expect([...utf8("a\ud83d\ude00")]).toEqual([0x61, 0xf0, 0x9f, 0x98, 0x80]);
      expect([...utf8("")]).toEqual([]);
    } finally {
      TextEncoder.prototype.encode = inner;
    }
    expect(given.some((s) => s.endsWith("\ud83d"))).toBe(false);
  });

  test("every text the wallet encodes goes through that one encoder", async () => {
    const { Glob } = await import("bun");
    const { join } = await import("node:path");
    const own: string[] = [];
    const src = join(import.meta.dir, "..", "src");
    for await (const f of new Glob("**/*.{ts,tsx}").scan(src)) {
      if (/new TextEncoder\(/.test(await Bun.file(join(src, f)).text())) own.push(f.replaceAll("\\", "/"));
    }
    // That encoder is identity-core's since KS-B2 (step 9), and `crypto/bytes.ts` hands it on: no file here makes one.
    expect(own).toEqual([]);
    expect(MAX_SIGNED_PAYLOAD_BYTES).toBe(256 * 1024);
  });
});
