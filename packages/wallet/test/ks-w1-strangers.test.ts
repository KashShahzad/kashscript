/**
 * KS-W1, step 1: what a stranger hands the wallet ends in a reading, a report or the wallet's own refusal, never in an
 * error of the language (KS-A1d did the same for attest's and predicate's readers). Each member of a request, an offer,
 * an issuer's documents and answers, a door's reply and a record is changed in turn for a value of another kind: one
 * JSON can hold and JavaScript cannot write as text, a number no double holds, half a character, and a deep nest.
 */

import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { signEnvelope } from "@kashscript/attest/dsse";
import { signJws } from "@kashscript/attest/sd-jwt";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { createHeadlessWallet } from "../src/headless";
import { practiceDoor } from "./ks-w1-door";
import { isWalletError } from "../src/errors";
import type { HttpResponse } from "../src/platform";
import { practiceWorld, receiveYes } from "./helpers";

setDefaultTimeout(120_000);

/** As `JSON.parse` gives them from a stranger's text. */
const deep = (n: number): string => "[".repeat(n) + "]".repeat(n);
const STRANGE: readonly (readonly [string, unknown])[] = [
  ["a value with no text", JSON.parse('{"toString":1}')],
  ["a number no double holds", JSON.parse("1e400")],
  ["null", null],
  ["half a character", "\ud83d"],
  ["a list", [JSON.parse('{"toString":1}')]],
  ["a deep nest", JSON.parse(deep(5_000))],
];

/** Every way to change one member of a value, at any depth, for a strange one. */
function* changed(value: unknown, path = "$", strange = STRANGE): Generator<readonly [string, unknown]> {
  if (typeof value !== "object" || value === null) return;
  for (const [k, v] of Object.entries(value)) {
    const put = (x: unknown): unknown => (Array.isArray(value) ? value.map((y, i) => (String(i) === k ? x : y)) : { ...value, [k]: x });
    for (const [what, s] of strange) yield [`${path}.${k}: ${what}`, put(s)];
    for (const [p, inner] of changed(v, `${path}.${k}`, strange)) yield [p, put(inner)];
  }
}

/** The error of the language a call ended in, or null: it answered, or refused in the wallet's own words. */
async function thrown(what: () => unknown): Promise<string | null> {
  try {
    await what();
    return null;
  } catch (e) {
    return isWalletError(e) ? null : `${(e as Error)?.name}: ${(e as Error)?.message}`.slice(0, 120);
  }
}
async function faults(cases: Iterable<readonly [string, unknown]>, call: (value: never) => unknown): Promise<string[]> {
  const out: string[] = [];
  for (const [what, value] of cases) {
    const e = await thrown(() => call(value as never));
    if (e !== null) out.push(`${what} → ${e}`);
  }
  return out;
}

describe("KS-W1 step 1: a stranger's value never ends a call in an error of the language", () => {
  test("a request for a yes, by its fields", async () => {
    const w = await practiceWorld("ks-w1-strange-request");
    await receiveYes(w);
    const req = await w.verifier.request(w.verifier.ask("ask:practice-strange"));
    expect(await faults(changed({ ...req, response_mode: "direct_post", client_metadata: { jwks: { keys: [{ kty: "EC" }] } } }), (v) => w.wallet.present.read(v))).toEqual([]);
    expect(await faults(changed({ ...req, response_mode: "direct_post.jwt", client_metadata: { jwks: { keys: [{ kty: "EC", crv: "P-256", x: "AA", y: "AA", alg: "ECDH-ES", use: "enc", kid: "k" }] }, encrypted_response_enc_values_supported: ["A128GCM"] } }), (v) => w.wallet.present.read(v))).toEqual([]);
    expect(await faults(changed({ client_id: req.client_id, request_uri: "https://verifier.practice.invalid/request", request_uri_method: "post" }), (v) => w.wallet.present.read(v))).toEqual([]);
  });

  test("a request object: its header and its claims", async () => {
    const w = await practiceWorld("ks-w1-strange-object");
    const claims = { ...(await w.verifier.request(w.verifier.ask("ask:practice-object"))), client_id: "x509_hash:abc" };
    const header = { typ: "oauth-authz-req+jwt", alg: "ES256", x5c: ["AAAA"] };
    const part = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString("base64url");
    // JSON.stringify writes Infinity as null, so that one is put into the text itself.
    expect(await faults(changed({ header, claims }), ({ header, claims }: { header: unknown; claims: unknown }) => w.wallet.present.read({ client_id: "x509_hash:abc", request: `${part(header)}.${part(claims)}.AAAA` }))).toEqual([]);
  });

  test("an offer, an issuer's two documents, and each of its answers", async () => {
    const w = await practiceWorld("ks-w1-strange-issuer");
    await w.wallet.proof.set(w.issuer.origin, "on");
    const offer = JSON.parse(new URL(w.issuer.offer(["practice-visit"])).searchParams.get("credential_offer")!);
    expect(await faults(changed(offer), async (v) => w.wallet.receive.accept(await w.wallet.receive.open(v)))).toEqual([]);

    const inner = w.issuer.handler;
    for (const path of ["/.well-known/openid-credential-issuer", "/.well-known/oauth-authorization-server", "/token", "/nonce", "/credential"]) {
      // What the issuer would answer there, once, honestly; then each change of it.
      let honest: HttpResponse | null = null;
      w.net.mount(w.issuer.origin, async (req) => {
        const res = await inner(req);
        if (new URL(req.url).pathname === path) honest = res;
        return res;
      });
      const first = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-visit"])));
      if (first.status === "stored") for (const s of first.slots) await w.wallet.records.remove(s);
      const body = JSON.parse(honest!.text) as Record<string, unknown>;
      const found = await faults(changed({ ...body, error: "refused" }), async (v: Record<string, unknown>) => {
        for (const status of path === "/token" ? [200, 400] : [200]) {
          w.net.mount(w.issuer.origin, async (req) => (new URL(req.url).pathname === path ? { status, text: JSON.stringify(v, (_k, x) => (x === Infinity ? "\u0000inf" : x)).replaceAll('"\\u0000inf"', "1e400") } : inner(req)));
          try {
            const got = await w.wallet.receive.accept(await w.wallet.receive.open(w.issuer.offer(["practice-visit"])));
            if (got.status === "stored") for (const s of got.slots) await w.wallet.records.remove(s);
          } catch (e) {
            if (!isWalletError(e)) throw e;
          }
        }
      });
      expect([path, found]).toEqual([path, []]);
    }
  });

  test("a record at the checker: an event, an envelope's payload, a credential", async () => {
    const w = await practiceWorld("ks-w1-strange-record");
    await receiveYes(w);
    const held = await w.wallet.records.list();
    const event = held.find((e) => e.artifact.kind === "kash-event")!.artifact.value;
    expect(await faults(changed(event), (v) => w.wallet.check(v))).toEqual([]);
    const kp = await generateKeyPair();
    const did = deriveDid(kp.publicKey);
    const claims = { iss: did, iat: 1, exp: 4_000_000_000, vct: "https://practice.invalid/vct", predicate: { kind: "k", rule: { id: "r", version: "1" } }, value: "v", credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "https://a.invalid/1" } };
    expect(await faults(changed(claims), async (v: Record<string, unknown>) => w.wallet.check(`${await signJws({ typ: "dc+sd-jwt", kid: did }, v, kp)}~`))).toEqual([]);
  });

  test("a door's request, and what a door answers", async () => {
    const d = await practiceDoor("ks-w1-strange-door");
    const req = await d.desk.request();
    expect(await faults(changed(req), (v) => d.wallet.doors.open(v))).toEqual([]);
    expect(await faults(changed(d.desk.unsignedRequest()), (v) => d.wallet.doors.open(v))).toEqual([]);

    // Its reply, and each document and answer its decision is collected by.
    for (const path of ["/door", "/.well-known/openid-credential-issuer", "/.well-known/oauth-authorization-server", "/token", "/nonce", "/credential"]) {
      let honest: HttpResponse | null = null;
      await d.send(async (req, inner) => {
        const res = await inner(req);
        if (new URL(req.url).pathname === path) honest = res;
        return res;
      });
      const found = await faults(changed({ ...(JSON.parse(honest!.text) as object), error: "refused" }, "$", STRANGE.slice(0, 1)), (v) =>
        d.send(async (req, inner) => {
          const res = await inner(req);
          return new URL(req.url).pathname === path ? { status: res.status, text: JSON.stringify(v) } : res;
        }),
      );
      expect([path, found]).toEqual([path, []]);
    }
  });

  test("nothing was judged where the runtime cannot run the door's algorithm: that is said as it is, and never as the door's fault", async () => {
    const d = await practiceDoor("ks-w1-no-algorithm");
    const req = await d.desk.request();
    const subtle = crypto.subtle as unknown as { importKey: (format: string, ...rest: unknown[]) => Promise<unknown> };
    const real = subtle.importKey;
    subtle.importKey = (format, ...rest) => (format === "raw" && JSON.stringify(rest[1]).includes("Ed25519") ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : real.call(subtle, format, ...rest));
    try {
      const e = (await d.wallet.doors.open(req).then(() => null, (e) => e)) as { code?: string; message: string } | null;
      expect(e).not.toBeNull();
      expect(e!.code).not.toBe("DOOR_REFUSED");
    } finally {
      subtle.importKey = real;
    }
    expect((await d.wallet.doors.open(req)).checklist).toBeDefined();
  });

  test("a place's line to sign, and the receipt it hands over at the end", async () => {
    const w = await practiceWorld("ks-w1-strange-session");
    await w.wallet.proof.set(w.cafe.origin, "on");
    const j = await w.wallet.sessions.join(w.cafe.origin);
    if (j.status !== "joined") throw new Error(j.status);
    const open = await w.cafe.open(j.personDid);
    expect(await faults(changed(open), (v) => w.wallet.sessions.cosign(w.cafe.origin, v))).toEqual([]);
    expect(await faults(STRANGE, (v) => w.wallet.sessions.cosign(w.cafe.origin, v))).toEqual([]);
    for (const line of [open, await w.cafe.close(j.personDid, { amount: "300.00", currency: "PKR" }, 1)]) {
      const r = await w.wallet.sessions.cosign(w.cafe.origin, line);
      if (r.status !== "signed") throw new Error(r.status);
      w.cafe.accept(j.personDid, r.line);
    }
    const receipt = w.cafe.receipt(j.personDid);
    expect(await faults(changed(receipt), (v) => w.wallet.sessions.keep(w.cafe.origin, v))).toEqual([]);
    expect(await faults(STRANGE, (v) => w.wallet.sessions.keep(w.cafe.origin, v))).toEqual([]);
  });

  test("a list to carry, of issuers or of what they took back", async () => {
    const w = await practiceWorld("ks-w1-strange-list");
    const trust = await w.publisher.list([]);
    const status = await w.issuer.statusList();
    for (const [call, list] of [[(v: never) => w.wallet.trust.add(v), trust], [(v: never) => w.wallet.status.carry(v), status]] as const) {
      expect(await faults(changed(list), call)).toEqual([]);
      expect(await faults(STRANGE, call)).toEqual([]);
    }
    // Signed by its own issuer, and still no list: a time no date can hold, and a list spelled another way (23, 29).
    const honest = JSON.parse(Buffer.from(status.payload, "base64").toString()) as Record<string, unknown>;
    const signer = { ...(w.issuer as unknown as { key: { privateKey: Uint8Array; publicKey: Uint8Array } }).key, did: w.issuer.did, keyid: w.issuer.did } as never;
    const kept = async (): Promise<number> => (await w.wallet.exportAll()).report.statusLists.length;
    const before = await kept();
    for (const change of [{ issuedAtUnix: 1e300 }, { encodedList: `${String(honest.encodedList)}=` }]) {
      const report = await w.wallet.status.carry(await signEnvelope({ ...honest, ...change }, status.payloadType, signer, { canonical: true }));
      expect([report.ok, await kept()]).toEqual([false, before]);
    }
  });

  test("what a person's helpers and a new phone hand each other", async () => {
    const w = await practiceWorld("ks-w1-strange-helpers");
    await w.wallet.proof.set(w.cafe.origin, "on");
    if ((await w.wallet.sessions.join(w.cafe.origin)).status !== "joined") throw new Error("join");
    const of = async (tag: string) => (await createHeadlessWallet({ practice: true, seed: `ks-w1-strange-helpers/${tag}`, now: w.now, transport: null })).wallet;
    const helpers = await Promise.all(["a", "b", "c"].map(of));
    const invite = await w.wallet.recovery.invite();
    const other = await of("other");
    expect(await faults([...changed(invite), ...STRANGE], (v) => other.recovery.becomeHelper(v, "someone I help"))).toEqual([]);
    const enrolments = await Promise.all(helpers.map((h) => h.recovery.becomeHelper(invite, "someone I help")));
    const chosen = enrolments.map((enrolment, i) => ({ label: `helper ${i}`, enrolment }));
    expect(await faults([...changed(enrolments[0], "$", STRANGE.slice(0, 4)), ...STRANGE], (v) => w.wallet.recovery.chooseHelpers([{ label: "helper 0", enrolment: v }, chosen[1]!, chosen[2]!], 2))).toEqual([]);
    await w.wallet.recovery.chooseHelpers(chosen, 2);
    const saved = (await w.wallet.exportAll()).text;

    const phone = await of("phone");
    const { request } = await phone.recovery.startOnNewPhone(saved);
    // The third helper is the one asked with each: a yes to one whose change nobody signed enrols that phone again.
    expect(await faults([...changed(request), ...STRANGE], async (v) => helpers[2]!.recovery.approve(await helpers[2]!.recovery.answer(v)))).toEqual([]);
    // Its circle is what a helper's phone files the new keys under: one that is no text is no request.
    for (const circle of [null, 7, [request.circle]]) expect(await helpers[0]!.recovery.answer({ ...request, circle } as never).then(() => "answered", (e) => e.code)).toBe("REQUEST_INVALID");
    const answers = await Promise.all(helpers.slice(0, 2).map(async (h, i) => ({ label: `helper ${i}`, approval: await h.recovery.approve(await h.recovery.answer(request)) })));
    expect(await faults([...changed(answers[0]!.approval), ...STRANGE], (v) => phone.recovery.finish([{ label: "helper 0", approval: v }]))).toEqual([]); // one alone is short of two
    expect((await phone.recovery.finish(answers)).status).toBeDefined();
  });

  test("a place that asks for a thank-you back, and a desk that hands a decision over later", async () => {
    const w = await practiceWorld("ks-w1-strange-later");
    expect(await faults(changed({ client_id: w.cafe.issuer.did, nonce: "n" }), (v) => w.wallet.thankYous.redeem("a-slot", v))).toEqual([]);

    const d = await practiceDoor("ks-w1-strange-deferred");
    const found: string[] = [];
    for (const [what, strange] of [...changed({ credentials: [{ credential: "a~b~" }], error: "issuance_pending", interval: 5 }), ...STRANGE] as [string, unknown][])
      for (const status of [200, 400]) {
        await d.send(async (req, inner) => (new URL(req.url).pathname === "/credential" ? { status: 202, text: JSON.stringify({ transaction_id: "a-transaction", interval: 1 }) } : inner(req)));
        d.wire.on = async () => ({ status, text: JSON.stringify(strange) });
        d.clock.t += 1;
        const e = await thrown(() => d.wallet.receive.resume());
        if (e !== null) found.push(`${what}, ${status} → ${e}`);
        d.wire.on = null;
      }
    expect(found).toEqual([]);
  });

  test("a file to bring in", async () => {
    const w = await practiceWorld("ks-w1-strange-file");
    await receiveYes(w);
    await w.wallet.present.yes(await w.wallet.present.open(await w.verifier.request(w.verifier.ask("ask:practice-file"))));
    for (const e of (await w.wallet.records.list()).slice(3)) await w.wallet.records.remove(e.slot);
    const file = JSON.parse((await w.wallet.exportAll({ passphrase: "a practice passphrase" })).text) as object;
    const to = (await practiceWorld("ks-w1-strange-file-to")).wallet;
    expect(await faults(changed(file), (v) => to.importAll(JSON.stringify(v, (_k, x) => (x === Infinity ? "\u0000inf" : x)).replaceAll('"\\u0000inf"', "1e400")))).toEqual([]);
  });
});
