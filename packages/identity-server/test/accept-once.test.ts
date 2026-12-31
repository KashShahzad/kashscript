/**
 * KS-B2 — one key signs one record once, whatever its name is written like; and what is handed back was signed while
 * the request was open.
 *
 * `acceptCountersignRequest` compared its key's name as written, so a key that had signed as `did:kash:X` signed the
 * same record again as `did:kash:X#X`, or as the `did:key` of the same key. And it read the clock once, before a key
 * service that may take its time, so an acceptance could be handed back after its request had closed.
 */

import { afterEach, describe, expect, it, setSystemTime } from "bun:test";
import { deriveDid, generateKeyPair, toDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { pae, signEnvelope, verifyCountersignBundle, type DsseEnvelope, type SignedCountersignRequest } from "@kashscript/attest";
import {
  acceptCountersignRequest,
  assembleCountersignBundle,
  createCountersignRequest,
  type CountersignSigningKey,
} from "../src/countersign";

const T = 1_800_000_000;
const TTL = 600;

type Party = KashKeyPair & { readonly did: string };
async function party(): Promise<Party> {
  const kp = await generateKeyPair();
  return { ...kp, did: deriveDid(kp.publicKey) };
}

/** Every way this ecosystem's readers take one key's name. */
function spellings(did: string): string[] {
  const body = did.slice("did:kash:".length);
  const key = toDidKey(did);
  return [did, `${did}#${body}`, `${did}#key-1`, `${did}#`, key, `${key}#${key.slice("did:key:".length)}`];
}

async function recordBy(host: Party): Promise<DsseEnvelope> {
  return signEnvelope({ order: "SAMPLE-77", delivered: true }, "application/vnd.example.delivery+json", { keyid: host.did, publicKey: host.publicKey, privateKey: host.privateKey }, { canonical: true });
}

async function rawSignature(by: Party, message: Uint8Array): Promise<Uint8Array> {
  const prefix = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20);
  const key = await crypto.subtle.importKey("pkcs8", new Uint8Array([...prefix, ...by.privateKey]), { name: "Ed25519" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, message as unknown as BufferSource));
}

/** The same record, already signed by one more key under the name given. */
async function alsoSignedBy(record: DsseEnvelope, by: Party, keyid: unknown): Promise<DsseEnvelope> {
  const sig = await rawSignature(by, pae(record.payloadType, new Uint8Array(Buffer.from(record.payload, "base64"))));
  return { ...record, signatures: [...record.signatures, { keyid, sig: Buffer.from(sig).toString("base64") } as never] };
}

async function ask(host: Party, subject: DsseEnvelope): Promise<SignedCountersignRequest> {
  return (await createCountersignRequest({ subject, requesterDid: host.did, requesterPrivateKey: host.privateKey, statement: "Confirm.", ttlSeconds: TTL, nowSec: T })).request;
}

/** A key service that counts what it is asked, and may let the clock run while it signs. */
function service(by: Party, named: string, meanwhile: (nth: number) => void = () => undefined): { readonly key: CountersignSigningKey; asked: number } {
  const s = {
    asked: 0,
    key: {
      did: named,
      publicKey: by.publicKey,
      custody: "subject-generated" as const,
      sign: async (bytes: Uint8Array) => {
        s.asked += 1;
        const sig = await rawSignature(by, bytes);
        meanwhile(s.asked);
        return sig;
      },
    },
  };
  return s;
}

const at = (sec: number): void => {
  setSystemTime(new Date(sec * 1000));
};

afterEach(() => {
  setSystemTime();
});

describe("one key signs one record once", () => {
  it("whatever name it signed under before, and whatever name it is handed in under: it is not asked again", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    const seen: Record<string, unknown> = {};
    for (const before of spellings(guest.did)) {
      const subject = await alsoSignedBy(alone, guest, before);
      for (const now of spellings(guest.did)) {
        const s = service(guest, now);
        const r = await acceptCountersignRequest({ request, subject, signingKey: s.key, nowSec: T + 60 });
        if (r.ok || r.reason !== "ALREADY_COUNTERSIGNED" || s.asked !== 0) seen[`${before} then ${now}`] = [r.ok ? "signed again" : r.reason, s.asked];
      }
    }
    expect(seen).toEqual({});
  });

  it("the host's own key accepts nothing on its own record, under either name", async () => {
    const host = await party();
    const subject = await recordBy(host);
    const request = await ask(host, subject);
    for (const now of spellings(host.did)) {
      const s = service(host, now);
      const r = await acceptCountersignRequest({ request, subject, signingKey: s.key, nowSec: T + 60 });
      expect([now, r.ok ? "signed" : r.reason, s.asked]).toEqual([now, "ALREADY_COUNTERSIGNED", 0]);
    }
  });

  it("a key handed in under another key's name is known by what it is", async () => {
    const [host, guest, other] = await Promise.all([party(), party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    const subject = await alsoSignedBy(alone, guest, guest.did);
    for (const now of [other.did, "did:web:guest.example#key-1", "a label"]) {
      const s = service(guest, now);
      const r = await acceptCountersignRequest({ request, subject, signingKey: s.key, nowSec: T + 60 });
      expect([now, r.ok ? "signed again" : r.reason, s.asked]).toEqual([now, "ALREADY_COUNTERSIGNED", 0]);
    }
  });

  it("a name that stands on the record is not put on it twice, however it is written and whichever key is handed in under it", async () => {
    const [host, guest, other] = await Promise.all([party(), party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    const subject = await alsoSignedBy(alone, other, other.did);
    for (const now of spellings(other.did)) {
      const s = service(guest, now);
      const r = await acceptCountersignRequest({ request, subject, signingKey: s.key, nowSec: T + 60 });
      expect([now, r.ok ? "signed under a name that stands there" : r.reason, s.asked]).toEqual([now, "ALREADY_COUNTERSIGNED", 0]);
    }
  });

  it("signed before under a name that names no key: its signature says so, and nothing is handed back", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    for (const before of ["did:web:guest.example#key-1", "guest", "", undefined, 7]) {
      const subject = await alsoSignedBy(alone, guest, before);
      const r = await acceptCountersignRequest({ request, subject, signingKey: service(guest, guest.did).key, nowSec: T + 60 });
      expect([before, r]).toEqual([before, { ok: false, reason: "ALREADY_COUNTERSIGNED" }]);
    }
  });

  it("another key signs as before, and whatever else stands among the signatures stops nobody", async () => {
    const [host, guest, third] = await Promise.all([party(), party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    const junk = [null, 7, "x", [], {}, { keyid: third.did }, { keyid: null, sig: "%%%" }, { keyid: guest.did.slice(0, -1), sig: "AAAA" }];
    const subject = { ...alone, signatures: [...junk, ...alone.signatures] } as unknown as DsseEnvelope;
    const r = await acceptCountersignRequest({ request, subject, signingKey: service(guest, guest.did).key, nowSec: T + 60 });
    if (!r.ok) throw new Error(r.reason);
    expect(r.envelope.signatures).toHaveLength(junk.length + 2);
    expect(r.envelope.signatures.at(-1)?.keyid).toBe(guest.did);
    expect([r.acceptance.body.countersignerDid, r.acceptance.body.signedAtUnix, r.countersignerDid]).toEqual([guest.did, T + 60, guest.did]);
    const plain = await acceptCountersignRequest({ request, subject: alone, signingKey: service(guest, guest.did).key, nowSec: T + 60 });
    if (!plain.ok) throw new Error(plain.reason);
    const report = await verifyCountersignBundle(assembleCountersignBundle({ subject: plain.envelope, request, acceptances: [plain.acceptance] }));
    expect([report.ok, report.twoSignatureProof]).toEqual([true, true]);
  });

  it("a subject with no list of signatures is a subject that does not read, as it is where a request is made", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    for (const signatures of [undefined, null, {}, "x"]) {
      const { code } = await acceptCountersignRequest({ request, subject: { ...alone, signatures } as never, signingKey: service(guest, guest.did).key, nowSec: T + 60 }).then(
        () => ({ code: "answered" }),
        (e: { code?: string; name?: string }) => ({ code: e.code ?? e.name ?? "?" }),
      );
      const asked = await createCountersignRequest({ subject: { ...alone, signatures } as never, requesterDid: host.did, requesterPrivateKey: host.privateKey, statement: "Confirm." }).then(
        () => "answered",
        (e: { code?: string; name?: string }) => e.code ?? e.name ?? "?",
      );
      expect([signatures, code]).toEqual([signatures, asked]);
    }
  });
});

describe("what is handed back was signed while the request was open", () => {
  it("the window ends while the key service signs the record: refused, and the acceptance is never signed", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    at(T + TTL - 5);
    const s = service(guest, guest.did, () => at(T + TTL + 1));
    const r = await acceptCountersignRequest({ request, subject: alone, signingKey: s.key });
    expect([r, s.asked]).toEqual([{ ok: false, reason: "REQUEST_EXPIRED" }, 1]);
  });

  it("the window ends while it signs the acceptance: refused, and nothing is handed back", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    at(T + TTL - 5);
    const s = service(guest, guest.did, (nth) => (nth === 2 ? at(T + TTL + 1) : undefined));
    const r = await acceptCountersignRequest({ request, subject: alone, signingKey: s.key });
    expect([r, s.asked]).toEqual([{ ok: false, reason: "REQUEST_EXPIRED" }, 2]);
  });

  it("the clock is set back before the request was made while it signs: refused", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    for (const nth of [1, 2]) {
      at(T + 5);
      const s = service(guest, guest.did, (n) => (n === nth ? at(T - 60) : undefined));
      expect([nth, await acceptCountersignRequest({ request, subject: alone, signingKey: s.key })]).toEqual([nth, { ok: false, reason: "REQUEST_NOT_YET_VALID" }]);
    }
  });

  it("a slow service inside the window signs, and the acceptance says when the record was signed, not when the key was asked", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    at(T + 10);
    const s = service(guest, guest.did, (nth) => at(nth === 1 ? T + 100 : T + TTL));
    const r = await acceptCountersignRequest({ request, subject: alone, signingKey: s.key });
    if (!r.ok) throw new Error(r.reason);
    expect([r.acceptance.body.signedAtUnix, s.asked]).toEqual([T + 100, 2]);
    const report = await verifyCountersignBundle(assembleCountersignBundle({ subject: r.envelope, request, acceptances: [r.acceptance] }));
    expect([report.ok, report.twoSignatureProof]).toEqual([true, true]);
  });

  it("a caller that gives the time is held to it too: what the service takes counts against the window, and the time stated is the caller's", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const request = await ask(host, alone);
    const lasting = async (nowSec: number, sec: number) => {
      at(T + 9_000_000); // the machine's own clock is nowhere near the caller's
      const s = service(guest, guest.did, (nth) => (nth === 1 ? at(T + 9_000_000 + sec) : undefined));
      const r = await acceptCountersignRequest({ request, subject: alone, signingKey: s.key, nowSec });
      return r.ok ? r.acceptance.body.signedAtUnix : r.reason;
    };
    expect(await lasting(T + TTL - 5, 6)).toBe("REQUEST_EXPIRED");
    expect(await lasting(T + TTL - 5, 5)).toBe(T + TTL - 5);
    expect(await lasting(T + TTL, 0)).toBe(T + TTL);
    expect(await lasting(T, 0)).toBe(T);
    expect(await lasting(T + TTL + 1, 0)).toBe("REQUEST_EXPIRED");
    expect(await lasting(T - 1, 0)).toBe("REQUEST_NOT_YET_VALID");
  });

  it("a window that is none is never open, and the key is not asked", async () => {
    const [host, guest] = await Promise.all([party(), party()]);
    const alone = await recordBy(host);
    const { body, ...rest } = await ask(host, alone);
    const seen: Record<string, unknown> = {};
    const none = { "left out": undefined, "null": null, "empty": "", "a word": "soon", "a number as text": String(T + 60), "no number": Number.NaN, "an object": {}, "a list": [], "a list of one": [T + 60] };
    for (const [name, value] of Object.entries(none)) {
      for (const end of ["issuedAtUnix", "expiresAtUnix"] as const) {
        const request = { ...rest, body: { ...body, [end]: value } } as unknown as SignedCountersignRequest;
        const s = service(guest, guest.did);
        const said = await acceptCountersignRequest({ request, subject: alone, signingKey: s.key, nowSec: T + 60 }).then(
          (r) => (r.ok ? "signed" : r.reason),
          (err: unknown) => String(err),
        );
        if (said !== (end === "issuedAtUnix" ? "REQUEST_NOT_YET_VALID" : "REQUEST_EXPIRED") || s.asked !== 0) seen[`${end}: ${name}`] = [said, s.asked];
      }
    }
    expect(seen).toEqual({});
  });
});
