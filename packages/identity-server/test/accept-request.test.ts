/**
 * KS-B3 — a key is asked only for what attest itself would take. `acceptCountersignRequest` signed for a request open
 * longer than any approval link may be, for one whose words its named requester never signed, and with a key handed in
 * under another key's name; and it knew this key's earlier signature, under a name that names no key, only by its bytes,
 * after it had signed again. Each is asked now before the key is, and after every refusal there was, so that none of
 * those changes its word.
 */

import { describe, expect, it } from "bun:test";
import { pae, verifyCountersignBundle, type DsseEnvelope, type SignedCountersignRequest } from "@kashscript/attest";
import { base64ToBytes, bytesToBase64, signRaw } from "@kashscript/attest/ed25519";
import { deriveDid, generateKeyPair, toDidKey, type KashKeyPair } from "@kashscript/identity-core";
import { alsoSignedBy, bundleOf, HOUR, party, recordBy, requestBy, T0 } from "../../attest/test/helpers/acceptances";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { acceptCountersignRequest, assembleCountersignBundle, COUNTERSIGN_MAX_TTL_SECONDS, type CountersignSigningKey } from "../src/countersign";
import { hedgedSignature } from "./helpers/hedged";

type Guest = KashKeyPair & { readonly did: string };
async function guestKey(): Promise<Guest> {
  const kp = await generateKeyPair();
  return { ...kp, did: deriveDid(kp.publicKey) };
}

/** A key service that counts what it is asked. */
function service(by: Guest, named: string = by.did, sign = (bytes: Uint8Array) => signRaw(bytes, by.privateKey, by.publicKey)): { readonly key: CountersignSigningKey; asked: number } {
  const s = {
    asked: 0,
    key: { did: named, publicKey: by.publicKey, custody: "subject-generated" as const, sign: (bytes: Uint8Array) => ((s.asked += 1), sign(bytes)) },
  };
  return s;
}

/** What the call came to, and how often the key was asked. */
async function told(request: unknown, subject: DsseEnvelope, s: { readonly key: CountersignSigningKey; asked: number }, nowSec = T0 + 60): Promise<readonly [string, number]> {
  const said = await acceptCountersignRequest({ request: request as SignedCountersignRequest, subject, signingKey: s.key, nowSec }).then(
    (r) => (r.ok ? "signed" : r.reason),
    (e: { readonly code?: string; readonly fieldName?: string }) => `${e.code ?? String(e)}${e.fieldName === undefined ? "" : ` ${e.fieldName}`}`,
  );
  return [said, s.asked];
}

describe("the request a key is asked for", () => {
  it("open longer than any approval link may be, it is signed by nobody: the end of that time is the last that is", async () => {
    const [host, guest] = await Promise.all([party(), guestKey()]);
    const subject = await recordBy(host);
    const open = (sec: number) => requestBy(host, subject, { expiresAtUnix: T0 + sec });
    expect(await told(await open(COUNTERSIGN_MAX_TTL_SECONDS + 1), subject, service(guest))).toEqual(["REQUEST_WINDOW_TOO_LONG", 0]);
    expect(await told(await open(COUNTERSIGN_MAX_TTL_SECONDS), subject, service(guest))).toEqual(["signed", 2]);
  });

  it("whose words the requester it names never signed, it is signed by nobody", async () => {
    const [host, stranger, guest] = await Promise.all([party(), party(), guestKey()]);
    const subject = await recordBy(host);
    const good = await requestBy(host, subject);
    const over = (body: Partial<SignedCountersignRequest["body"]>) => ({ ...good, body: { ...good.body, ...body } });
    const { signature: _none, ...unsigned } = good;
    const requests: Readonly<Record<string, unknown>> = {
      "its words changed since": over({ statement: "I owe the price of this record twice." }),
      "what it shows changed since": over({ disclosures: [{ label: "Amount", value: "9" }] }),
      "its window changed since": over({ expiresAtUnix: T0 + 2 * HOUR }),
      "with no signature": unsigned,
      "with a signature that is none": { ...good, signature: { ...good.signature, sig: "" } },
      "signed for another purpose": { ...good, signature: { ...good.signature, dst: "kash-countersign-v1\n" } },
      "signed by another key in its name": await requestBy(stranger, subject, { requesterDid: host.name }),
      "in a name that names no key": await requestBy(host, subject, { requesterDid: "did:web:host.example" }),
      "in nobody's name": over({ requesterDid: undefined as never }),
    };
    for (const [what, request] of Object.entries(requests)) {
      expect([what, ...(await told(request, subject, service(guest)))]).toEqual([what, "REQUEST_SIGNATURE_INVALID", 0]);
      // The one rule: attest says the same of it.
      expect([what, (await verifyCountersignBundle(bundleOf(subject, request as SignedCountersignRequest, []))).requestSignatureOk]).toEqual([what, false]);
    }
    expect(await told(good, subject, service(guest))).toEqual(["signed", 2]);
  });

  it("made by a host whose key is in a chip, or under either spelling of its name, it is signed as before", async () => {
    const guest = await guestKey();
    for (const alg of ["Ed25519", "ES256"] as const) {
      for (const spelled of ["did:kash", "did:key"] as const) {
        const host = await party(alg, spelled);
        const subject = await recordBy(host);
        const request = await requestBy(host, subject);
        const r = await acceptCountersignRequest({ request, subject, signingKey: service(guest).key, nowSec: T0 + 60 });
        if (!r.ok) throw new Error(`${alg} ${spelled}: ${r.reason}`);
        const report = await verifyCountersignBundle(assembleCountersignBundle({ subject: r.envelope, request, acceptances: [r.acceptance] }));
        expect([alg, spelled, report.ok, report.twoSignatureProof]).toEqual([alg, spelled, true, true]);
      }
    }
  });

  it("where the runtime cannot run its requester's algorithm: that is said of the runtime, and the key is not asked", async () => {
    const [chip, other, guest] = await Promise.all([party("ES256"), party("ES256"), guestKey()]);
    const subject = await recordBy(chip);
    const request = await requestBy(chip, subject);
    const s = service(guest);
    const accept = (record: DsseEnvelope, of: SignedCountersignRequest) => () =>
      acceptCountersignRequest({ request: of, subject: record, signingKey: s.key, nowSec: T0 + 60 }).then((r) => (r.ok ? "signed" : r.reason));
    expect([await saidLacking("P-256", accept(subject, request)), s.asked]).toEqual(["ALG_UNAVAILABLE", 0]);
    // Another signer's algorithm is no matter of the request's: the record is signed, as before.
    const host = await party();
    const plain = await recordBy(host);
    expect(await saidLacking("P-256", accept(await alsoSignedBy(plain, other), await requestBy(host, plain)))).toBe("signed");
  });

  it("wrong in more than one way, it is refused as it was: its time, then its record, then a key that signed before", async () => {
    const [host, guest] = await Promise.all([party(), guestKey()]);
    const subject = await recordBy(host);
    const good = await requestBy(host, subject, { expiresAtUnix: T0 + COUNTERSIGN_MAX_TTL_SECONDS + HOUR });
    const altered = { ...good, body: { ...good.body, statement: "Something else." } };
    const signedBefore = await alsoSignedBy(subject, { ...(await party()), name: guest.did });
    expect(await told(altered, subject, service(guest), T0 - 1)).toEqual(["REQUEST_NOT_YET_VALID", 0]);
    expect(await told(altered, subject, service(guest), T0 + COUNTERSIGN_MAX_TTL_SECONDS + 2 * HOUR)).toEqual(["REQUEST_EXPIRED", 0]);
    expect(await told(altered, await recordBy(host, { receiptId: "SAMPLE-2" }), service(guest))).toEqual(["SUBJECT_MISMATCH", 0]);
    expect(await told(altered, signedBefore, service(guest))).toEqual(["ALREADY_COUNTERSIGNED", 0]);
  });
});

describe("the key that is asked", () => {
  it("is never signed with under another key's name, however that is written", async () => {
    const [host, guest, other] = await Promise.all([party(), guestKey(), guestKey()]);
    const subject = await recordBy(host);
    const request = await requestBy(host, subject);
    const chip = await party("ES256");
    for (const named of [other.did, `${other.did}#${other.did.slice("did:kash:".length)}`, toDidKey(other.did), chip.did]) {
      expect([named, ...(await told(request, subject, service(guest, named)))]).toEqual([named, "KS_IDENTITY_MALFORMED_PAYLOAD signingKey", 0]);
      const seed = { did: named, publicKey: guest.publicKey, privateKey: guest.privateKey, custody: "subject-generated" as const };
      expect([named, (await told(request, subject, { key: seed, asked: 0 }))[0]]).toEqual([named, "KS_IDENTITY_MALFORMED_PAYLOAD signingKey"]);
    }
  });

  it("given as a seed, is held to the public key beside it as a key service's answer is: what does not check under it is handed to nobody", async () => {
    const [host, guest, other] = await Promise.all([party(), guestKey(), guestKey()]);
    const subject = await recordBy(host);
    const request = await requestBy(host, subject);
    // The public key and the name are another's, and only the seed is this one's: the two agree, and neither is the seed's.
    for (const named of [other.did, toDidKey(other.did), "front desk"]) {
      const mixed = { did: named, publicKey: other.publicKey, privateKey: guest.privateKey, custody: "subject-generated" as const };
      expect([named, (await told(request, subject, { key: mixed, asked: 0 }))[0]]).toEqual([named, "KS_IDENTITY_MALFORMED_PAYLOAD signingKey"]);
    }
    const whole = { did: guest.did, publicKey: guest.publicKey, privateKey: guest.privateKey, custody: "subject-generated" as const };
    expect((await told(request, subject, { key: whole, asked: 0 }))[0]).toBe("signed");
  });

  it("signs under its own name, under either spelling, and under a name that names no key, as before", async () => {
    const [host, guest] = await Promise.all([party(), guestKey()]);
    const subject = await recordBy(host);
    const request = await requestBy(host, subject);
    for (const named of [guest.did, `${guest.did}#key-1`, toDidKey(guest.did), "did:web:guest.example#key-1", "front desk"]) {
      const r = await acceptCountersignRequest({ request, subject, signingKey: service(guest, named).key, nowSec: T0 + 60 });
      expect([named, r.ok && r.envelope.signatures.at(-1)?.keyid]).toEqual([named, named]);
    }
  });

  // By KS-B3's fresh read: no test held this for a key handed in under a name that names none.
  it("is not asked for a record that bears its own name, whatever stands beside that name, and whatever name it is handed in under", async () => {
    const [host, guest, other] = await Promise.all([party(), guestKey(), guestKey()]);
    const alone = await recordBy(host);
    const request = await requestBy(host, alone);
    const message = pae(alone.payloadType, base64ToBytes(alone.payload));
    // Another key's signature beside this key's name: the key made none of it, and its name stands there all the same.
    const sig = bytesToBase64(await signRaw(message, other.privateKey, other.publicKey));
    for (const keyid of [guest.did, `${guest.did}#key-1`, toDidKey(guest.did)]) {
      const subject = { ...alone, signatures: [...alone.signatures, { keyid, sig }] };
      for (const named of [guest.did, "front desk", "did:web:guest.example#key-1"]) {
        expect([keyid, named, ...(await told(request, subject, service(guest, named)))]).toEqual([keyid, named, "ALREADY_COUNTERSIGNED", 0]);
      }
    }
  });

  it("is not asked again for a record it signed under a name that names no key, though its service gives other bytes each time", async () => {
    const [host, guest] = await Promise.all([party(), guestKey()]);
    const alone = await recordBy(host);
    const request = await requestBy(host, alone);
    const message = pae(alone.payloadType, base64ToBytes(alone.payload));
    const hedged = (bytes: Uint8Array) => hedgedSignature(bytes, guest.privateKey, guest.publicKey);
    // Two of its signatures over the same bytes are not the same bytes, and each checks.
    expect(bytesToBase64(await hedged(message))).not.toBe(bytesToBase64(await hedged(message)));
    expect((await told(request, alone, service(guest, guest.did, hedged)))[0]).toBe("signed");
    for (const before of ["did:web:guest.example#key-1", "front desk", "", undefined, 7, host.did]) {
      const subject = { ...alone, signatures: [...alone.signatures, { keyid: before, sig: bytesToBase64(await hedged(message)) }] } as unknown as DsseEnvelope;
      expect([before, ...(await told(request, subject, service(guest, guest.did, hedged)))]).toEqual([before, "ALREADY_COUNTERSIGNED", 0]);
    }
  });
});
