/**
 * os11-2h-hidden-rows.test.ts: OS-11 (2/2)h. What a host that chooses which rows to show can and cannot do to a seat's
 * evidence, and what a passkey put in a seat's place does and does not reach. One file, the same in the seat package
 * here and in Oreoasis's copy (it builds its ledgers with the package's own device).
 *
 *   H1  the chain's first take is the take that takes the seat (the conformance cases hold the hostile shapes; the
 *       honest ones are checked here with the device's own takes).
 *   H2  the limit: rows a host hides cannot be shown missing. A pin, not a conformance case: a stricter checker, one that
 *       replays the whole ledger, is never failed by it.
 *   H3  a replacement names one passkey and reaches that one; a passkey made under it does not stop working, so the
 *       device reads the chain it is shown and asks nothing more of the replacement.
 */
import { describe, expect, test } from "bun:test";
import { signEnvelope } from "@kashscript/attest/dsse";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import {
  type Authenticator,
  bytesToBase64Url,
  challengeCode,
  type Challenge,
  checkEvidence,
  ENTRY_PAYLOAD_TYPE,
  EVIDENCE_FORMAT,
  EVIDENCE_LIMIT,
  headPayloadOf,
  LedgerTree,
  ledgerChainOf,
  rowHashOf,
  rowLeafOf,
  SeatDeviceBase,
  sha256,
  utf8,
} from "../src/index.ts";

function cborBytes(b: Uint8Array): Uint8Array {
  return new Uint8Array([0x58, b.length, ...b]);
}
function encodeEs256Cose(x: Uint8Array, y: Uint8Array): Uint8Array {
  return new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, ...cborBytes(x), 0x22, ...cborBytes(y)]);
}

function makeSoftwareAuth(origin: string, rpId: string): Authenticator {
  const creds = new Map<string, { privateKey: CryptoKey; cose: Uint8Array }>();
  return {
    async create(input) {
      const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
      const cose = encodeEs256Cose(raw.slice(1, 33), raw.slice(33, 65));
      const credIdBytes = crypto.getRandomValues(new Uint8Array(16));
      const credentialId = bytesToBase64Url(credIdBytes);
      creds.set(credentialId, { privateKey: kp.privateKey, cose });
      const rpHash = await sha256(utf8(rpId));
      const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + cose.length);
      authData.set(rpHash, 0);
      authData[32] = 0x45;
      authData[53] = (credIdBytes.length >> 8) & 0xff;
      authData[54] = credIdBytes.length & 0xff;
      authData.set(credIdBytes, 55);
      authData.set(cose, 55 + credIdBytes.length);
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.create", challenge: input.challenge, origin, crossOrigin: false }));
      return { credentialId, clientDataJSON: bytesToBase64Url(clientDataJSON), authenticatorData: bytesToBase64Url(authData), publicKeyCose: bytesToBase64Url(cose), alg: -7 };
    },
    async get(input) {
      const id = input.allowCredentialIds?.[0] ?? [...creds.keys()][0];
      if (!id || !creds.has(id)) return null;
      const { privateKey } = creds.get(id)!;
      const rpHash = await sha256(utf8(rpId));
      const authData = new Uint8Array(37);
      authData.set(rpHash, 0);
      authData[32] = 0x05;
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.get", challenge: input.challenge, origin, crossOrigin: false }));
      const cdHash = await sha256(clientDataJSON);
      const toSign = new Uint8Array(authData.length + cdHash.length);
      toSign.set(authData, 0);
      toSign.set(cdHash, authData.length);
      const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, toSign));
      const trim = (b: Uint8Array) => {
        let i = 0;
        while (i < b.length - 1 && b[i] === 0) i++;
        const s = b.slice(i);
        return s[0]! >= 0x80 ? new Uint8Array([0, ...s]) : s;
      };
      const r = trim(rawSig.slice(0, 32));
      const s = trim(rawSig.slice(32, 64));
      const der = new Uint8Array([0x30, 2 + r.length + 2 + s.length, 0x02, r.length, ...r, 0x02, s.length, ...s]);
      return { credentialId: id, clientDataJSON: bytesToBase64Url(clientDataJSON), authenticatorData: bytesToBase64Url(authData), signature: bytesToBase64Url(der) };
    },
  };
}

async function makeChallenge(secret: Uint8Array, fields: Omit<Challenge, "code">): Promise<Challenge> {
  return { ...fields, code: await challengeCode(secret, fields) };
}

async function setupWorld() {
  const origin = "https://acme.example";
  const rpId = "acme.example";
  const est = "est_0123456789abcdef01234567";
  const org = await generateKeyPair();
  const host = await generateKeyPair();
  const orgDid = deriveDid(org.publicKey);
  const hostKey = deriveDid(host.publicKey);
  const secret = await sha256(utf8("os11-2-f-oreoasis-secret"));
  const ctx = { establishment: est, orgDid, origin, rpId, hostKey };
  const hostSigner = { keyid: hostKey, privateKey: host.privateKey, publicKey: host.publicKey };
  const tree = new LedgerTree();
  const rows: Array<{ entry: any; claimedAt: string; previousHash: string; signature: string; hash: string }> = [];
  const append = async (entry: any, claimedAt: string) => {
    const stepIndex = rows.length;
    const previousHash = stepIndex === 0 ? "0".repeat(64) : rows[stepIndex - 1]!.hash;
    const signature = `ed25519:${String(stepIndex).padStart(128, "0")}`;
    const hash = (await rowHashOf(entry, { sessionId: ledgerChainOf(est), stepIndex, hostKey, claimedAt, previousHash, signature }))!;
    (await tree.grow(await rowLeafOf(hash), 0)).commit();
    rows.push({ entry, claimedAt, previousHash, signature, hash });
    return stepIndex;
  };
  const placed = async (i: number) => ({
    entry: rows[i]!.entry,
    at: { stepIndex: i, claimedAt: rows[i]!.claimedAt, previousHash: rows[i]!.previousHash, signature: rows[i]!.signature, path: await tree.path(i, rows.length) },
  });
  const openingEnv = await signEnvelope(
    { v: "ledger-entry/2", establishment: est, act: { name: "example.open", version: 1 }, actor: { kind: "host", key: hostKey }, principal: orgDid, mandate: null, rule: null, objects: [] },
    ENTRY_PAYLOAD_TYPE,
    hostSigner,
    { canonical: true },
  );
  await append(openingEnv, "2027-03-01T08:00:00.000Z");
  const headEnv = async () => signEnvelope(headPayloadOf(tree, hostKey, rows.length), "application/vnd.kash.log-checkpoint+json", hostSigner, { canonical: true });
  const makeSeat = async (seatLabel: string, at: string) => {
    const auth = makeSoftwareAuth(origin, rpId);
    const dev = await SeatDeviceBase.make(auth, ctx);
    const regCh = await makeChallenge(secret, { v: "challenge/2", purpose: "register", part: origin, establishment: est, origin, invitation: `inv_${seatLabel}`, nonce: `nr_${seatLabel}`, issuedAt: at, until: "2027-03-01T09:05:00.000Z" });
    const siCh = await makeChallenge(secret, { v: "challenge/2", purpose: "sign-in", part: origin, establishment: est, origin, nonce: `ns_${seatLabel}`, issuedAt: at, until: "2027-03-01T09:05:00.000Z" });
    const take = await dev.takeSeat({ register: regCh, signIn: siCh, head: await headEnv() }, { role: "member", userName: seatLabel }, { act: { name: "example.take", version: 1 } });
    const idx = await append(take, at);
    return { auth, dev, takeIdx: idx, take, seatId: dev.seat!.id, passkey: dev.seat!.passkey };
  };
  const takePasskeyOn = async (seatId: string, invId: string, label: string, at: string) => {
    const auth = makeSoftwareAuth(origin, rpId);
    const dev = await SeatDeviceBase.make(auth, ctx);
    const regCh = await makeChallenge(secret, { v: "challenge/2", purpose: "register", part: origin, establishment: est, origin, invitation: invId, nonce: `nr_${label}`, issuedAt: at, until: "2027-03-10T09:05:00.000Z" });
    const siCh = await makeChallenge(secret, { v: "challenge/2", purpose: "sign-in", part: origin, establishment: est, origin, nonce: `ns_${label}`, issuedAt: at, until: "2027-03-10T09:05:00.000Z" });
    const take = await dev.takePasskey({ register: regCh, signIn: siCh, head: await headEnv() }, { seat: seatId, userName: label }, { act: { name: "example.ptake", version: 1 } });
    const idx = await append(take, at);
    return { auth, dev, takeIdx: idx, take, passkey: dev.seat!.passkey };
  };
  const signEntry = async (dev: SeatDeviceBase, act: string, data: Record<string, unknown>, objects: Array<{ kind: string; id: string }> = []) =>
    dev.signAct({ name: act, version: 1 }, { mandate: null, rule: null, objects, data });
  return { origin, rpId, est, orgDid, hostKey, secret, ctx, hostSigner, tree, rows, append, placed, headEnv, makeSeat, takePasskeyOn, signEntry };
}

const SHOWN = { view: "v", id: "obj_1", object: "example", state: "done", fields: {} };
const T = (iso: string, plusMs = 0): string => new Date(Date.parse(iso) + plusMs).toISOString();
const HOUR = 3_600_000;
type World = Awaited<ReturnType<typeof setupWorld>>;

/** Evidence for one row signed by `acts`, with the seats' rows as given: each seat's take, then its pairs. */
async function evidenceOf(w: World, actIdx: number, seats: Record<string, { take: number; passkeys?: number[] }>) {
  const out: Record<string, { take: unknown; grant: null; passkeys?: unknown[] }> = {};
  for (const [id, s] of Object.entries(seats)) {
    out[id] = { take: await w.placed(s.take), grant: null, ...(s.passkeys === undefined || s.passkeys.length === 0 ? {} : { passkeys: await Promise.all(s.passkeys.map((i) => w.placed(i))) }) };
  }
  return { v: EVIDENCE_FORMAT, row: { view: "v", id: "obj_1", object: "example", state: "done" }, madeBy: ["example.sign"], entries: [await w.placed(actIdx)], seats: out, opening: await w.placed(0), within: w.tree.head!, limit: EVIDENCE_LIMIT };
}
const verdictOf = async (w: World, ev: unknown) => checkEvidence(ev, SHOWN, ["example.sign"], w.ctx, w.tree.head!);

describe("OS-11 (2/2)h", () => {
  test("H1, honest: a seat's first take (the device's takeSeat) and its takes on links (takePasskey) are read as the evidence reads them", async () => {
    const w = await setupWorld();
    const a = await w.makeSeat("a", "2027-03-01T08:01:00.000Z");
    const l1 = await w.append(await w.signEntry(a.dev, "example.link", { seat: a.seatId, invitation: { id: "inv_h1_1" }, replaces: a.passkey.did }), "2027-03-01T08:02:00.000Z");
    const a2 = await w.takePasskeyOn(a.seatId, "inv_h1_1", "a2", "2027-03-01T08:03:00.000Z");
    const act = await w.append(await w.signEntry(a2.dev, "example.sign", {}, [{ kind: "example", id: "obj_1" }]), "2027-03-01T08:04:00.000Z");
    expect(await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a.takeIdx, passkeys: [l1, a2.takeIdx] } }))).toEqual({ checked: true, signatures: 1, signers: 1, put: 0 });
    // The take on the link, shown as the seat's first: not the take that takes a seat.
    expect((await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a2.takeIdx } }))).checked).toBe(false);
  });

  test("H2, the limit: the device refuses what the rows it is shown prove wrong, and a row the ledger's rules refuse passes when the rows that show why are left out", async () => {
    const w = await setupWorld();
    const a = await w.makeSeat("a", "2027-03-01T08:01:00.000Z");
    // The seat replaces its first passkey with a second...
    const l1 = await w.append(await w.signEntry(a.dev, "example.link", { seat: a.seatId, invitation: { id: "inv_h2_1" }, replaces: a.passkey.did }), "2027-03-01T08:02:00.000Z");
    const a2 = await w.takePasskeyOn(a.seatId, "inv_h2_1", "a2", "2027-03-01T08:03:00.000Z");
    // ...and the replaced first passkey makes a link again: a row the ledger's own rules refuse (the passkey has ended).
    const l2 = await w.append(await w.signEntry(a.dev, "example.link", { seat: a.seatId, invitation: { id: "inv_h2_2" }, replaces: null }), "2027-03-01T08:04:00.000Z");
    const a3 = await w.takePasskeyOn(a.seatId, "inv_h2_2", "a3", "2027-03-01T08:05:00.000Z");
    const act = await w.append(await w.signEntry(a3.dev, "example.sign", {}, [{ kind: "example", id: "obj_1" }]), "2027-03-01T08:06:00.000Z");
    // Shown whole: refused.
    expect((await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a.takeIdx, passkeys: [l1, a2.takeIdx, l2, a3.takeIdx] } }))).checked).toBe(false);
    // The replacing pair left out: checked. This is the limit ADR-0041 and EVIDENCE_LIMIT state: the row is in the ledger, for good.
    expect(await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a.takeIdx, passkeys: [l2, a3.takeIdx] } }))).toEqual({ checked: true, signatures: 1, signers: 1, put: 0 });
    // The limit says so.
    expect(EVIDENCE_LIMIT).toContain("hide");
  });

  test("H3, a seat's own passkey signs during a put's wait, and the device reads only the chain it is shown", async () => {
    const w = await setupWorld();
    const a = await w.makeSeat("a", "2027-03-01T08:01:00.000Z");
    const b = await w.makeSeat("b", "2027-03-01T08:02:00.000Z");
    // The owner puts b2 in b's place, naming b's passkey; it waits 72 hours.
    const put = await w.append(await w.signEntry(a.dev, "example.link", { seat: b.seatId, invitation: { id: "inv_h3_1" }, replaces: b.passkey.did }), "2027-03-01T08:03:00.000Z");
    const b2 = await w.takePasskeyOn(b.seatId, "inv_h3_1", "b2", "2027-03-01T08:04:00.000Z");
    // In the wait b's own passkey still works, and signs.
    const act = await w.append(await w.signEntry(b.dev, "example.sign", {}, [{ kind: "example", id: "obj_1" }]), "2027-03-01T09:00:00.000Z");
    // Its evidence is its own chain: the passkey it signed with, taken first. Checked.
    expect(await verdictOf(w, await evidenceOf(w, act, { [b.seatId]: { take: b.takeIdx } }))).toEqual({ checked: true, signatures: 1, signers: 1, put: 0 });
    // A host that adds the waiting passkey to the chain makes b2 the chain's last, and the signature is no longer the last's: refused, the safe side.
    expect((await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a.takeIdx }, [b.seatId]: { take: b.takeIdx, passkeys: [put, b2.takeIdx] } }))).checked).toBe(false);
  });

  test("H3, a passkey made under the replaced one during the put's wait signs after the wait, and a replacement naming one passkey asks nothing of it", async () => {
    const w = await setupWorld();
    const a = await w.makeSeat("a", "2027-03-01T08:01:00.000Z");
    const b = await w.makeSeat("b", "2027-03-01T08:02:00.000Z");
    const put = await w.append(await w.signEntry(a.dev, "example.link", { seat: b.seatId, invitation: { id: "inv_h3_2" }, replaces: b.passkey.did }), "2027-03-01T08:03:00.000Z");
    const b2 = await w.takePasskeyOn(b.seatId, "inv_h3_2", "b2", "2027-03-01T08:04:00.000Z");
    // b's own passkey replaces itself in the wait: the ledger halts the put, and b3 works.
    const own = await w.append(await w.signEntry(b.dev, "example.link", { seat: b.seatId, invitation: { id: "inv_h3_3" }, replaces: b.passkey.did }), "2027-03-01T08:10:00.000Z");
    const b3 = await w.takePasskeyOn(b.seatId, "inv_h3_3", "b3", "2027-03-01T08:11:00.000Z");
    const act = await w.append(await w.signEntry(b3.dev, "example.sign", {}, [{ kind: "example", id: "obj_1" }]), T("2027-03-01T08:04:00.000Z", 73 * HOUR));
    // The chain of b3 is b's first passkey and b3: the put is not its ancestor, and is not shown.
    expect(await verdictOf(w, await evidenceOf(w, act, { [b.seatId]: { take: b.takeIdx, passkeys: [own, b3.takeIdx] } }))).toEqual({ checked: true, signatures: 1, signers: 1, put: 0 });
    // The put's pair listed before it (the ledger's order) is a chain b3 is not on: refused.
    expect((await verdictOf(w, await evidenceOf(w, act, { [a.seatId]: { take: a.takeIdx }, [b.seatId]: { take: b.takeIdx, passkeys: [put, b2.takeIdx, own, b3.takeIdx] } }))).checked).toBe(false);
  });
});
