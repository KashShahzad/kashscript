/**
 * KS-W2 step 1: `wallet.countersign.open` reads a request and the record it is about, and signs nothing. Every refusal is
 * the wallet's own word, never an error of the language, and leaves the store as it was.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { DST_REGISTRY } from "@kashscript/attest/dst";
import { COUNTERSIGN_BUNDLE_FORMAT, countersignRequestDigest, DST_COUNTERSIGN_ACCEPTANCE, verifyCountersignBundle } from "@kashscript/attest/countersign";
import { bytesToBase64Url } from "@kashscript/attest/ed25519";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { deriveDidKey, parseDidKey } from "@kashscript/identity-core";
import { ERROR_MESSAGES } from "../src/errors";
import { COUNTERSIGNABLE_PAYLOAD_TYPES, COUNTERSIGN_LIMITS, HOLDER_SIGNABLE_PAYLOAD_TYPES, MAX_SIGNED_PAYLOAD_BYTES } from "../src/index";
import { acceptAndHold } from "./helpers";
import { ACCEPTED, accepted, AGENT_RECEIPT, alsoSignedBy, aPhone, askFor, b64, bundleOf, coreOf, DAY, HEADER, HOUR, namedOnTheWeb, party, recordOf, recordOver, refusal, stay, T0, utf8, withoutEd25519, WORK, type Party, type Phone } from "./ks-w2-host";

let phone: Phone;
let host: Party;
let record: DsseEnvelope;

beforeAll(async () => {
  phone = await aPhone();
  host = await party();
  record = await recordOf(host);
});

/** Opens, and holds that nothing stored changed and nothing was sent, whatever it answered. */
async function opened(request: unknown, subject: unknown, on: Phone = phone): Promise<string> {
  const before = on.stored();
  const word = await refusal(() => on.wallet.countersign.open(request, subject));
  expect(on.stored() === before).toBe(true);
  expect(on.sent).toEqual([]);
  return word;
}

describe("a request that is good is read into a view, and nothing is signed", () => {
  test("the view says who asks, the words, the record, the window and the switch", async () => {
    const request = await askFor(host, record);
    const before = phone.stored();
    const view = await phone.wallet.countersign.open(request, record);
    expect(view).toMatchObject({
      requester: host.did,
      counterparty: host.did,
      relationship: null,
      listed: false,
      statement: ACCEPTED,
      lines: [
        { label: "From", value: "A sample guesthouse" },
        { label: "Two nights", value: "The room over the garden" },
      ],
      context: "sample-acceptance:01JDPRACT1CEKSW2000000STAY",
      request: { id: request.body.requestId, nonce: request.body.nonceB64, requesterDid: host.did, digestSha256: await countersignRequestDigest(request) },
      window: { fromUnix: T0 - HOUR, untilUnix: T0 + 7 * DAY },
      proof: "unset",
      withdrawalFeed: null,
      practice: false,
    });
    expect(view.record).toEqual({
      payloadType: WORK,
      digestSha256: request.body.subjectDigestSha256,
      signers: [host.did],
      text: JSON.stringify(stay()),
      payload: stay(),
    });
    expect(view.words).toEqual([phone.wallet.copy().checkUnlisted]);
    expect(view.notProven).toBe(phone.wallet.copy().notProvenAccept);
    expect(phone.stored() === before).toBe(true);
    expect(phone.sent).toEqual([]);
  });

  test("everything the person would sign for is in the view: each value of the request, whatever is written in it", async () => {
    const leaves = (v: unknown): unknown[] => (typeof v === "object" && v !== null ? Object.values(v).flatMap(leaves) : [v]);
    const request = await askFor(host, record, {
      requestId: "a-word-in-the-id",
      nonceB64: "a-word-in-the-nonce",
      requesterDid: `${host.did}#a-word-in-the-name`,
      relationshipContext: "a word in the context",
      withdrawalFeed: "https://host.example/a-word-in-the-feed",
    });
    const said = new Set(leaves(await phone.wallet.countersign.open(request, record)));
    for (const [member, value] of Object.entries(request.body)) for (const leaf of leaves(value)) expect([member, leaf, said.has(leaf)]).toEqual([member, leaf, true]);
  });

  test("a P-256 host's request reads the same, and an agent receipt is a record a person accepts", async () => {
    const chip = await party("ES256");
    const receipt = await recordOf(chip, stay(), AGENT_RECEIPT);
    const view = await phone.wallet.countersign.open(await askFor(chip, receipt), receipt);
    expect(view.requester).toBe(chip.did);
    expect(view.record.payloadType).toBe(AGENT_RECEIPT);
  });

  test("a requester spelled with a fragment is one party by its one name", async () => {
    const view = await phone.wallet.countersign.open(await askFor(host, record, { requesterDid: `${host.did}#sig-1` }), record);
    expect(view.requester).toBe(host.did);
    expect(view.counterparty).toBe(host.did);
  });

  test("a requester that names itself by the other spelling of its key is one party by its one name, and a yes to it is a checked one (KS-B2)", async () => {
    for (const alg of ["Ed25519", "ES256"] as const) {
      const p = await aPhone({ seed: `the other spelling, ${alg}` });
      const by = await party(alg);
      const didKey = deriveDidKey(parseDidKey(by.did));
      const named: Party = { ...by, did: didKey, dsse: { ...by.dsse, keyid: didKey } };
      await p.wallet.proof.set(by.did, "on", "A guesthouse that asks by its did:key");
      const about = await recordOf(named);
      const view = await p.wallet.countersign.open(await askFor(named, about), about);
      expect([alg, view.requester, view.counterparty]).toEqual([alg, by.did, by.did]);
      const { ok, twoSignatureProof, requesterDid } = await verifyCountersignBundle(bundleOf((await accepted(p, view)).body));
      expect([alg, ok, twoSignatureProof, requesterDid]).toEqual([alg, true, true, by.did]);
    }
  });

  test("a place the wallet knows is named by the wallet's own name for it: by its identifier, by another spelling of it, or by its session key", async () => {
    const p = await aPhone({ seed: "places" });
    const [byDid, bySpelling, bySession] = [await party(), await party(), await party()];
    await p.wallet.proof.set(byDid.did, "on", "The garden guesthouse");
    await p.wallet.proof.set(`${bySpelling.did}#main`, "off", "The river guesthouse");
    await p.wallet.proof.set("https://cafe.example", "on", "The corner café");
    const cafe = (await p.wallet.relationships.list()).find((r) => r.counterparty === "https://cafe.example")!;
    await coreOf(p.wallet).relationships.learnTheirDid(cafe, bySession.did);
    const viewFor = async (by: Party) => {
      const r = await recordOf(by);
      return p.wallet.countersign.open(await askFor(by, r), r);
    };
    expect(await viewFor(byDid)).toMatchObject({ counterparty: byDid.did, relationship: { counterparty: byDid.did, label: "The garden guesthouse" }, proof: "on" });
    expect(await viewFor(bySpelling)).toMatchObject({ counterparty: `${bySpelling.did}#main`, relationship: { label: "The river guesthouse" }, proof: "off" });
    expect(await viewFor(bySession)).toMatchObject({ counterparty: "https://cafe.example", relationship: { counterparty: "https://cafe.example", label: "The corner café" }, proof: "on" });
    expect(await viewFor(host)).toMatchObject({ counterparty: host.did, relationship: null, proof: "unset" });
  });

  test("one that signs for several places the wallet knows is the first of them it met", async () => {
    const p = await aPhone({ seed: "met more than once" });
    for (const [i, origin] of ["https://second.example", "https://third.example", "https://first.example"].entries()) {
      p.clock.t = T0 - [2, 1, 3][i]! * HOUR;
      await coreOf(p.wallet).relationships.learnTheirDid(await p.wallet.proof.set(origin, "on"), host.did);
    }
    p.clock.t = T0;
    expect((await p.wallet.countersign.open(await askFor(host, record), record)).counterparty).toBe("https://first.example");
  });

  test("it says whether a list the person pinned names them, and a paused sender is said to be paused", async () => {
    const p = await aPhone({ seed: "lists" });
    const paused = await party();
    await p.wallet.trust.add(
      await p.publisher.list([
        { did: host.did, label: "The garden guesthouse", dsts: [WORK] },
        { did: paused.did, label: "Paused", dsts: [WORK], standing: "suspended" },
      ]),
    );
    const c = p.wallet.copy();
    const listed = await p.wallet.countersign.open(await askFor(host, record), record);
    expect(listed.listed).toBe(true);
    expect(listed.words[0]).toBe(c.checkListed.replace("{name}", "The garden guesthouse"));
    const r = await recordOf(paused);
    const other = await p.wallet.countersign.open(await askFor(paused, r), r);
    expect(other.listed).toBe(false);
    expect(other.words[0]).toBe(c.checkSuspended.replace("{name}", paused.did));
  });

  test("a feed for withdrawals is named and never fetched, and one left out is as good as none", async () => {
    const named = await phone.wallet.countersign.open(await askFor(host, record, { withdrawalFeed: "https://host.example/withdrawn" }), record);
    expect(named.withdrawalFeed).toBe("https://host.example/withdrawn");
    const absent = await phone.wallet.countersign.open(await askFor(host, record, { withdrawalFeed: undefined }), record);
    expect(absent.withdrawalFeed).toBe(null);
    expect(phone.sent).toEqual([]);
  });
});

/* ── the request's shape ───────────────────────────────────────────────── */

/** Values no JSON holds, or that a member of one never is: each must be refused in the wallet's words. */
const odd = (): [string, unknown][] => [
  ["nothing", undefined],
  ["null", null],
  ["a text", "eyJ0eXAiOiJjb3VudGVyc2lnbi1yZXF1ZXN0In0"],
  ["a number", 7],
  ["not a number", Number.NaN],
  ["a truth", true],
  ["a big integer", 10n],
  ["a symbol", Symbol("request")],
  ["a function", () => undefined],
  ["a list", []],
  ["an empty object", {}],
  ["an object with no prototype", Object.create(null)],
  ["an object whose members throw", new Proxy({}, { get: () => { throw new TypeError("no"); }, ownKeys: () => { throw new RangeError("no"); } })],
  ["a member that throws", Object.defineProperty({}, "header", { enumerable: true, get: () => { throw new SyntaxError("no"); } })],
];

describe("a request that is not the shape is refused as REQUEST_INVALID", () => {
  test("odd values, in the request's place and in each member's", async () => {
    const good = await askFor(host, record);
    for (const [name, value] of odd()) expect([name, await opened(value, record)]).toEqual([name, "REQUEST_INVALID"]);
    for (const member of ["header", "body", "signature"] as const) {
      for (const [name, value] of odd()) expect([member, name, await opened({ ...good, [member]: value }, record)]).toEqual([member, name, "REQUEST_INVALID"]);
    }
    const others: Record<string, unknown> = { requestId: 1, requesterDid: null, subjectPayloadType: [], subjectDigestSha256: "AB", statement: 5, disclosures: "none", nonceB64: {}, issuedAtUnix: "now", expiresAtUnix: 1.5, relationshipContext: null, withdrawalFeed: 3 };
    for (const [member, value] of Object.entries(others)) {
      expect([member, await opened(await askFor(host, record, { [member]: value }), record)]).toEqual([member, "REQUEST_INVALID"]);
      if (member === "withdrawalFeed") continue; // the one member that may be left out
      expect([member, "left out", await opened(await askFor(host, record, { [member]: undefined }), record)]).toEqual([member, "left out", "REQUEST_INVALID"]);
    }
    // A list is no object, whatever members it is given.
    for (const listed of [Object.assign([], good), { ...good, body: Object.assign([], good.body) }]) expect(await opened(listed, record)).toBe("REQUEST_INVALID");
    expect(await opened(good, Object.assign([], record))).toBe("SUBJECT_INVALID");
  });

  test("a header that is another act's, another version's, or says more", async () => {
    for (const header of [{ typ: "countersign", v: 1 }, { typ: "countersign-request", v: 2 }, { typ: "countersign-request" }, { typ: "countersign-request", v: "1" }, { ...HEADER, note: "one more thing" }]) {
      expect([header, await opened(await askFor(host, record, {}, { header }), record)]).toEqual([header, "REQUEST_INVALID"]);
    }
  });

  test("a member the format does not name, signed or not, is never signed for unseen", async () => {
    expect(await opened(await askFor(host, record, { alsoAgreed: "to pay twice" }), record)).toBe("REQUEST_INVALID");
    expect(await opened(await askFor(host, record, { disclosures: [{ label: "From", value: "A sample guesthouse", small: "and to pay twice" }] }), record)).toBe("REQUEST_INVALID");
    // Beside what is signed: no one signed it, so it is left out and nothing else changes.
    const extra = { ...(await askFor(host, record)), note: "said by no one" };
    expect(await opened(extra, record)).toBe("no refusal");
  });

  test("the signature's own members are texts, and no more of them is read than the format has", async () => {
    const good = await askFor(host, record);
    for (const signature of [{ ...good.signature, sig: 1 }, { ...good.signature, sig: "z".repeat(COUNTERSIGN_LIMITS.signature + 1) }, { ...good.signature, dst: undefined }, { ...good.signature, encoding: 4 }, { ...good.signature, kid: [] }]) {
      expect(await opened({ ...good, signature }, record)).toBe("REQUEST_INVALID");
    }
  });

  test("a window that is no window", async () => {
    for (const over of [
      { issuedAtUnix: T0, expiresAtUnix: T0 - 1 },
      { issuedAtUnix: -1, expiresAtUnix: T0 + 1 },
      { issuedAtUnix: T0, expiresAtUnix: Number.MAX_SAFE_INTEGER + 1 },
    ]) {
      expect([over, await opened(await askFor(host, record, over), record)]).toEqual([over, "REQUEST_INVALID"]);
    }
  });

  test("each bound: at it the request is read, one past it is refused", async () => {
    const L = COUNTERSIGN_LIMITS;
    const line = (n = 1, m = 1) => ({ label: "l".repeat(n), value: "v".repeat(m) });
    const at: [string, Record<string, unknown>][] = [
      ["lines", { disclosures: Array.from({ length: L.lines }, () => line()) }],
      ["label", { disclosures: [line(L.label)] }],
      ["value", { disclosures: [line(1, L.value)] }],
      ["context", { relationshipContext: "c".repeat(L.context) }],
      ["request id", { requestId: "r".repeat(L.id) }],
      ["nonce", { nonceB64: "n".repeat(L.id) }],
      ["feed", { withdrawalFeed: "f".repeat(L.address) }],
    ];
    const past: [string, Record<string, unknown>][] = [
      ["lines", { disclosures: Array.from({ length: L.lines + 1 }, () => line()) }],
      ["label", { disclosures: [line(L.label + 1)] }],
      ["value", { disclosures: [line(1, L.value + 1)] }],
      ["context", { relationshipContext: "c".repeat(L.context + 1) }],
      ["request id", { requestId: "r".repeat(L.id + 1) }],
      ["nonce", { nonceB64: "n".repeat(L.id + 1) }],
      ["feed", { withdrawalFeed: "f".repeat(L.address + 1) }],
      ["requester", { requesterDid: `${host.did}#${"x".repeat(L.name)}` }],
      ["type", { subjectPayloadType: "t".repeat(L.type + 1) }],
      ["the whole of it", { disclosures: Array.from({ length: 40 }, () => line(100, 1_900)) }],
    ];
    for (const [what, over] of at) expect([what, await opened(await askFor(host, record, over), record)]).toEqual([what, "no refusal"]);
    for (const [what, over] of past) expect([what, await opened(await askFor(host, record, over), record)]).toEqual([what, "REQUEST_INVALID"]);
  });

  test("an id, a nonce, a name, a type and an address are no sentences: a space, a line or a letter of another alphabet in one is refused", async () => {
    for (const member of ["requestId", "nonceB64", "requesterDid", "subjectPayloadType", "withdrawalFeed"]) {
      for (const value of ["and a third night too", "two\nlines", "csr_\u0430bc", "csr_\ud83c\udfe1"]) {
        expect([member, value, await opened(await askFor(host, record, { [member]: value }), record)]).toEqual([member, value, "REQUEST_INVALID"]);
      }
    }
    const good = await askFor(host, record);
    expect(await opened({ ...good, body: { ...good.body, requestId: "csr_\ud800" } }, record)).toBe("REQUEST_INVALID"); // half of a pair, which nobody can sign over
    for (const over of [{ alg: "ed 25519" }, { kid: "a key of mine" }, { sig: "z z" }]) expect(await opened({ ...good, signature: { ...good.signature, ...over } }, record)).toBe("REQUEST_INVALID");
  });
});

/* ── the record's shape ────────────────────────────────────────────────── */

describe("a record that cannot be read as it was signed is refused as SUBJECT_INVALID", () => {
  test("odd values, in the record's place and in each member's", async () => {
    const good = await askFor(host, record);
    for (const [name, value] of odd()) expect([name, await opened(good, value)]).toEqual([name, "SUBJECT_INVALID"]);
    for (const member of ["payloadType", "payload", "signatures"] as const) {
      for (const [name, value] of odd()) {
        if (typeof value === "string" && member === "payloadType") continue; // a text there is a type: judged as one below
        expect([member, name, await opened(good, { ...record, [member]: value })]).toEqual([member, name, "SUBJECT_INVALID"]);
      }
    }
    for (const signature of [null, "sig", {}, { keyid: host.did }, { sig: "AA==" }, { keyid: 1, sig: "AA==" }]) {
      expect([signature, await opened(good, { ...record, signatures: [signature] })]).toEqual([signature, "SUBJECT_INVALID"]);
    }
  });

  test("the payload in any spelling but its one", async () => {
    const text = JSON.stringify(stay({ pad: "x" })); // a length that needs padding
    const bytes = utf8(text);
    const right = b64(bytes);
    expect(right.endsWith("=")).toBe(true);
    for (const [name, payload] of [
      ["no padding", right.replace(/=+$/, "")],
      ["a space", ` ${right}`],
      ["a new line inside", `${right.slice(0, 8)}\n${right.slice(8)}`],
      ["the other alphabet", bytesToBase64Url(bytes)],
      ["no base64 at all", "«not base64»"],
      ["nothing", ""],
    ] as const) {
      const r = await recordOver(host, bytes, WORK, payload);
      const ask = await askFor(host, { ...r, payload: right });
      expect([name, await opened(ask, r)]).toEqual([name, "SUBJECT_INVALID"]);
    }
    expect(await opened(await askFor(host, await recordOver(host, bytes)), await recordOver(host, bytes))).toBe("no refusal");
  });

  test("bytes that are not one JSON object in plain UTF-8", async () => {
    const text = JSON.stringify(stay());
    const cases: [string, Uint8Array][] = [
      ["not UTF-8", Uint8Array.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d])],
      ["a byte order mark", Uint8Array.from([0xef, 0xbb, 0xbf, ...utf8(text)])],
      ["not JSON", utf8(`${text},`)],
      ["a list", utf8(`[${text}]`)],
      ["a text", utf8(`"${ACCEPTED}"`)],
      ["null", utf8("null")],
    ];
    for (const [name, bytes] of cases) {
      const r = await recordOver(host, bytes);
      expect([name, await opened(await askFor(host, r), r)]).toEqual([name, "SUBJECT_INVALID"]);
    }
  });

  test("a name that comes twice in one object, spelled either way, at any depth", async () => {
    const twice = [`{"total":"1 night","total":"9 nights"}`, `{"total":"1 night","\\u0074otal":"9 nights"}`, `{"stay":{"rooms":[{"a":1},{"a":1,"b":2,"a":3}]}}`];
    for (const text of twice) {
      const r = await recordOver(host, utf8(text));
      expect([text, await opened(await askFor(host, r), r)]).toEqual([text, "SUBJECT_INVALID"]);
    }
    // One name in two objects is two names, and a name inside a text is a text.
    const r = await recordOver(host, utf8(`{"a":{"n":1},"b":[{"n":1},{"n":2}],"c":"{\\"n\\":1,\\"n\\":2}"}`));
    expect(await opened(await askFor(host, r), r)).toBe("no refusal");
  });

  test("a number JavaScript would show as another one", async () => {
    for (const n of ["9007199254740993", "12345678901234567890", "1e400", "-1e400", "1e-400", "0.1000000000000000055511151231257827", "0.30000000000000001", `1${"0".repeat(400)}`, `0.${"0".repeat(400)}1`]) {
      const r = await recordOver(host, utf8(`{"nights":${n}}`));
      expect([n, await opened(await askFor(host, r), r)]).toEqual([n, "SUBJECT_INVALID"]);
    }
    // One it would hold is read in up to 40 characters, and no more.
    for (const [zeros, word] of [[38, "no refusal"], [39, "SUBJECT_INVALID"]] as const) {
      const r = await recordOver(host, utf8(`{"nights":2.${"0".repeat(zeros)}}`));
      expect([zeros, await opened(await askFor(host, r), r)]).toEqual([zeros, word]);
    }
    const r = await recordOver(host, utf8(`{"n":[0,-0,1,1.10,-2.50,1e3,1E+2,25e-1,0.1,0.30000000000000004,9007199254740991,1e21,5e-324,1.7976931348623157e308,0.000]}`));
    expect(await opened(await askFor(host, r), r)).toBe("no refusal");
  });

  test("text that hides or turns text round, however it is written; the marks Urdu needs are plain", async () => {
    for (const text of ["pay \u202e001\u202c now", "pay \u202dabc", "room\u{e0070}\u{e0061}\u{e0079}", "half \ud83d", "\udc00 half"]) {
      const asJson = JSON.stringify({ note: text });
      const escaped = asJson.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
      for (const written of new Set([asJson, escaped])) {
        const r = await recordOver(host, utf8(written));
        expect([written, await opened(await askFor(host, r), r)]).toEqual([written, "SUBJECT_INVALID"]);
      }
      const named = await recordOver(host, utf8(JSON.stringify({ [text]: 1 })));
      expect(await opened(await askFor(host, named), named)).toBe("SUBJECT_INVALID");
    }
    const urdu = "کمرہ نمبر \u20682\u2069، می\u200cخواہم \u200f(دو راتیں)\u200e 🏡\ufe0f";
    const r = await recordOver(host, utf8(JSON.stringify({ note: urdu })));
    const view = await phone.wallet.countersign.open(await askFor(host, r), r);
    expect(view.record.payload).toEqual({ note: urdu });
  });

  test("nesting is counted, never walked by recursion: 64 levels are read, 65 and a hundred thousand are refused", async () => {
    const nested = (levels: number): Uint8Array => utf8(`{"a":${"[".repeat(levels - 1)}${"]".repeat(levels - 1)}}`);
    const at = await recordOver(host, nested(COUNTERSIGN_LIMITS.depth));
    expect(await opened(await askFor(host, at), at)).toBe("no refusal");
    for (const levels of [COUNTERSIGN_LIMITS.depth + 1, 100_000]) {
      const r = await recordOver(host, nested(levels));
      expect([levels, await opened(await askFor(host, r), r)]).toEqual([levels, "SUBJECT_INVALID"]);
    }
  });

  test("its size, its signatures and their names are bounded", async () => {
    const wrap = `{"note":""}`.length;
    const at = await recordOver(host, utf8(`{"note":"${"n".repeat(MAX_SIGNED_PAYLOAD_BYTES - wrap)}"}`));
    expect(await opened(await askFor(host, at), at)).toBe("no refusal");
    const past = await recordOver(host, utf8(`{"note":"${"n".repeat(MAX_SIGNED_PAYLOAD_BYTES - wrap + 1)}"}`));
    expect(await opened(await askFor(host, past), past)).toBe("SUBJECT_INVALID");

    const ask = await askFor(host, record);
    let eight = record;
    for (let i = 1; i < COUNTERSIGN_LIMITS.signatures; i++) eight = await alsoSignedBy(eight, await party());
    expect(await opened(ask, eight)).toBe("no refusal");
    expect(await opened(ask, await alsoSignedBy(eight, await party()))).toBe("SUBJECT_INVALID");
    expect(await opened(ask, { ...record, signatures: [] })).toBe("SUBJECT_INVALID");
    const [mine] = record.signatures;
    expect(await opened(ask, { ...record, signatures: [{ ...mine!, keyid: `${host.did}#${"k".repeat(COUNTERSIGN_LIMITS.name)}` }] })).toBe("SUBJECT_INVALID");
    expect(await opened(ask, { ...record, signatures: [{ ...mine!, sig: "A".repeat(COUNTERSIGN_LIMITS.signature + 1) }] })).toBe("SUBJECT_INVALID");
  });

  test("a signer's name and the record's type are no sentences either", async () => {
    const ask = await askFor(host, record);
    const [mine] = record.signatures;
    expect(await opened(ask, { ...record, signatures: [{ ...mine!, keyid: `${host.did}#signed for the guest too` }] })).toBe("SUBJECT_INVALID");
    expect(await opened(ask, { ...record, payloadType: `${WORK} and more` })).toBe("SUBJECT_INVALID");
  });

  test("a member no one signed, beside the record or its signature, is left out of what the wallet reads", async () => {
    const ask = await askFor(host, record);
    expect(await opened(ask, { ...record, note: "said by no one", signatures: record.signatures.map((s) => ({ ...s, cert: "x" })) })).toBe("no refusal");
  });
});

/* ── what a person accepts, and the words they sign for ────────────────── */

describe("the kinds of record a person accepts here are a list, and everything else is refused as SIGN_REFUSED", () => {
  test("a second signature on another party's act would be the person's own act", async () => {
    for (const type of ["application/vnd.kash.mandate+json", "application/vnd.kash.trust-list+json", "application/vnd.kash.rule+json", "application/vnd.oreoasis.holder-export-request+json", "application/json", "text/plain", "https://example.org/type"]) {
      const r = await recordOf(host, stay(), type);
      expect([type, await opened(await askFor(host, r), r)]).toEqual([type, "SIGN_REFUSED"]);
    }
  });

  /**
   * Every record type attest's registry names is on one side or the other, by hand: a new row fails here until someone
   * says which.
   */
  const NOT_ACCEPTED_HERE = [
    "application/vnd.oreoasis.audit-bundle+json",
    "application/vnd.oreoasis.predicate+json",
    "application/vnd.oreoasis.improvement-statement-request+json",
    "application/vnd.oreoasis.improvement-statement+json",
    "application/vnd.oreoasis.holder-export-request+json",
    "application/vnd.indusland.tehzeeb-enrolment+json",
    "application/vnd.indorania.visa+json",
    "application/vnd.indorania.day+json",
    "application/vnd.indorania.session-event+json",
    "application/vnd.kash.work-certificate+json",
    "application/vnd.kash.trust-list+json",
    "application/vnd.kash.status-list+json",
    "application/vnd.kash.rule+json",
    "application/vnd.kash.adoption+json",
    "application/vnd.kash.log-checkpoint+json",
    "application/vnd.kash.attestation+json",
    "application/vnd.kash.mandate+json",
    "application/vnd.kash.ledger-entry+json",
    "application/vnd.kash.ledger-export-request+json",
    "application/vnd.kash.seat-export+json",
    "application/vnd.kash.module-manifest+json",
    "application/vnd.kash.seat-request+json",
  ];
  test("every record type the registry names is on one side of the list, by hand", () => {
    const rows = DST_REGISTRY.filter((r) => r.family === "dsse-type").map((r) => r.tag);
    expect(COUNTERSIGNABLE_PAYLOAD_TYPES).toEqual([WORK, AGENT_RECEIPT]);
    for (const t of COUNTERSIGNABLE_PAYLOAD_TYPES) expect([t, rows.includes(t)]).toEqual([t, true]);
    const undecided = rows.filter((t) => !COUNTERSIGNABLE_PAYLOAD_TYPES.includes(t) && !NOT_ACCEPTED_HERE.includes(t) && !HOLDER_SIGNABLE_PAYLOAD_TYPES.includes(t));
    // Session receipts are held by their own tag, never signed as one record.
    expect(undecided.filter((t) => t.startsWith("application/"))).toEqual([]);
  });
});

describe("the words a person signs for are there, not too long, and hide nothing: STATEMENT_REFUSED", () => {
  test("an empty statement, or one a screen shows nothing of", async () => {
    for (const statement of ["", " ", "\n\t", "\u200c\u200d\u200f", "\u2066\u2069\u00a0", "\ufeff", "\u3164", "\u2800"]) {
      expect([JSON.stringify(statement), await opened(await askFor(host, record, { statement }), record)]).toEqual([JSON.stringify(statement), "STATEMENT_REFUSED"]);
    }
  });

  test("the plan's bound: 2,000 characters are read, one more is refused", async () => {
    expect(COUNTERSIGN_LIMITS.statement).toBe(2_000);
    expect(await opened(await askFor(host, record, { statement: "a".repeat(2_000) }), record)).toBe("no refusal");
    expect(await opened(await askFor(host, record, { statement: "a".repeat(2_001) }), record)).toBe("STATEMENT_REFUSED");
  });

  test("text that hides or turns text round, in the statement, a line or the context", async () => {
    for (const bad of ["You owe \u202e001\u202c", "Accepted.\u{e0041}\u{e0042}"]) {
      expect(await opened(await askFor(host, record, { statement: bad }), record)).toBe("STATEMENT_REFUSED");
      expect(await opened(await askFor(host, record, { disclosures: [{ label: "Stay", value: bad }] }), record)).toBe("STATEMENT_REFUSED");
      expect(await opened(await askFor(host, record, { disclosures: [{ label: bad, value: "two" }] }), record)).toBe("STATEMENT_REFUSED");
      expect(await opened(await askFor(host, record, { relationshipContext: bad }), record)).toBe("STATEMENT_REFUSED");
    }
    const urdu = "یہ رسید \u2068دو راتوں\u2069 کی ہے، اور میں نے اسے قبول کیا۔";
    const view = await phone.wallet.countersign.open(await askFor(host, record, { statement: urdu }), record);
    expect(view.statement).toBe(urdu);
  });
});

/* ── who signed what ───────────────────────────────────────────────────── */

describe("the signatures", () => {
  test("a request its named key did not sign, or that was changed after, is refused as REQUEST_SIGNATURE_INVALID", async () => {
    const other = await party();
    expect(await opened(await askFor(host, record, {}, { signedBy: other }), record)).toBe("REQUEST_SIGNATURE_INVALID");
    const good = await askFor(host, record);
    expect(await opened({ ...good, body: { ...good.body, statement: "I also owe a third night." } }, record)).toBe("REQUEST_SIGNATURE_INVALID");
    // Signed by the right key, for another purpose.
    expect(await opened(await askFor(host, record, {}, { dst: DST_COUNTERSIGN_ACCEPTANCE }), record)).toBe("REQUEST_SIGNATURE_INVALID");
    // A name that is no key: nothing here can check it.
    for (const requesterDid of ["did:web:guesthouse.example", "a-sample-guesthouse", "did:kash:", ""]) {
      expect([requesterDid, await opened(await askFor(host, record, { requesterDid }), record)]).toEqual([requesterDid, "REQUEST_SIGNATURE_INVALID"]);
    }
  });

  test("a record with any signature that does not check is refused as SUBJECT_SIGNATURE_INVALID", async () => {
    const other = await party();
    const ask = await askFor(host, record);
    const forged = (await recordOf(other)).signatures[0]!;
    expect(await opened(ask, { ...record, signatures: [{ keyid: host.did, sig: forged.sig }] })).toBe("SUBJECT_SIGNATURE_INVALID");
    // The host's own is good, and one beside it is not: the person would be handed on a name that never signed.
    expect(await opened(ask, { ...record, signatures: [...record.signatures, { keyid: other.did, sig: record.signatures[0]!.sig }] })).toBe("SUBJECT_SIGNATURE_INVALID");
    expect(await opened(ask, { ...record, signatures: [...record.signatures, { keyid: "did:web:guesthouse.example", sig: forged.sig }] })).toBe("SUBJECT_SIGNATURE_INVALID");
    expect(await opened(ask, { ...record, signatures: [...record.signatures, { keyid: other.did, sig: "%%%" }] })).toBe("SUBJECT_SIGNATURE_INVALID");
  });

  test("a signer whose key the wallet was given is checked by it: a web identifier beside the host's own", async () => {
    const p = await aPhone({ seed: "a key given" });
    const { by, key } = await namedOnTheWeb("did:web:workshop.example");
    const both = await alsoSignedBy(record, by);
    const ask = await askFor(host, both);
    expect(await opened(ask, both, p)).toBe("SUBJECT_SIGNATURE_INVALID");
    await coreOf(p.wallet).trust.addHeldKey(key);
    expect(await opened(ask, both, p)).toBe("no refusal");
    expect(await opened(ask, { ...both, signatures: [both.signatures[0]!, { keyid: by.did, sig: both.signatures[0]!.sig }] }, p)).toBe("SUBJECT_SIGNATURE_INVALID");
    // Accepted, it is kept with all three, and leaves in the person's file.
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
    const done = await accepted(p, await p.wallet.countersign.open(ask, both));
    expect(done.body.envelope.signatures.map((s) => s.keyid)).toEqual([host.did, by.did, done.countersignerDid]);
    const file = await p.wallet.exportAll();
    expect(file.leftOut).toEqual([]);
    expect(file.text).toContain(done.body.envelope.signatures[2]!.sig);
  });

  test("where this runtime cannot run a signature's algorithm nothing is judged, and that is what it says: RUNTIME_UNSUPPORTED", async () => {
    const p = await aPhone({ seed: "an older browser" });
    const { by, key } = await namedOnTheWeb("did:web:workshop.example");
    await coreOf(p.wallet).trust.addHeldKey(key);
    const newer = await party("ES256");
    const theirs = await recordOf(newer);
    const both = await alsoSignedBy(theirs, by);
    const cases = [
      ["the host's own", await askFor(host, record), record],
      ["one beside the host's", await askFor(newer, both), both],
    ] as const;
    await withoutEd25519(async () => {
      for (const [name, ask, about] of cases) expect([name, await opened(ask, about, p)]).toEqual([name, "RUNTIME_UNSUPPORTED"]);
      expect(await opened(await askFor(newer, theirs), theirs, p)).toBe("no refusal");
    });
    for (const [name, ask, about] of cases) expect([name, await opened(ask, about, p)]).toEqual([name, "no refusal"]);
  });

  test("a request about another party's record is refused as SUBJECT_NOT_THEIRS", async () => {
    const doer = await party();
    const theirs = await recordOf(doer);
    expect(await opened(await askFor(host, theirs), theirs)).toBe("SUBJECT_NOT_THEIRS");
    // Signed by both, it is the requester's too.
    const both = await alsoSignedBy(theirs, host);
    expect(await opened(await askFor(host, both), both)).toBe("no refusal");
  });

  test("a request that names another record, or its kind, is refused as SUBJECT_MISMATCH", async () => {
    const other = await recordOf(host, stay({ action: { type: "booking.delivered", summary: "Nine nights." } }));
    expect(await opened(await askFor(host, other), record)).toBe("SUBJECT_MISMATCH");
    expect(await opened(await askFor(host, record, { subjectPayloadType: AGENT_RECEIPT }), record)).toBe("SUBJECT_MISMATCH");
    // The same words under another kind are another record.
    const receipt = await recordOf(host, stay(), AGENT_RECEIPT);
    expect(await opened(await askFor(host, record), receipt)).toBe("SUBJECT_MISMATCH");
  });
});

/* ── when ──────────────────────────────────────────────────────────────── */

describe("the window, by the wallet's own clock", () => {
  test("both ends are inside it, and a second past either is refused by its own word", async () => {
    const p = await aPhone({ seed: "clock" });
    const ask = await askFor(host, record, { issuedAtUnix: T0, expiresAtUnix: T0 + HOUR });
    for (const [t, word] of [[T0 - 1, "REQUEST_NOT_YET_VALID"], [T0, "no refusal"], [T0 + HOUR, "no refusal"], [T0 + HOUR + 1, "REQUEST_EXPIRED"]] as const) {
      p.clock.t = t;
      expect([t - T0, await opened(ask, record, p)]).toEqual([t - T0, word]);
    }
  });

  test("a request open longer than attest allows any to be is refused as REQUEST_WINDOW_TOO_LONG", async () => {
    expect(await opened(await askFor(host, record, { issuedAtUnix: T0 - HOUR, expiresAtUnix: T0 - HOUR + 90 * DAY }), record)).toBe("no refusal");
    expect(await opened(await askFor(host, record, { issuedAtUnix: T0 - HOUR, expiresAtUnix: T0 - HOUR + 90 * DAY + 1 }), record)).toBe("REQUEST_WINDOW_TOO_LONG");
  });
});

/* ── what only this wallet knows ───────────────────────────────────────── */

describe("what only this wallet knows", () => {
  test("a request that is this wallet's own, or that names the person as another place knows them, is refused as SIGN_REFUSED", async () => {
    const p = await aPhone({ seed: "names" });
    const core = coreOf(p.wallet);
    const elsewhere = await core.relationships.ensureKey(await p.wallet.proof.set("https://clinic.example", "on", "A clinic"));
    const theirs = await core.relationships.ensureKey(await p.wallet.proof.set(host.did, "on", "The garden guesthouse"));

    // The person's key with this very host is theirs to know.
    const known = await recordOf(host, stay({ guest: theirs.keyId }));
    expect(await opened(await askFor(host, known), known, p)).toBe("no refusal");

    // Another place's name for them is not, wherever it is written.
    const bare = elsewhere.keyId.slice("did:kash:".length);
    for (const naming of [elsewhere.keyId, `known elsewhere as ${bare}`, elsewhere.mailbox, b64(utf8(`a note about ${elsewhere.keyId}`))]) {
      const r = await recordOf(host, stay({ note: naming }));
      expect([naming.slice(0, 12), await opened(await askFor(host, r), r, p)]).toEqual([naming.slice(0, 12), "SIGN_REFUSED"]);
      expect(await opened(await askFor(host, record, { statement: `Accepted, by ${naming}` }), record, p)).toBe("SIGN_REFUSED");
    }

    // A request in the name of the wallet's own key: accepting it would be no one else's yes.
    const mine = await core.keys.withSigner(theirs.keyId, (s) => recordOf({ did: theirs.keyId, dsse: s, event: undefined as never }));
    const self = await core.keys.withEventSigner(theirs.keyId, (s) => askFor({ did: theirs.keyId, dsse: undefined as never, event: s }, mine));
    expect(await opened(self, mine, p)).toBe("SIGN_REFUSED");
  });

  test("a record past its own end cannot be kept, so it is not signed", async () => {
    const ended = await recordOf(host, stay({ expiresAtUnix: T0 - 1 }));
    expect(await opened(await askFor(host, ended), ended)).toBe("SIGN_REFUSED");
    const open = await recordOf(host, stay({ expiresAtUnix: T0 + DAY }));
    expect(await opened(await askFor(host, open), open)).toBe("no refusal");
  });

  test("a record this wallet has signed already is refused as ALREADY_COUNTERSIGNED: by its signature, by what is kept, and by the log", async () => {
    const p = await aPhone({ seed: "already" });
    const ask = await askFor(host, record);
    await p.wallet.proof.set(host.did, "on", "The garden guesthouse");
    expect(await opened(ask, record, p)).toBe("no refusal");
    // Kept by an app that reached inside, as two do today.
    const { bundle, keyId } = await acceptAndHold(p.wallet, { host, subject: record, request: ask } as never, T0);
    expect(await opened(ask, record, p)).toBe("ALREADY_COUNTERSIGNED");
    // Another request for the same record: the record is what was signed.
    expect(await opened(await askFor(host, record), record, p)).toBe("ALREADY_COUNTERSIGNED");
    // The host sends the record back with the person's signature on it, and nothing is kept here any more.
    const kept = (await p.wallet.records.list()).find((e) => e.artifact.kind === "countersign-bundle")!;
    await p.wallet.records.remove(kept.slot);
    expect(await opened(await askFor(host, record), bundle.subject, p)).toBe("ALREADY_COUNTERSIGNED");
    // Removed, a new request for it is the person's to accept; the same request is not, once the log says it was.
    expect(await opened(await askFor(host, record), record, p)).toBe("no refusal");
    await coreOf(p.wallet).log.append({ kind: "presentation", atUnix: T0, verifier: host.did, relationship: keyId, ask: { key: "countersign-request", version: 1, sha256: await countersignRequestDigest(ask) }, credentials: [], disclosed: [], attachedRecordIds: [], linkedByHolder: false });
    expect(await opened(ask, record, p)).toBe("ALREADY_COUNTERSIGNED");
    expect(await opened(await askFor(host, record), record, p)).toBe("no refusal");
  });

  test("a bundle of someone else's over the same record is no signature of this wallet's", async () => {
    const p = await aPhone({ seed: "not-mine" });
    const other = await aPhone({ seed: "someone-else" });
    const ask = await askFor(host, record);
    const { bundle } = await acceptAndHold(other.wallet, { host, subject: record, request: ask } as never, T0);
    expect(bundle.formatVersion).toBe(COUNTERSIGN_BUNDLE_FORMAT);
    const core = coreOf(p.wallet);
    const built = await core.records.build({ kind: "countersign-bundle", value: bundle }, { relationship: null, declaredRetention: null, keepUnlisted: true });
    if (built.status !== "ready") throw new Error(built.status);
    await core.records.hold(built.record, { counterparty: null, boundKey: null, copyGroup: null, assignedVerifier: null });
    expect(await opened(await askFor(host, record), record, p)).toBe("no refusal");
  });

  test("a locked wallet says so, and a closed one too", async () => {
    const p = await aPhone({ seed: "locked" });
    const ask = await askFor(host, record);
    p.wallet.lock();
    expect(await refusal(() => p.wallet.countersign.open(ask, record))).toBe("LOCKED");
    await p.wallet.close();
    expect(await refusal(() => p.wallet.countersign.open(ask, record))).toMatch(/^(CLOSED|LOCKED)$/);
  });
});

test("each refusal has a sentence of its own for a person", () => {
  for (const code of ["REQUEST_INVALID", "SUBJECT_INVALID", "SIGN_REFUSED", "STATEMENT_REFUSED", "REQUEST_SIGNATURE_INVALID", "SUBJECT_SIGNATURE_INVALID", "SUBJECT_NOT_THEIRS", "SUBJECT_MISMATCH", "REQUEST_WINDOW_TOO_LONG", "REQUEST_NOT_YET_VALID", "REQUEST_EXPIRED", "ALREADY_COUNTERSIGNED"] as const) {
    expect(ERROR_MESSAGES[code].length).toBeGreaterThan(10);
  }
  expect(new Set(Object.values(ERROR_MESSAGES)).size).toBe(Object.values(ERROR_MESSAGES).length);
});
