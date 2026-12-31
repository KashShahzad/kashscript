/**
 * KS-A1c (ADR-0050's note *KS-A1c* of 2026-12-24): how deep a stranger's JSON may nest.
 *
 * JSON sets no limit on nesting, and RFC 8259 §9 lets a reader set one: "An implementation may set limits on the
 * maximum depth of nesting." attest's is 64 levels, so how far a value is walked is this reader's choice and never the
 * sender's. A level is one object or array open inside another, and the outermost is the first.
 *
 * Every token here is signed, by keys made for the test: a stranger can sign with a key of their own.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deriveDid, generateKeyPair, signEvent, type KashKeyPair } from "@kashscript/identity-core";
import { verifyCountersignBundle, type CountersignBundle } from "../src/countersign";
import { bytesToBase64Url, signRaw } from "../src/ed25519";
import { validateAsk, verifySessionReceipt } from "../src/exchange";
import { makeKeyResolver, recordIdOf, verifyHeldRecord, verifyHolderExport, type HeldRecord, type HeldRecordReport, type HolderExport, type HolderExportReport } from "../src/holder";
import { buildCohortClaim, validateCohortClaim } from "../src/profiles";
import { jwkOf, linkabilityBetween, sharedValues, verifySdJwt, type SdJwtReport } from "../src/sd-jwt";
import { verifyKeyClaim, type KeyClaim } from "../src/succession";

/** The bound, written out: a test that took it from the source would hold for any number. */
const DEEPEST = 64;
/** Far past it. */
const FAR = 100 * DEEPEST;
/** The most CPU time an answer may take. Generous, and far under what a walk that the sender steers can take. */
const AT_ONCE_MS = 2_000;

const T = 1_790_294_400;
const DAY = 86_400;
const AUD = "did:web:verifier.practice.invalid";
const NONCE = "ks-a1c-nesting-000001";
const resolveKey = makeKeyResolver(new Map(), new Map());
const enc = new TextEncoder();
const b64 = (text: string): string => bytesToBase64Url(enc.encode(text));
const digestOf = async (s: string): Promise<string> => bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));

/** The answer, and that it came at once, by this process's own CPU time: a busy machine slows a clock, and not that. */
async function atOnce<A>(ask: () => Promise<A> | A): Promise<A> {
  const before = process.cpuUsage();
  const answer = await ask();
  const { user, system } = process.cpuUsage(before);
  expect((user + system) / 1_000).toBeLessThan(AT_ONCE_MS);
  return answer;
}

/** JSON text of a value nested `n` levels, as objects and as lists. */
type Nest = (n: number) => string;
const SHAPES: Readonly<Record<string, Nest>> = {
  objects: (n) => `${'{"a":'.repeat(n)}1${"}".repeat(n)}`,
  lists: (n) => `${"[".repeat(n)}1${"]".repeat(n)}`,
};
/** A value inside others, each a level, deeper than an engine's own stack goes, and made without one. */
function deepIn(shape: string, value: unknown): unknown {
  let made = value;
  for (let i = 0; i < 30_000; i++) made = shape === "lists" ? [made] : { a: made };
  return made;
}
const ENDLESS: Readonly<Record<string, unknown>> = Object.fromEntries(Object.keys(SHAPES).map((shape) => [shape, deepIn(shape, 1)]));

type Place = readonly (string | number)[];
/** Every place in a value, the first of a list standing for the rest. */
function* places(value: unknown, at: Place = []): Generator<Place> {
  if (typeof value !== "object" || value === null) return;
  for (const [step, inner] of Array.isArray(value) ? value.slice(0, 1).entries() : Object.entries(value)) {
    yield [...at, step];
    yield* places(inner, [...at, step]);
  }
}
/** The value, with another in one of its places. */
function put(value: unknown, [step, ...rest]: Place, other: unknown): unknown {
  if (step === undefined) return other;
  if (Array.isArray(value)) return value.map((v: unknown, i) => (i === step ? put(v, rest, other) : v));
  const held = value as Record<string, unknown>;
  return { ...held, [step]: put(held[step], rest, other) };
}

let issuer: KashKeyPair;
let holder: KashKeyPair;
beforeAll(async () => {
  [issuer, holder] = await Promise.all([generateKeyPair(), generateKeyPair()]);
});

/** A compact JWS over two JSON texts, as they are written. */
async function jws(header: string, payload: string, k: KashKeyPair): Promise<string> {
  const head = `${b64(header)}.${b64(payload)}`;
  return `${head}.${bytesToBase64Url(await signRaw(enc.encode(head), k.privateKey, k.publicKey))}`;
}
/** Members added to a header or a payload: JSON text that begins with a comma. */
interface Added {
  readonly header?: string;
  readonly payload?: string;
}
async function credential(added: Added, disclosures: readonly string[] = []): Promise<string> {
  const own = `"iss":"${deriveDid(issuer.publicKey)}","iat":${T},"exp":${T + DAY},"vct":"https://practice.invalid/vct/nesting/1","cnf":${JSON.stringify({ jwk: jwkOf(holder.publicKey) })},"_sd_alg":"sha-256"`;
  const jwt = await jws(`{"alg":"EdDSA","typ":"dc+sd-jwt"${added.header ?? ""}}`, `{${own}${added.payload ?? ""}}`, issuer);
  return `${jwt}~${disclosures.map((d) => `${d}~`).join("")}`;
}
/** The credential presented: bound to its holder's key, this audience and this nonce. */
async function presented(token: string, added: Added = {}): Promise<string> {
  const payload = `{"iat":${T},"aud":"${AUD}","nonce":"${NONCE}","sd_hash":"${await digestOf(token)}"${added.payload ?? ""}}`;
  return token + (await jws(`{"alg":"EdDSA","typ":"kb+jwt"${added.header ?? ""}}`, payload, holder));
}
const read = (token: string): Promise<SdJwtReport> =>
  token.endsWith("~") ? verifySdJwt(token, { resolveKey, requireKeyBinding: false, nowSec: T }) : verifySdJwt(token, { resolveKey, requireKeyBinding: true, audience: AUD, nonce: NONCE, nowSec: T });

/** A disclosure of a claim, or of a list's element where `name` is null, over its value's JSON text. */
let salts = 0;
const disclosure = (name: string | null, value: string): string => b64(`["salt-${++salts}",${name === null ? "" : `"${name}",`}${value}]`);
/** `n` disclosures, outermost first, each one's value holding the next one's digest `times` over. */
async function chain(n: number, times = 1): Promise<readonly string[]> {
  const made = [disclosure(null, "1")];
  while (made.length < n) {
    const next = `{"...":"${await digestOf(made[0]!)}"}`;
    made.unshift(disclosure(null, `[${Array.from({ length: times }, () => next).join(",")}]`));
  }
  return made;
}
const ofChain = async (made: readonly string[]): Promise<string> => credential({ payload: `,"deep":[{"...":"${await digestOf(made[0]!)}"}]` }, made);

/** The places a value may be nested in a token, each given the levels it must reach, its own surroundings counted. */
const PLACES: Readonly<Record<string, (levels: number, nest: Nest) => Promise<string>>> = {
  "the issuer's header": (n, nest) => credential({ header: `,"deep":${nest(n - 1)}` }),
  "the issuer's payload": (n, nest) => credential({ payload: `,"deep":${nest(n - 1)}` }),
  "a disclosed claim": async (n, nest) => {
    const d = disclosure("deep", nest(n - 1));
    return credential({ payload: `,"_sd":["${await digestOf(d)}"]` }, [d]);
  },
  "a disclosed element of a list": async (n, nest) => {
    const d = disclosure(null, nest(n - 2));
    return credential({ payload: `,"deep":[{"...":"${await digestOf(d)}"}]` }, [d]);
  },
  "the key binding's header": async (n, nest) => presented(await credential({}), { header: `,"deep":${nest(n - 1)}` }),
  "the key binding's payload": async (n, nest) => presented(await credential({}), { payload: `,"deep":${nest(n - 1)}` }),
};
/** What a refusal says: the one code, the bound, and nothing of the token. */
function refused(r: SdJwtReport, where: string): void {
  expect({ where, ok: r.ok, reason: r.reason, nothingRead: r.claims === null && r.disclosed.length === 0 }).toEqual({ where, ok: false, reason: "MALFORMED_SD_JWT", nothingRead: true });
  expect(r.notes.join(" ")).toContain(`more than ${DEEPEST} levels`);
}

describe("an SD-JWT nested past 64 levels is MALFORMED_SD_JWT", () => {
  test("wherever it nests: at the bound it reads, and one level more is refused", async () => {
    for (const [place, make] of Object.entries(PLACES)) {
      for (const [shape, nest] of Object.entries(SHAPES)) {
        const where = `${place}, ${shape}`;
        const at = await read(await make(DEEPEST, nest));
        expect({ where, ok: at.ok, reason: at.reason }).toEqual({ where, ok: true, reason: null });
        refused(await read(await make(DEEPEST + 1, nest)), where);
      }
    }
  });

  test("at the bound every level of a claim is there, in the clear or disclosed", async () => {
    for (const place of ["the issuer's payload", "a disclosed claim"]) {
      for (const nest of Object.values(SHAPES)) {
        expect((await read(await PLACES[place]!(DEEPEST, nest))).claims?.deep).toEqual(JSON.parse(nest(DEEPEST - 1)));
      }
    }
  });

  test("disclosures that hold one another nest as what they make does: no number of small ones adds up past the bound", async () => {
    // The payload and its list are two levels, and each disclosure but the last, a plain value, is one more.
    const at = await read(await ofChain(await chain(DEEPEST - 1)));
    expect({ reason: at.reason, disclosed: at.disclosed.length }).toEqual({ reason: null, disclosed: DEEPEST - 1 });
    refused(await read(await ofChain(await chain(DEEPEST))), "one disclosure more");
  });

  test("far past the bound: a report, at once, and never a throw", async () => {
    for (const [place, make] of Object.entries(PLACES)) {
      for (const [shape, nest] of Object.entries(SHAPES)) {
        const token = await make(FAR, nest);
        refused(await atOnce(() => read(token)), `${place}, ${shape}`);
      }
    }
    const token = await ofChain(await chain(200));
    refused(await atOnce(() => read(token)), "disclosures");
  });
});

describe("a digest met a second time", () => {
  test("ends the reading there (RFC 9901 §7.1 step 4): what it names is never opened again, so mentions cannot multiply", async () => {
    const token = await ofChain(await chain(21, 2));
    const r = await atOnce(() => read(token));
    expect({ ok: r.ok, reason: r.reason, claims: r.claims }).toEqual({ ok: false, reason: "DUPLICATE_DIGEST", claims: null });
  });
});

describe("what a digest may name (RFC 9901 §7.1 step 3.c)", () => {
  test("in an object, a claim with a name of its own; in a list, an element without one; anything else is INVALID_DISCLOSURE", async () => {
    const inObject = async (d: string): Promise<string> => credential({ payload: `,"_sd":["${await digestOf(d)}"]` }, [d]);
    const inList = async (d: string): Promise<string> => credential({ payload: `,"list":[{"...":"${await digestOf(d)}"}]` }, [d]);
    const [claim, element] = [disclosure("town", '"Karimabad"'), disclosure(null, '"Karimabad"')];
    expect([(await read(await inObject(claim))).claims?.town, (await read(await inList(element))).claims?.list]).toEqual(["Karimabad", ["Karimabad"]]);
    const refusedAs: Readonly<Record<string, string>> = {
      "a list's element, in an object": await inObject(element),
      "a claim, in a list": await inList(claim),
      "a claim named _sd": await inObject(disclosure("_sd", "[]")),
      "a claim named ...": await inObject(disclosure("...", '"x"')),
      "an _sd that is no list": await credential({ payload: ',"_sd":"x"' }),
    };
    for (const [what, token] of Object.entries(refusedAs)) expect({ what, reason: (await read(token)).reason }).toEqual({ what, reason: "INVALID_DISCLOSURE" });
  });
});

describe("where a disclosure landed", () => {
  test("each path is its own, whole, and unchanged by what was read after it", async () => {
    const [inner, sibling] = [disclosure(null, '{"c":1}'), disclosure(null, "2")];
    const outer = disclosure("b", `[{"...":"${await digestOf(inner)}"},0,{"...":"${await digestOf(sibling)}"}]`);
    const last = disclosure("z", '"after"');
    const token = await credential({ payload: `,"a":{"_sd":["${await digestOf(outer)}"]},"_sd":["${await digestOf(last)}"]` }, [inner, sibling, outer, last]);
    const r = await read(token);
    expect({ reason: r.reason, a: r.claims?.a, z: r.claims?.z }).toEqual({ reason: null, a: { b: [{ c: 1 }, 0, 2] }, z: "after" });
    expect(r.disclosed).toEqual([
      { path: ["a", "b", 0], value: { c: 1 } },
      { path: ["a", "b", 2], value: 2 },
      { path: ["a", "b"], value: [{ c: 1 }, 0, 2] },
      { path: ["z"], value: "after" },
    ]);
  });
});

describe("what two presentations share", () => {
  test("of a token nested past the bound, nothing is walked: it is treated as linked, and its parts are compared whole", async () => {
    for (const nest of Object.values(SHAPES)) {
      const [a, d, plain] = [await PLACES["the issuer's payload"]!(FAR, nest), await PLACES["a disclosed claim"]!(FAR, nest), await credential({})];
      for (const [one, other] of [[a, plain], [plain, a], [d, plain], [plain, d]] as const) {
        expect(await atOnce(() => linkabilityBetween(one, other))).toEqual([{ kind: "issuer-signature", note: "unparseable — treat as linked" }]);
      }
      expect(await atOnce(() => sharedValues(a, a))).toEqual([{ value: a.split("~")[0]!, inA: ["issuer"], inB: ["issuer"] }]);
      // A disclosure and a key binding are walked too, and are held to it too.
      expect((await atOnce(() => sharedValues(d, d))).filter((s) => s.inA.includes("disclosure[0]")).length).toBe(1);
      const kb = await PLACES["the key binding's payload"]!(FAR, nest);
      expect((await atOnce(() => sharedValues(kb, kb))).filter((s) => s.inA.includes("kb")).length).toBe(1);
    }
  });
});

/* ── what a wallet holds and exports ───────────────────────────────────── */

const vector = (...at: readonly string[]): unknown => JSON.parse(readFileSync(join(import.meta.dir, "vectors", ...at), "utf8"));
const exported = (): HolderExport => vector("holder", "holder-export.v1.json") as HolderExport;
const PUBLISHER = "did:kash:CJyXiKAaH3EeBHm4ympbXJPBNE4JoTuA4QYVvRS5u3CT";
const readExport = (e: unknown): Promise<HolderExportReport> => verifyHolderExport(e, { pinnedPublishers: [PUBLISHER], nowSec: T });
const readHeld = (artifact: unknown, manifest: unknown = null): Promise<HeldRecordReport> =>
  verifyHeldRecord({ artifact, manifest } as HeldRecord, { resolveKey, trustLists: [], statusLists: [], revocations: [], nowSec: T, exportedAtUnix: null });
const malformed = (r: HeldRecordReport): readonly string[] => r.reasons.filter((x) => x.startsWith("MALFORMED"));
const ofKind = (kind: string): HeldRecord => exported().records.find((r) => r.artifact.kind === kind)!;

describe("a held record nested past 64 levels", () => {
  test("its artifact is MALFORMED_ARTIFACT, and has no id, since naming it would walk it; at the bound it reads and has one", async () => {
    for (const [shape, nest] of Object.entries(SHAPES)) {
      // The event is the first level, and its body the second.
      const event = async (levels: number) => {
        const [header, body] = [{ typ: "practice.note", iss: deriveDid(issuer.publicKey) }, { deep: JSON.parse(nest(levels - 2)) as unknown }];
        return { kind: "kash-event", value: { header, body, signature: await signEvent(header, body, issuer.privateKey) } };
      };
      const [atBound, past] = [await event(DEEPEST), await event(DEEPEST + 1)];
      const [read, unread] = [await readHeld(atBound, ofKind("kash-event").manifest), await readHeld(past, ofKind("kash-event").manifest)];
      expect({ shape, signed: read.signatureOk, malformed: malformed(read), id: read.recordId }).toEqual({ shape, signed: true, malformed: [], id: await recordIdOf(atBound) });
      expect({ shape, signed: unread.signatureOk, malformed: malformed(unread), id: unread.recordId }).toEqual({ shape, signed: false, malformed: ["MALFORMED_ARTIFACT"], id: "" });
      expect(unread.notes.join(" ")).toContain(`more than ${DEEPEST} levels`);
    }
  });

  test("however deep it goes, and wherever: a report, at once, and never a throw", async () => {
    for (const endless of Object.values(ENDLESS)) {
      for (const kind of ["kash-event", "countersign-bundle"]) {
        const { artifact, manifest } = ofKind(kind);
        const value = artifact.value as object;
        for (const nestedIn of [endless, { ...value, more: endless }, ...Object.keys(value).map((k) => ({ ...value, [k]: endless }))]) {
          expect(malformed(await atOnce(() => readHeld({ kind, value: nestedIn }, manifest)))).toEqual(["MALFORMED_ARTIFACT"]);
        }
      }
      const { reasons, notes } = await atOnce(() => readHeld({ kind: endless, value: 1 }, ofKind("dsse").manifest));
      expect([reasons[0], notes[0]]).toEqual(["MALFORMED_ARTIFACT", "its kind is not a string"]);
    }
  });

  test("of an envelope, only what DSSE defines is looked at: a member it does not define may nest as it likes, and is still no part of the record (KS-A1b)", async () => {
    const { artifact, manifest } = ofKind("dsse");
    const plain = await readHeld(artifact, manifest);
    for (const endless of Object.values(ENDLESS)) {
      expect(await atOnce(() => readHeld({ ...artifact, value: { ...(artifact.value as object), more: endless } }, manifest))).toEqual(plain);
    }
  });

  test("its manifest is MALFORMED_MANIFEST, and at the bound it is compared as any other", async () => {
    const { artifact, manifest } = ofKind("indus-token");
    for (const nest of Object.values(SHAPES)) {
      const withStatus = (levels: number) => readHeld(artifact, { ...manifest, status: { deep: JSON.parse(nest(levels - 2)) as unknown } });
      const [read, unread] = [await withStatus(DEEPEST), await withStatus(DEEPEST + 1)];
      expect([malformed(read), read.reasons.includes("MANIFEST_STATUS_MISMATCH")]).toEqual([[], true]);
      expect([malformed(unread), unread.reasons.includes("MANIFEST_STATUS_MISMATCH")]).toEqual([["MALFORMED_MANIFEST"], false]);
    }
    for (const endless of Object.values(ENDLESS)) {
      for (const member of [{ status: { deep: endless } }, { more: endless }]) expect(malformed(await atOnce(() => readHeld(artifact, { ...manifest, ...member })))).toEqual(["MALFORMED_MANIFEST"]);
    }
  });
});

describe("a holder's export with something nested past 64 levels in it", () => {
  test("one such record never stops the rest of a wallet from being judged (AU-3, A7-04)", async () => {
    const e = exported();
    const plain = await readExport(e);
    expect(plain.ok).toBe(true);
    for (const endless of Object.values(ENDLESS)) {
      const { artifact, manifest } = ofKind("kash-event");
      const r = await atOnce(() => readExport({ ...e, records: [{ manifest, artifact: { ...artifact, value: endless } }, ...e.records] }));
      expect(r.reasons).toEqual(["RECORD_INVALID"]);
      expect(malformed(r.records[0]!)).toEqual(["MALFORMED_ARTIFACT"]);
      expect(r.records.slice(1)).toEqual([...plain.records]);
    }
  });

  test("whatever else in the file nests, wherever: a report, at once, and never a throw", async () => {
    // Its records have their own tests above, and the inside of a key claim its own below.
    const e = { ...exported(), records: [] };
    const shapes = Object.values(ENDLESS);
    for (const [i, at] of [...places(e)].filter((p) => p.length <= 3).entries()) {
      const r = await atOnce(() => readExport(put(e, at, shapes[i % shapes.length])));
      expect({ at, reports: Array.isArray(r.reasons) }).toEqual({ at, reports: true });
    }
  });

  test("a private key in the clear is found however deep it lies", async () => {
    for (const shape of Object.keys(SHAPES)) {
      const r = await atOnce(() => readExport({ ...exported(), more: deepIn(shape, { privateKeyHex: "a sample, no key" }) }));
      expect(r.reasons).toEqual(["PLAINTEXT_PRIVATE_KEY"]);
      expect(r.notes.filter((n) => n.startsWith("private key material outside the encrypted backup, at $.more") && n.endsWith(".privateKeyHex"))).toHaveLength(1);
    }
  });

  test("where a private key lies is said as before: the first in the file's order, by its path, or by the outermost envelope around it", async () => {
    const e = exported();
    const envelope = { payloadType: "x", payload: "", signatures: [] };
    const jwk = { kty: "OKP", crv: "Ed25519", x: "AA", d: "AA" };
    const places: readonly (readonly [string, object])[] = [
      ["$.more.privateKey", { more: { privateKey: "a sample, no key" } }],
      ["$.more[1][0].secretKey", { more: [{ seed: null }, [{ secretKey: "a sample, no key" }], { masterSeed: "a sample, no key" }] }],
      ["$.more.d", { more: jwk }],
      ["$.more.keys[0].d", { more: { keys: [jwk], seed: "a sample, no key" } }],
      ["$.more.seed", { more: { seed: "a sample, no key", keys: [jwk] } }],
      ["$.more.encryptedKeyBackup.seed", { encryptedKeyBackup: { seed: "a sample, no key" }, more: { encryptedKeyBackup: { seed: "a sample, no key" } } }],
      ["$.more.list[0], in a member DSSE does not define", { more: { list: [{ ...envelope, a: { ...envelope, seed: "a sample, no key" } }] } }],
      ["$.more, in a member DSSE does not define", { more: { ...envelope, seed: "a sample, no key" } }],
      ["$.seed", { seed: envelope }],
    ];
    for (const [place, added] of places) {
      const { notes } = await readExport({ ...e, ...added });
      expect(notes.filter((n) => n.startsWith("private key"))).toEqual([`private key material outside the encrypted backup, at ${place}`]);
    }
    const none = await readExport({ ...e, encryptedKeyBackup: { seed: "a sample, no key" }, more: [{ seed: null, kty: "OKP", x: "AA" }, { d: "AA" }] });
    expect(none.reasons).toEqual(["MALFORMED_BACKUP"]);
  });
});

/* ── the other readers that answer with a report ───────────────────────── */

describe("the other readers that answer with a report, past the same 64 levels", () => {
  interface Reader {
    /** What it reads, as its maker made it. */
    readonly sample: object;
    /** What it answers of a value that is none of its own. */
    readonly malformed: string;
    /** The first code it answers with, or null, and its words. */
    readonly read: (value: unknown) => Promise<readonly [string | null, string]>;
  }
  const readers = (): Readonly<Record<string, Reader>> => {
    const did = deriveDid(issuer.publicKey);
    return {
      "a countersign bundle": {
        sample: vector("held-honest", "client-sign-off.bundle.json") as object,
        malformed: "MALFORMED_BUNDLE",
        read: async (v) => {
          const { reason, notes } = await verifyCountersignBundle(v as CountersignBundle);
          return [reason, notes.join(" ")];
        },
      },
      "a session receipt": {
        sample: vector("exchange", "session-receipt-complete.v1.json") as object,
        malformed: "MALFORMED_RECEIPT",
        read: async (v) => {
          const { faults, notes } = await verifySessionReceipt(v, { nowSec: T });
          return [faults[0]?.fault ?? null, notes.join(" ")];
        },
      },
      "a key claim": {
        sample: exported().keySuccession[0]!,
        malformed: "MALFORMED_CLAIM",
        read: async (v) => {
          const { reason, notes } = await verifyKeyClaim(v as KeyClaim);
          return [reason, notes.join(" ")];
        },
      },
      "an ask": {
        sample: vector("exchange", "asks", "valid.json") as object,
        malformed: "SHAPE",
        read: async (v) => {
          const [first] = validateAsk(v).violations;
          return [first?.rule ?? null, first?.message ?? ""];
        },
      },
      "a cohort claim": {
        sample: buildCohortClaim({
          holderDid: deriveDid(holder.publicKey),
          teacherOrgDid: did,
          stationDid: PUBLISHER,
          syllabus: { id: `${did}/syllabus/nesting`, version: "1.0", hash: "0".repeat(64) },
          finishedAt: "2026-06-30T12:00:00.000Z",
          expiresAt: "2027-06-30T12:00:00.000Z",
        }),
        malformed: "NOT_A_COHORT_RECORD",
        read: async (v) => {
          const [first] = validateCohortClaim(v).violations;
          return [first?.code ?? null, first?.message ?? ""];
        },
      },
    };
  };

  test("each gives its own answer for what it cannot read; at the bound it reads", async () => {
    for (const [what, { sample, malformed, read }] of Object.entries(readers())) {
      expect({ what, reads: (await read(sample))[0] }).toEqual({ what, reads: null });
      for (const nest of Object.values(SHAPES)) {
        // A member it does not know: ignored, or refused by its name, and neither for how it nests.
        const withMore = (levels: number) => read({ ...sample, more: JSON.parse(nest(levels - 1)) as unknown });
        expect({ what, at: await withMore(DEEPEST) }).toEqual({ what, at: await read({ ...sample, more: 1 }) });
        const [code, words] = await withMore(DEEPEST + 1);
        expect({ what, code, says: words.includes(`more than ${DEEPEST} levels`) }).toEqual({ what, code: malformed, says: true });
      }
    }
  });

  test("however deep it goes, and wherever: that answer, at once, and never a throw", async () => {
    for (const [what, { sample, malformed, read }] of Object.entries(readers())) {
      for (const at of [["more"], ...places(sample)]) {
        // An envelope's entry that is no signature is no part of it (KS-A1b), so there the answer is the envelope's own.
        const noSignature = at.includes("signatures") && (at[0] === "subject" || at[0] === "events");
        for (const endless of Object.values(ENDLESS)) {
          const [code] = await atOnce(() => read(put(sample, at, endless)));
          expect({ what, at, code }).toEqual({ what, at, code: noSignature ? code : malformed });
        }
      }
    }
  });

  test("of the envelopes in them, only what DSSE defines is looked at (KS-A1b)", async () => {
    const { "a countersign bundle": bundle, "a session receipt": session } = readers();
    for (const endless of Object.values(ENDLESS)) {
      for (const [{ sample, read }, at] of [[bundle!, ["subject", "more"]], [session!, ["events", 0, "more"]]] as const) {
        expect(await atOnce(() => read(put(sample, at, endless)))).toEqual(await read(sample));
      }
    }
  });
});

test("the bound, and the question whether a value nests past it, are attest's to give: a dependant asks and never writes the number again (KS-B2)", async () => {
  for (const entry of ["../src/index", "../src/holder"]) {
    const { DEEPEST_JSON, nestsTooDeep } = (await import(entry)) as { readonly DEEPEST_JSON?: unknown; readonly nestsTooDeep?: (value: unknown) => boolean };
    const deep = (levels: number): boolean | undefined => nestsTooDeep?.(JSON.parse(SHAPES.lists!(levels)));
    expect({ entry, bound: DEEPEST_JSON, at: deep(DEEPEST), past: deep(DEEPEST + 1) }).toEqual({ entry, bound: DEEPEST, at: false, past: true });
  }
});
