/**
 * OS-11 (2/2), ADR-0041: the module manifest's and the seat's names in the registry. Six domain-separation tags join
 * DST_REGISTRY (two DSSE types, the ledger's two leaves, and the sign-in statement's two tags in a new family,
 * `tagged-hash`). The format ids those bytes carry join a second list, FORMAT_REGISTRY, which `isRegisteredDst` never
 * reads, so a trust list cannot name a format id as a DST. Both lists are append-only: every row registered in
 * 0.3.0-alpha.8 stays as it was, in its order.
 */
import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deriveDid, generateKeyPair } from "@kashscript/identity-core";
import { DST_REGISTRY, FORMAT_REGISTRY, isRegisteredDst, isRegisteredFormat, lookupDst, lookupFormat, type DstEntry } from "../src/dst";
import { signEnvelope } from "../src/dsse";
import { DST_TRUST_LIST, signTrustList, TRUST_LIST_FORMAT, verifyTrustList, type TrustListPayload } from "../src/holder";

const MANIFEST = "oreoasis → @kashscript/module-manifest";
const SEAT = "oreoasis → @kashscript/seat";

const DSTS: readonly (readonly [string, DstEntry["family"], string])[] = [
  ["application/vnd.kash.module-manifest+json", "dsse-type", MANIFEST],
  ["application/vnd.kash.seat-request+json", "dsse-type", SEAT],
  ["kash-seat-part-v1\n", "tagged-hash", SEAT],
  ["kash-seat-statement-v1\n", "tagged-hash", SEAT],
  ["kash-ledger-row-v1\n", "merkle-leaf", SEAT],
  ["kash-ledger-head-v1\n", "merkle-leaf", SEAT],
];

/** Oreoasis ROADMAP's one list (OS-11 (1/2), step 7), the first forms the seat's device still holds, and OS-3k's versions. */
const FORMATS: readonly (readonly [string, string])[] = [
  ["module-manifest/2", MANIFEST],
  ["words/1", MANIFEST],
  ["procedure-steps/1", MANIFEST],
  ["seat-sign-in/2", SEAT],
  ["seat-register/2", SEAT],
  ["challenge/2", SEAT],
  ["seat-request/1", SEAT],
  ["seat-evidence/2", SEAT],
  ["seat-evidence/1", SEAT],
  ["ledger-entry/2", SEAT],
  ["/log/ledger", SEAT],
  ["work-mandate/1", SEAT],
  ["ledger-export-request/1", SEAT],
  ["ledger-entry/1", SEAT],
  ["seat-sign-in/1", SEAT],
  ["seat-register/1", SEAT],
  ["challenge/1", SEAT],
  ["audit-line/1", "oreoasis"],
  ["seat-export/1", "oreoasis"],
  ["ledger-witnesses/1", "oreoasis"],
  ["prepared/1", "oreoasis"],
  ["helper-key/1", "oreoasis"],
  ["model-acceptance/1", "oreoasis"],
  ["model-recording/1", "oreoasis"],
];

/** A product's name, which no tag or id may carry (`kash` alone is the protocol's own prefix, `vnd.kash`, `did:kash`). */
const PRODUCTS = ["oreoasis", "duedale", "indusland", "indorania", "kashscript", "kashverse", "chakor", "hudhud", "neuron", "sabaat", "safeer", "suroor", "maktub", "rahmat", "caravan", "kumak"];

describe("OS-11 (2/2): the manifest's and the seat's domain-separation tags", () => {
  it("registers each of the six once, with its family and its owner, and none reserved", () => {
    for (const [tag, family, owner] of DSTS) {
      expect(DST_REGISTRY.filter((e) => e.tag === tag)).toHaveLength(1);
      const e = lookupDst(tag);
      expect({ tag, family: e?.family, owner: e?.owner, reserved: e?.reserved }).toEqual({ tag, family, owner, reserved: undefined });
    }
  });

  it("holds the two tagged hashes as the only rows of the new family", () => {
    expect(DST_REGISTRY.filter((e) => e.family === "tagged-hash").map((e) => e.tag)).toEqual(["kash-seat-part-v1\n", "kash-seat-statement-v1\n"]);
  });

  it("keeps every row registered in 0.3.0-alpha.8 unchanged and in its order: the registry only appends", () => {
    const before = JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "dst-registry-0.3.0-alpha.8.json"), "utf8")) as { entries: DstEntry[] };
    expect(before.entries.length).toBe(55);
    const tags = new Set(before.entries.map((e) => e.tag));
    const now = DST_REGISTRY.filter((e) => tags.has(e.tag)).map((e) => ({ tag: e.tag, owner: e.owner, family: e.family, kind: e.kind, ...(e.reserved === undefined ? {} : { reserved: e.reserved }) }));
    expect(now).toEqual(before.entries);
  });
});

describe("OS-11 (2/2): the format ids, in a list of their own", () => {
  it("registers each id once, with its owner", () => {
    for (const [id, owner] of FORMATS) {
      expect(FORMAT_REGISTRY.filter((e) => e.id === id)).toHaveLength(1);
      expect(isRegisteredFormat(id)).toBe(true);
      expect(lookupFormat(id)?.owner).toBe(owner);
      expect((lookupFormat(id)?.kind ?? "").length).toBeGreaterThan(20);
    }
    // Registered since this prompt, each held by its own test: BK-0's book names (test/book-names.test.ts), and the manifest's second format (OS-M1).
    const SINCE = ["book/1", "/log/book", "book-outline/1", "book-whole/1", "module-manifest/3"];
    expect(FORMAT_REGISTRY.map((e) => e.id).sort()).toEqual([...FORMATS.map(([id]) => id), ...SINCE].sort());
  });

  it("marks seat-evidence/1 refused, and no other id", () => {
    expect(FORMAT_REGISTRY.filter((e) => e.refused === true).map((e) => e.id)).toEqual(["seat-evidence/1"]);
    expect(lookupFormat("seat-evidence/2")?.refused).toBeUndefined();
  });

  it("is never read as a DST: no format id is a registered tag, and no tag a format id", () => {
    for (const e of FORMAT_REGISTRY) {
      expect(isRegisteredDst(e.id)).toBe(false);
      expect(lookupDst(e.id)).toBeNull();
    }
    for (const e of DST_REGISTRY) expect(isRegisteredFormat(e.tag)).toBe(false);
    expect(isRegisteredFormat("made-up/9")).toBe(false);
    expect(lookupFormat("made-up/9")).toBeNull();
  });

  it("cannot be changed at run time: the list and each entry are frozen", () => {
    expect(Object.isFrozen(FORMAT_REGISTRY)).toBe(true);
    for (const e of FORMAT_REGISTRY) expect(Object.isFrozen(e)).toBe(true);
    expect(() => (FORMAT_REGISTRY as unknown as { push: (x: unknown) => void }).push({ id: "x/1", owner: "x", kind: "x" })).toThrow();
  });
});

describe("OS-11 (2/2): no name carries a product", () => {
  it("names no product in any tag or id added here", () => {
    for (const name of [...DSTS.map(([tag]) => tag), ...FORMATS.map(([id]) => id)]) {
      for (const p of PRODUCTS) expect({ name, product: name.toLowerCase().includes(p) }).toEqual({ name, product: false });
    }
  });
});

describe("OS-11 (2/2): a trust list names DSTs, never format ids", () => {
  const T = 1_800_000_000;
  const DAY = 86_400;
  async function listNaming(dsts: string[]) {
    const pub = await generateKeyPair();
    const did = deriveDid(pub.publicKey);
    const issuer = deriveDid((await generateKeyPair()).publicKey);
    const payload: TrustListPayload = {
      format: TRUST_LIST_FORMAT,
      listId: "sample-list",
      version: 1,
      publisher: did,
      issuedAtUnix: T - 10,
      validFromUnix: T - DAY,
      validUntilUnix: T + DAY,
      floor: { version: "VISION §4 draft, 2026-10-18" },
      issuers: [{ issuerId: issuer, label: "An issuer (sample)", keys: [], dsts, validFromUnix: T - DAY, validUntilUnix: T + DAY }],
    };
    const signer = { keyid: did, privateKey: pub.privateKey, publicKey: pub.publicKey };
    return { payload, signer, pinned: [did] };
  }

  it("accepts a list naming the manifest's and the seat's DSSE types", async () => {
    const { payload, signer, pinned } = await listNaming(["application/vnd.kash.module-manifest+json", "application/vnd.kash.seat-request+json"]);
    const report = await verifyTrustList(await signTrustList(payload, signer), { pinnedPublishers: pinned, nowSec: T });
    expect(report.reason).toBeNull();
    expect(report.ok).toBe(true);
  });

  it("refuses a format id named as a DST: the publisher's side will not sign it, and a list signed by hand fails as TRUST_LIST_UNREGISTERED_DST", async () => {
    for (const id of ["seat-sign-in/2", "module-manifest/2", "seat-evidence/1"]) {
      const { payload, signer, pinned } = await listNaming([id]);
      await expect(signTrustList(payload, signer)).rejects.toThrow(/TRUST_LIST_UNREGISTERED_DST/);
      const byHand = await signEnvelope(payload, DST_TRUST_LIST, signer, { canonical: true });
      expect({ id, reason: (await verifyTrustList(byHand, { pinnedPublishers: pinned, nowSec: T })).reason }).toEqual({ id, reason: "TRUST_LIST_UNREGISTERED_DST" });
    }
  });
});
