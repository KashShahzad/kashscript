/**
 * tck.test.ts — the conformance cases of specs/module-manifest.md §10, run through this package (OS-11 (2/2), ADR-0041).
 *
 * The cases in specs/tck/module-manifest@2/ were written by a generator that imports none of this code, from the
 * specification alone. Each case is compared as §10.4 says: its verdict; when it is refused, the stage the check stopped
 * at (every fault label must belong to it); and, when the case names one, the exact path of a problem. The stages are
 * found by running §6.2's stages with the package's own exports, and a signed case must also agree with
 * `checkSignedManifest` itself, verdict and problems alike. The comparison is shown to bite: a checker that accepts
 * everything, one that refuses everything, one that stops at the wrong stage and one that names the wrong path each fail.
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type DsseEnvelope, verifyEnvelope } from "@kashscript/attest/dsse";
import { resolveVerificationKey } from "@kashscript/attest/signing";
import {
  checkSignedManifest,
  checkWordsHashes,
  type Language,
  lintManifest,
  MANIFEST_FORMAT,
  MANIFEST_FORMAT_3,
  MANIFEST_FORMATS,
  MANIFEST_PAYLOAD_TYPE,
  type Manifest,
  readInForce,
  readManifest,
  readWordsDoc,
  type Words,
  type WordsDoc,
  wordsHash,
  wordsTableOf,
} from "../src/index.ts";

const DIR = join(import.meta.dir, "..", "..", "..", "specs", "tck", "module-manifest@2");

type Docs = Readonly<Record<Language, WordsDoc>>;
interface Other {
  readonly manifest: Manifest;
  readonly words: Docs;
}
interface Case {
  readonly name: string;
  readonly kind: "signed" | "manifest" | "in-force" | "words-doc";
  /** Each kind's input, read by that kind's own runner below (§10.3). */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly input: any;
  readonly valid: boolean;
  readonly faults: readonly string[];
  readonly at?: string;
}
const TEXT = readFileSync(join(DIR, "cases.json"), "utf8");
const FILE = JSON.parse(TEXT) as { readonly format: string; readonly cases: readonly Case[] };

/** §10.2: each stage and the labels that belong to it. */
const STAGES = {
  envelope: ["envelope"],
  payload: ["payload"],
  reader: ["reader"],
  key: ["key"],
  trusted: ["trusted"],
  signature: ["signature"],
  words: ["words-doc", "words-hash"],
  "words-table": ["words-table"],
  lint: [...Array.from({ length: 15 }, (_, i) => `lint-${i + 1}`), "refs", "readers", "totals", "refusals", "words-written", "rows", "offers", "boundary", "signs", "does", "state-guard", "follows", "engine", "exports", "names"],
  "in-force": ["in-force"],
} as const satisfies Record<string, readonly string[]>;
type Stage = keyof typeof STAGES;

/** Where a check stopped (null: it accepted), its problems, and the labels when the runner can tell them apart. */
interface Outcome {
  readonly stage: Stage | null;
  readonly problems: readonly string[];
  readonly labels?: readonly string[];
}
const ACCEPTED: Outcome = { stage: null, problems: [] };

function othersOf(input: { readonly others: readonly Other[] }): { readonly others: Manifest[]; readonly othersWords: Words } {
  const others = input.others.map((o) => o.manifest);
  const othersWords = Object.assign({}, ...input.others.map((o) => (wordsTableOf(o.words) as { readonly words?: Words }).words)) as Words;
  return { others, othersWords };
}

/** §6.2's stages 7 to 9, which both kinds of manifest share. */
async function fromTheWords(m: Manifest, input: { readonly words: Docs; readonly inForce: unknown; readonly others: readonly Other[] }): Promise<Outcome> {
  const hashes = await checkWordsHashes(m, input.words);
  if (hashes.length > 0) return { stage: "words", problems: hashes };
  const table = wordsTableOf(input.words);
  if (!table.ok) return { stage: "words-table", problems: table.problems };
  const { others, othersWords } = othersOf(input);
  const lints = lintManifest(m, { others, words: table.words, othersWords, inForce: readInForce(input.inForce) });
  return lints.length > 0 ? { stage: "lint", problems: lints } : ACCEPTED;
}

/** §6.2, stage by stage, with the package's exports and attest's. */
async function signedStages(input: { readonly envelope: DsseEnvelope; readonly words: Docs; readonly trusted: readonly string[]; readonly inForce: unknown; readonly others: readonly Other[] }): Promise<Outcome> {
  const env = input.envelope;
  if (env.payloadType !== MANIFEST_PAYLOAD_TYPE || !Array.isArray(env.signatures) || env.signatures.length !== 1) return { stage: "envelope", problems: ["a manifest is one envelope of its own type, signed once"] };
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(env.payload), (c) => c.charCodeAt(0))));
  } catch {
    return { stage: "payload", problems: ["the envelope does not hold JSON"] };
  }
  const read = readManifest(value, MANIFEST_FORMATS);
  if (!read.ok) return { stage: "reader", problems: read.problems };
  const keyid = env.signatures[0]!.keyid;
  if (read.manifest.publisher !== keyid || resolveVerificationKey(keyid) === null) return { stage: "key", problems: ["a manifest is signed by the self-certifying key its publisher names"] };
  if (!input.trusted.includes(keyid)) return { stage: "trusted", problems: ["its publisher is not one this release trusts: a valid signature by a stranger's key is still a stranger's manifest (R3)"] };
  const verdict = await verifyEnvelope(env, (k) => resolveVerificationKey(k));
  if (!verdict.ok || !verdict.verifiedKeyids.includes(keyid)) return { stage: "signature", problems: ["the publisher's signature does not verify"] };
  return fromTheWords(read.manifest, input);
}

async function manifestStages(input: { readonly manifest: unknown; readonly words: Docs; readonly inForce: unknown; readonly others: readonly Other[] }): Promise<Outcome> {
  const read = readManifest(input.manifest, MANIFEST_FORMATS);
  if (!read.ok) return { stage: "reader", problems: read.problems };
  return fromTheWords(read.manifest, input);
}

function inForceStage(input: { readonly table: unknown }): Outcome {
  try {
    readInForce(input.table);
    return ACCEPTED;
  } catch (e) {
    return { stage: "in-force", problems: [String(e)] };
  }
}

async function wordsDocStage(input: { readonly doc: unknown; readonly hash: string }): Promise<Outcome> {
  const read = readWordsDoc(input.doc);
  if (!read.ok) return { stage: "words", problems: read.problems, labels: ["words-doc"] };
  if ((await wordsHash(read.doc)) !== input.hash) return { stage: "words", problems: ["the document's hash is not the one given"], labels: ["words-hash"] };
  return ACCEPTED;
}

async function outcomeOf(c: Case): Promise<Outcome> {
  switch (c.kind) {
    case "signed":
      return signedStages(c.input);
    case "manifest":
      return manifestStages(c.input);
    case "in-force":
      return inForceStage(c.input);
    case "words-doc":
      return wordsDocStage(c.input);
  }
}

const pathOf = (problem: string): string => {
  const i = problem.indexOf(": ");
  return i < 0 ? problem : problem.slice(0, i);
};

/** §10.4: every way a checker's outcome departs from the case. Empty when it conforms. */
function departures(c: Case, o: Outcome): string[] {
  const out: string[] = [];
  if ((o.stage === null) !== c.valid) out.push(`the case is ${c.valid ? "valid" : "invalid"}; the checker ${o.stage === null ? "accepted it" : `stopped at ${o.stage}`}`);
  if (!c.valid && o.stage !== null) {
    const labels: readonly string[] = STAGES[o.stage];
    for (const f of c.faults) if (!labels.includes(f)) out.push(`"${f}" is not a label of the stage "${o.stage}"`);
    if (o.labels !== undefined && [...o.labels].sort().join() !== [...c.faults].sort().join()) out.push(`the labels are ${o.labels.join(", ")}, not ${c.faults.join(", ")}`);
    if (c.at !== undefined && !o.problems.some((p) => pathOf(p) === c.at)) out.push(`no problem is reported at "${c.at}"`);
  }
  return out;
}

describe("the conformance cases (specs/tck/module-manifest@2)", () => {
  test("the file is the format's: unique names, the four kinds, and a fault for every refusal", () => {
    expect(FILE.format).toBe(MANIFEST_FORMAT);
    expect(new Set(FILE.cases.map((c) => c.name)).size).toBe(FILE.cases.length);
    expect([...new Set(FILE.cases.map((c) => c.kind))].sort()).toEqual(["in-force", "manifest", "signed", "words-doc"]);
    for (const c of FILE.cases) {
      expect({ name: c.name, faults: c.valid ? c.faults.length === 0 : c.faults.length > 0 }).toEqual({ name: c.name, faults: true });
      if (c.at !== undefined) expect({ name: c.name, at: c.valid }).toEqual({ name: c.name, at: false });
    }
  });

  test("every lint, every stage of a signed manifest and both words labels are exercised", () => {
    const used = new Set(FILE.cases.flatMap((c) => c.faults));
    const needed = [...Array.from({ length: 15 }, (_, i) => `lint-${i + 1}`), "envelope", "payload", "reader", "key", "trusted", "signature", "words-doc", "words-hash", "words-table", "in-force", "rows", "offers", "boundary", "signs", "does", "state-guard", "follows", "engine", "exports", "names"];
    expect(needed.filter((l) => !used.has(l))).toEqual([]);
  });

  test("the acts in force decide: a table refuses at lints 9 and 13 what passes with none, and a valid case carries a table", () => {
    const withTable = (c: Case): boolean => c.input?.inForce !== undefined && (Object.keys(c.input.inForce.classes ?? {}).length > 0 || (c.input.inForce.confirmed ?? []).length > 0);
    expect(FILE.cases.some((c) => !c.valid && c.faults.includes("lint-9") && withTable(c))).toBe(true);
    expect(FILE.cases.some((c) => !c.valid && c.faults.includes("lint-13") && withTable(c))).toBe(true);
    expect(FILE.cases.some((c) => c.valid && withTable(c))).toBe(true);
  });

  for (const c of FILE.cases) {
    test(`${c.kind} · ${c.name}`, async () => {
      const o = await outcomeOf(c);
      expect(departures(c, o)).toEqual([]);
      if (c.kind === "signed") {
        const { others, othersWords } = othersOf(c.input);
        const real = await checkSignedManifest(c.input.envelope, { words: c.input.words, trusted: c.input.trusted, formats: MANIFEST_FORMATS, inForce: readInForce(c.input.inForce), others, othersWords });
        expect(real.ok).toBe(o.stage === null);
        if (!real.ok) expect(real.problems).toEqual(o.problems);
      }
    });
  }
});

describe("the comparison bites", () => {
  const all = FILE.cases;
  const invalid = all.filter((c) => !c.valid);
  const valid = all.filter((c) => c.valid);

  test("a checker that accepts everything fails every invalid case", () => {
    expect(invalid.length).toBeGreaterThan(0);
    expect(invalid.filter((c) => departures(c, ACCEPTED).length > 0).length).toBe(invalid.length);
  });

  test("a checker that refuses everything fails every valid case", () => {
    expect(valid.length).toBeGreaterThan(0);
    const refuses: Outcome = { stage: "lint", problems: ["acts: refused"] };
    expect(valid.filter((c) => departures(c, refuses).length > 0).length).toBe(valid.length);
  });

  test("a checker that stops at the wrong stage fails every refused case", async () => {
    for (const c of invalid) {
      const right = await outcomeOf(c);
      const wrong = (Object.keys(STAGES) as Stage[]).find((s) => s !== right.stage && !c.faults.some((f) => (STAGES[s] as readonly string[]).includes(f)))!;
      expect({ name: c.name, bites: departures(c, { stage: wrong, problems: right.problems }).length > 0 }).toEqual({ name: c.name, bites: true });
    }
  });

  test("a checker that names the wrong path fails every case that names one", async () => {
    const named = invalid.filter((c) => c.at !== undefined);
    expect(named.length).toBeGreaterThan(0);
    for (const c of named) {
      const right = await outcomeOf(c);
      const moved = right.problems.map((p) => `elsewhere: ${p}`);
      expect({ name: c.name, bites: departures(c, { ...right, problems: moved }).length > 0 }).toEqual({ name: c.name, bites: true });
    }
  });
});

/** The second format's cases (§13.7), run and compared by the same code. */
const DIR_3 = join(DIR, "..", "module-manifest@3");
const TEXT_3 = readFileSync(join(DIR_3, "cases.json"), "utf8");
const FILE_3 = JSON.parse(TEXT_3) as typeof FILE;

describe("the second format's conformance cases (specs/tck/module-manifest@3)", () => {
  test("the file is the format's: unique names, and a fault for every refusal", () => {
    expect(FILE_3.format).toBe(MANIFEST_FORMAT_3);
    expect(new Set(FILE_3.cases.map((c) => c.name)).size).toBe(FILE_3.cases.length);
    expect(FILE_3.cases.length).toBeGreaterThan(60);
    for (const c of FILE_3.cases) expect({ name: c.name, faults: c.faults.length > 0 }).toEqual({ name: c.name, faults: !c.valid });
  });

  for (const c of FILE_3.cases) {
    test(`${c.kind} · ${c.name}`, async () => {
      const o = await outcomeOf(c);
      expect(departures(c, o)).toEqual([]);
      if (c.kind === "signed") {
        const real = await checkSignedManifest(c.input.envelope, { words: c.input.words, trusted: c.input.trusted, formats: MANIFEST_FORMATS, inForce: readInForce(c.input.inForce), others: [], othersWords: {} });
        expect(real.ok).toBe(c.valid);
      }
      // A refusal is the change's alone: nothing else of the case is refused, but what one change breaks twice.
      if (o.stage === "lint" && c.at !== undefined) expect(o.problems.filter((p) => pathOf(p) !== c.at && !p.startsWith("totals.") && !p.startsWith("views."))).toEqual([]);
    });
  }

  test("the seed its one label derives is in no text of it", () => {
    const seed = createHash("sha256").update("module-manifest/3 conformance cases").digest();
    for (const s of [seed.toString("hex"), seed.toString("base64"), seed.toString("base64url")]) expect(TEXT_3.includes(s)).toBe(false);
  });
});

describe("no case holds private key material", () => {
  test("no member is named for a private key, and no text is a PEM private key", () => {
    const found: string[] = [];
    const walk = (v: unknown, at: string): void => {
      if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${at}[${i}]`));
      else if (v !== null && typeof v === "object") {
        for (const [k, x] of Object.entries(v)) {
          if (/^(d|priv|private|privateKey|secret|seed|scalar|sk)$/i.test(k)) found.push(`${at}.${k}`);
          walk(x, `${at}.${k}`);
        }
      } else if (typeof v === "string" && /PRIVATE KEY/.test(v)) found.push(at);
    };
    walk(FILE, "$");
    expect(found).toEqual([]);
  });

  test("no seed the generator derives appears: the SHA-256 of each of its string literals, in hex, base64 or base64url, alone or as a PKCS#8 key", () => {
    const generator = readFileSync(join(DIR, "make-cases.mjs"), "utf8");
    const literals = new Set([...generator.matchAll(/"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? ""));
    expect(literals.size).toBeGreaterThan(10);
    const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
    const leaks: string[] = [];
    for (const literal of literals) {
      const seed = createHash("sha256").update(literal, "utf8").digest();
      const der = Buffer.concat([PKCS8_ED25519, seed]);
      for (const form of [seed.toString("hex"), seed.toString("base64"), seed.toString("base64url").replace(/=+$/, ""), der.toString("base64"), der.toString("hex")]) {
        if (TEXT.includes(form)) leaks.push(`${JSON.stringify(literal)} → ${form.slice(0, 12)}…`);
      }
    }
    expect(leaks).toEqual([]);
  });
});
