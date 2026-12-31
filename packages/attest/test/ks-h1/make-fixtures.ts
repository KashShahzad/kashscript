// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// Makes WS-7's three kinds of file (Indorania, apps/site-indorania/scripts/checker-ghosts.json) with generated practice keys,
// ONCE: signatures are random, so running this again makes other files, and the tests read the committed ones.
//   bun test/ks-h1/make-fixtures.ts            (from packages/attest; refuses to overwrite)
// Every private key stays in memory and is gone when this ends.

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { bundleOf, person, phone, type Made } from "./shapes";

const OUT = join(import.meta.dir, "fixtures");

async function three(): Promise<Record<string, { readonly must: "no" | "both"; readonly made: Made }>> {
  // 1. A phone signs the record; the other key its one signature fits is written beside it; a third key asks; the phone accepts.
  const s1 = await phone();
  const r1 = await person();
  // 2. A key signs the record and accepts; a key nobody holds, made of a point and a number, carries a signature of its own; a third asks.
  const s2 = await person();
  const r2 = await person();
  // 3. Two parties really sign — the asker, and a phone that accepts — and keys nobody holds are written beside them.
  const a3 = await person();
  const b3 = await phone();
  return {
    "one-key-and-a-key-nobody-holds": { must: "no", made: await bundleOf({ requester: r1, signers: [s1], acceptors: [s1], ghosts: ["twin"] }) },
    "one-key-and-another-nobody-holds": { must: "no", made: await bundleOf({ requester: r2, signers: [s2], acceptors: [s2], ghosts: ["nobody"] }) },
    "two-parties-and-keys-nobody-holds": { must: "both", made: await bundleOf({ requester: a3, signers: [a3, b3], acceptors: [b3], ghosts: ["twin", "nobody"] }, b3) },
  };
}

const made = await three();
mkdirSync(OUT, { recursive: true });
const expected: Record<string, unknown> = {};
for (const [name, { must, made: m }] of Object.entries(made)) {
  const file = join(OUT, `${name}.json`);
  if (existsSync(file)) throw new Error(`${file} exists — the fixtures are made once; delete them on purpose to make new ones`);
  writeFileSync(file, `${JSON.stringify(m.bundle, null, 2)}\n`);
  expected[name] = { must, requester: m.requester, signed: m.signed, ghosts: m.ghosts, countersigner: m.countersigner ?? null };
}
writeFileSync(join(OUT, "expected.json"), `${JSON.stringify(expected, null, 2)}\n`);
console.log(`wrote ${Object.keys(made).length} files and expected.json to ${OUT}`);
