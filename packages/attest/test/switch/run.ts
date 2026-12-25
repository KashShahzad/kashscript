/**
 * KS-B1 — every conformance case of attest's (`specs/tck/presentation@1` and `status-list@1`, and
 * `specs/attestation/tck/` but the decision's shape, which is predicate's), run through this package's own functions as
 * its case tests run them, with each answer kept whole. `switch.test.ts` bundles this file both ways.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkAttestation, checkDeclaredDecision, checkMandate, openRecordCommitment, verifyDeclaredDecision } from "../../src/attestation";
import { boundOf, chanceAtMost, drawPositions, drawSeed, itemDigestOf, itemTree } from "../../src/batch";
import { hexToBytes } from "../../src/chain";
import { parseEnvelope } from "../../src/dsse";
import { makeKeyResolver, recordIdOf, verifyStatusList, verifyTrustList } from "../../src/holder";
import { verifySdJwt } from "../../src/sd-jwt";
import { answers } from "./compare";

/** A case file's members are read as each kind's own test reads them; nothing here judges them. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Loose = any;

export async function run(specs: string): Promise<Record<string, unknown>> {
  const read = (...p: string[]): Loose => JSON.parse(readFileSync(join(specs, ...p, "cases.json"), "utf8"));
  const tck = (folder: string): Loose => read("attestation", "tck", folder);
  const { all, keep } = answers();
  const enc = new TextEncoder();
  const keysOf = (keys: Record<string, string>) => makeKeyResolver(new Map(), new Map(Object.entries(keys).map(([id, hex]) => [id, hexToBytes(hex)])));

  const presented = read("tck", "presentation@1");
  for (const c of presented.cases) {
    const options = { resolveKey: keysOf(presented.keys), nowSec: presented.at };
    await keep(`presentation@1 · ${c.name}`, () =>
      verifySdJwt(c.token, c.presented ? { ...options, requireKeyBinding: true, audience: presented.audience, nonce: presented.nonce } : { ...options, requireKeyBinding: false }));
  }

  const lists = read("tck", "status-list@1");
  for (const c of lists.cases) await keep(`status-list@1 · ${c.name}`, () => verifyStatusList(c.list, { resolveKey: keysOf(lists.keys), nowSec: lists.at }));

  const copies = tck("attestation-copy@1");
  for (const c of copies.cases) {
    const copy = copies.copies[c.copy];
    await keep(`attestation-copy@1 · ${c.name}`, () => openRecordCommitment({ sd: copy.sd, disclosures: c.disclosures, ...(c.artefactSha256 !== undefined ? { artefactSha256: c.artefactSha256 } : {}) }));
  }
  for (const p of copies.pairs) {
    for (const which of [p.a, p.b]) {
      const copy = copies.copies[which];
      await keep(`attestation-copy@1 · ${p.name} · ${which}`, () => openRecordCommitment({ sd: copy.sd, disclosures: [copy.preimages.record], artefactSha256: copy.record }));
    }
  }

  for (const c of tck("batch-chance@1").cases) {
    await keep(`batch-chance@1 · ${c.name}`, () => ({ chance: chanceAtMost(c.size, c.short, c.sample, c.found), bound: boundOf({ size: c.size, sample: c.sample, found: c.found, alpha: c.alpha }) }));
  }
  for (const c of tck("batch-draw@1").cases) {
    await keep(`batch-draw@1 · ${c.name}`, async () => {
      const seed = await drawSeed(c.sealDigest, c.blockHash);
      return { seed, positions: await drawPositions(seed, c.size, c.sample) };
    });
  }
  for (const c of tck("batch-items@1").cases) {
    await keep(`batch-items@1 · ${c.name}`, async () => {
      const digests = await Promise.all((c.items as string[]).map((t) => itemDigestOf(enc.encode(t))));
      const tree = await itemTree(c.salt, digests);
      return { digests, leaves: tree.leaves, root: tree.root, paths: (c.paths as { position: number }[]).map((p) => tree.path(p.position)) };
    });
  }

  for (const c of tck("decision.declared@1").cases) await keep(`decision.declared@1 · ${c.name}`, () => checkDeclaredDecision(c.body, c.listed === undefined ? {} : { listed: c.listed }));
  const signed: Loose = JSON.parse(readFileSync(join(specs, "attestation", "tck", "decision.declared@1", "records.json"), "utf8"));
  for (const c of signed.cases) {
    await keep(`decision.declared@1/records · ${c.name}`, async () => {
      const trustLists = await Promise.all(((c.trustLists ?? []) as Loose[]).map((l) => verifyTrustList(l, { pinnedPublishers: [...(c.pinnedPublishers ?? [])], nowSec: c.at })));
      const answer = await verifyDeclaredDecision(c.record, {
        resolveKey: (keyid) => (Object.hasOwn(c.keys, keyid) ? hexToBytes(c.keys[keyid]) : null),
        trustLists,
        nowSec: c.at,
        ...(c.receipt !== undefined ? { receipt: { record: c.receipt } } : {}),
      });
      const recordId = c.recordId === undefined ? undefined : await recordIdOf({ kind: "dsse", value: typeof c.record === "string" ? parseEnvelope(c.record) : c.record });
      return { trustLists, answer, recordId };
    });
  }

  for (const folder of ["kash.attestation@1.0.0", "kash.attestation@1.1.0"]) for (const c of tck(folder).cases) await keep(`${folder} · ${c.name}`, () => checkAttestation(c.body));
  for (const c of tck("kash.mandate@1.0.0").cases) await keep(`kash.mandate@1.0.0 · ${c.name}`, () => checkMandate(c.body));
  return all;
}
