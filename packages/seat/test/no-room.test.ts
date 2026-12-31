/**
 * KS-B2 — a runtime that has no room for a moment has said nothing of the passkey, the entry or the evidence it was
 * reading. Each reader of a seat is asked, on the first good conformance case of its kind, with one of its asks for
 * memory refused, each in turn: it answers exactly as it does with room, or the runtime's own error comes through as
 * itself. A good passkey is never refused, and a row a seat signed is never one it did not.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { untoldUnder } from "../../attest/test/helpers/catches.ts";
import { refusedInTurn } from "../../attest/test/helpers/no-room.ts";
import { bodyOf, checkAssertion, checkEvidence, checkRegistration, establishmentOfUserHandle, ledgerChainOf, passkeyOfCose, readHead, rowHashOf, rowInHead, signedBy } from "../src/index.ts";

const { cases } = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "..", "specs", "tck", "seat@2", "cases.json"), "utf8")) as {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly cases: readonly { readonly kind: string; readonly valid: boolean; readonly input: any }[];
};
/** The input of the first good case of a kind (§11.3). */
const good = (kind: string) => cases.find((c) => c.kind === kind && c.valid)!.input;

test("a moment without memory: each reader answers as it does with room, or lets the refusal through", async () => {
  const [signed, cose, handle, entry, row, made, touch, head, inside, whole] = ["signed-by", "seat-key", "user-handle", "entry-id", "row-hash", "registration", "assertion", "head", "inclusion", "evidence"].map(good);
  const calls: Readonly<Record<string, () => unknown>> = {
    signedBy: () => signedBy(signed.envelope, signed.key),
    passkeyOfCose: () => passkeyOfCose(cose.credentialId, cose.cose),
    establishmentOfUserHandle: () => establishmentOfUserHandle(handle.handle),
    bodyOf: () => bodyOf(entry.envelope),
    rowHashOf: () => rowHashOf(row.entry, { sessionId: ledgerChainOf(row.establishment), stepIndex: row.stepIndex, hostKey: row.hostKey, claimedAt: row.claimedAt, previousHash: row.previousHash, signature: row.signature }),
    checkRegistration: () => checkRegistration(made.registration, made.challenge, { origin: made.origin, rpId: made.rpId }),
    checkAssertion: () => checkAssertion(touch.assertion, touch.passkey, touch.challenge, { origin: touch.origin, rpId: touch.rpId }),
    readHead: () => readHead(head.envelope, head.hostKey),
    rowInHead: () => rowInHead(inside.rowHash, inside.index, inside.head, inside.path),
    checkEvidence: () => checkEvidence(whole.evidence, whole.shown, whole.madeBy, whole.ctx, whole.held, whole.declared ?? {}),
  };
  const untrue: Record<string, readonly string[]> = {};
  for (const [name, call] of Object.entries(calls)) {
    const walk = await refusedInTurn(call, (said) => said.slice(0, 200));
    if (walk.asks === 0 || walk.through === 0) untrue[name] = [`of ${walk.asks} asks refused, none came through`];
    else if (walk.untrue.length > 0) untrue[name] = walk.untrue;
  }
  expect(untrue).toEqual({});
}, 120_000);

describe("the source", () => {
  /** Each `catch` that does not ask `rethrowIfOutOfRoom` first, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    'webauthn.ts: if (e instanceof Error && e.message === "RS256_PASSKEY") return { credentialId: reg.credentialId, alg: "ES256", cose: reg.publicKeyCose, did: "" };': "takes one kind of error and throws every other",
  };

  test("no `catch` takes any error for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(join(import.meta.dir, "..", "src"))).toEqual(Object.keys(LEFT).sort());
  });
});
