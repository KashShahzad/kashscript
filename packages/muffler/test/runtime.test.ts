/**
 * What this runtime cannot do is said of the runtime (KS-B3). A binding read in a moment without memory, or on a runtime
 * that has no Ed25519, was not judged: a good binding is never answered as one that does not hold, and a record that came
 * in such a moment is never skipped as an invalid one.
 */

import { describe, expect, it } from "bun:test";
import { join } from "node:path";
import { untoldOfAnAlgorithmUnder, untoldUnder } from "../../attest/test/helpers/catches";
import { saidLacking } from "../../attest/test/helpers/no-algorithm";
import { refusing, untrueOf } from "../../attest/test/helpers/no-room";
import { createOrgBindingRecord, mintOrgIdentity, verifyOrgBindingRecord } from "../src/identity";
import { MufflerIndexer, type FirehoseMessage } from "../src/indexer";
import { MemoryRecordSink } from "../src/sinks/memory";
import { EXAMPLE, exampleRefiner } from "./example-lexicons";

const ATPROTO = "did:plc:abc123karavan";

describe("a moment without memory", () => {
  it("says nothing of a binding: it holds, or the runtime's own error comes through", async () => {
    const org = await mintOrgIdentity();
    const record = await createOrgBindingRecord(org.keyPair, ATPROTO, "2026-07-05T00:00:00.000Z");
    expect(await untrueOf({ verifyOrgBindingRecord: () => verifyOrgBindingRecord(record, org.did, ATPROTO) })).toEqual({});
  });

  it("does not skip the record that came in it: the run stops before that record's place is saved, and the next run reads it", async () => {
    const message: FirehoseMessage = { kind: "commit", seq: 1, did: "did:plc:karavan", ops: [{ action: "create", collection: EXAMPLE.profile, rkey: "self", record: { displayName: "Karavan Tours" } }] };
    const run = async (sink: MemoryRecordSink) => {
      const errors: unknown[] = [];
      const firehose = { async *events(cursor: number | null) { if (cursor === null || message.seq > cursor) yield message; } };
      await new MufflerIndexer({ firehose, sink, refiner: exampleRefiner(), onError: (e) => void errors.push(e) }).run();
      return errors;
    };
    const { asked } = await refusing(0, () => run(new MemoryRecordSink()));
    expect(asked).toBeGreaterThan(0);
    for (let nth = 1; nth <= asked; nth++) {
      const sink = new MemoryRecordSink();
      const errors: unknown[] = [];
      await refusing(nth, async () => void errors.push(...(await run(sink))));
      expect([nth, errors.map(String), sink.size, sink.cursorValue]).toEqual([nth, ["RangeError: Out of memory"], 0, null]);
      expect([await run(sink), sink.size, sink.cursorValue]).toEqual([[], 1, 1]);
    }
  });
});

describe("an algorithm the runtime does not have", () => {
  it("says nothing of a binding", async () => {
    const org = await mintOrgIdentity();
    const record = await createOrgBindingRecord(org.keyPair, ATPROTO, "2026-07-05T00:00:00.000Z");
    expect(await saidLacking("Ed25519", () => verifyOrgBindingRecord(record, org.did, ATPROTO))).toBe("ALG_UNAVAILABLE");
    expect(await saidLacking("P-256", () => verifyOrgBindingRecord(record, org.did, ATPROTO))).toBe(true);
  });
});

describe("the source", () => {
  const SRC = join(import.meta.dir, "..", "src");
  /** Each `catch` that asks nothing of the runtime, by its file and what stands first in it, and why it need not. */
  const LEFT: Readonly<Record<string, string>> = {
    "indexer.ts: if (err instanceof RefineError) {": "skips a record its rules refuse, and throws every other error",
    "indexer.ts: this.onError(err, message);": "stops the run and saves no place, whatever the error, so the record is read again",
  };

  it("no `catch` takes what the runtime cannot do for a fault of what it reads, but the ones named here with their reason", () => {
    expect(untoldUnder(SRC)).toEqual(Object.keys(LEFT).sort());
    expect(untoldOfAnAlgorithmUnder(SRC)).toEqual(Object.keys(LEFT).sort());
  });
});
