/**
 * KS-W2 step 6: practice says practice. Three things make an acceptance a practice one: the record says so, a pinned
 * list puts the host's key at grade 0, or this wallet's own keys are practice keys. The view says it before the person
 * signs, the result carries it, and `check` marks what was kept, all three by one rule.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import type { DsseEnvelope } from "@kashscript/attest/dsse";
import { DEFAULT_COPY as copy, fill } from "../src/index";
import { accepted, aPhone, askFor, bundleOf, party, recordOf, refusal, stay, WORK, type Party, type Phone } from "./ks-w2-host";

let host: Party;
let record: DsseEnvelope;
beforeAll(async () => {
  host = await party();
  record = await recordOf(host);
});

const listedAt = async (p: Phone, grade: 0 | 1) => p.wallet.trust.add(await p.publisher.list([{ did: host.did, label: "The garden guesthouse", dsts: [WORK], grade }]));

/** The view, then the result, then what `check` says of the record kept, for one receipt of the host's. */
async function walked(p: Phone, about: DsseEnvelope = record) {
  await p.wallet.proof.set(host.did, "on");
  const request = await askFor(host, about);
  const view = await p.wallet.countersign.open(request, about);
  const done = await accepted(p, view);
  return { request, view, done, bundle: bundleOf(done.body), checked: await p.wallet.check((await p.wallet.records.get(done.slot))!.artifact.value) };
}

const saidOnce = (words: readonly string[], sentence: string): boolean => words.filter((w) => w === sentence).length === 1;
const saysPractice = (words: readonly string[]): boolean => words.some((w) => [copy.checkPractice, copy.grade0, copy.rootPractice].includes(w));

describe("practice, said before the signature and kept with the record", () => {
  test("nothing of it is said of a real host's record accepted with a real key", async () => {
    const p = await aPhone({ seed: "no practice" });
    await listedAt(p, 1);
    const { view, done, checked } = await walked(p);
    expect([view.practice, done.practice, checked.practice]).toEqual([false, false, false]);
    expect([view.words, checked.words].map(saysPractice)).toEqual([false, false]);
  });

  test("a record that says so", async () => {
    const p = await aPhone({ seed: "the record says so" });
    const { view, done, checked } = await walked(p, await recordOf(host, stay({ practice: true })));
    expect([view.practice, done.practice, checked.practice]).toEqual([true, true, true]);
    for (const { words } of [view, checked]) {
      expect(saidOnce(words, copy.checkPractice)).toBe(true);
      expect(words).not.toContain(copy.rootPractice);
    }
  });

  test("a host whose key a pinned list puts at grade 0: a one-time key is for practice only", async () => {
    const p = await aPhone({ seed: "grade 0" });
    await listedAt(p, 0);
    const { view, done, checked } = await walked(p);
    expect([view.practice, done.practice, checked.practice]).toEqual([true, true, true]);
    expect(view.words).toEqual([fill(copy.checkListed, { name: "The garden guesthouse" }), copy.classCounterparty, copy.grade0, copy.checkPractice]);
    expect(checked.words).toEqual([copy.checkSignedByBoth, ...view.words]);
    // The host's own signature alone is as much practice as what a person adds to it.
    expect(await p.wallet.check(record)).toMatchObject({ state: "signed", practice: true });
  });

  test("this wallet's own practice keys, whoever the host is", async () => {
    const p = await aPhone({ seed: "practice keys", strength: "practice" });
    await listedAt(p, 1);
    const { request, view, done, bundle, checked } = await walked(p);
    expect([view.practice, done.practice, checked.practice]).toEqual([true, true, true]);
    for (const { words } of [view, checked]) expect(words.slice(-2)).toEqual([copy.checkPractice, copy.rootPractice]);

    // Nothing of it is in what was signed, so another wallet, or a stranger's checker, cannot say it.
    expect(JSON.stringify(bundle).toLowerCase()).not.toContain("practice");
    const another = await aPhone({ seed: "another wallet" });
    expect(await another.wallet.check(bundle)).toMatchObject({ state: "signed-by-both", practice: false });
    // And found again, after the app was closed, it still says so.
    expect((await (await p.reopen()).countersign.signed(request))?.practice).toBe(true);
  });

  test("a key made in a practice chip is a practice key, whatever holds the rest", async () => {
    const p = await aPhone({ seed: "a practice chip", chip: true });
    const { view, done, checked } = await walked(p);
    expect([view.practice, done.practice, checked.practice]).toEqual([true, true, true]);
    expect(view.words).toContain(copy.rootPractice);
  });

  test("practice keys mark only what they accepted: not the host's own record, nor one someone else accepted", async () => {
    const p = await aPhone({ seed: "only its own", strength: "practice" });
    expect(await p.wallet.check(record)).toMatchObject({ state: "signed", practice: false });
    const another = await aPhone({ seed: "someone else" });
    const { bundle } = await walked(another);
    expect(await p.wallet.check(bundle)).toMatchObject({ state: "signed-by-both", practice: false });
  });

  test("nor what only names one of them: an acceptance no key signed, or a bundle with none to read", async () => {
    const p = await aPhone({ seed: "only named", strength: "practice" });
    const { bundle } = await walked(p);
    const [theirs] = bundle.acceptances;
    const forged = { ...bundle, acceptances: [{ ...theirs!, body: { ...theirs!.body, signedAtUnix: theirs!.body.signedAtUnix + 1 } }] };
    const { acceptances: _left, ...none } = bundle;
    for (const odd of [forged, none]) expect(await p.wallet.check(odd)).toMatchObject({ state: "doesnt-match", practice: false });
  });

  test("a locked wallet still checks, and cannot say which keys are its own", async () => {
    const p = await aPhone({ seed: "locked", strength: "practice" });
    const { bundle } = await walked(p);
    p.wallet.lock();
    expect(await p.wallet.check(bundle)).toMatchObject({ state: "signed-by-both", practice: false, listed: false });
  });

  test("a list that says it between the reading and the yes: what the person was shown is no longer so", async () => {
    const p = await aPhone({ seed: "said meanwhile" });
    await p.wallet.proof.set(host.did, "on");
    const request = await askFor(host, record);
    const view = await p.wallet.countersign.open(request, record);
    expect(view.practice).toBe(false);
    await listedAt(p, 0);
    expect(await refusal(() => p.wallet.countersign.accept(view))).toBe("REQUEST_INVALID");
    expect(await p.wallet.records.list()).toEqual([]);

    const again = await p.wallet.countersign.open(request, record);
    expect(again.practice).toBe(true);
    expect((await accepted(p, again)).practice).toBe(true);
  });
});
