/** KS-W1: a practice professional body's door, a provider of the receipts it reads, and a person who holds enough of them. */

import { verifyTrustList } from "@kashscript/attest/holder";
import { issueSdJwt, jwkOf } from "@kashscript/attest/sd-jwt";
import { DECISION_VCT } from "@kashscript/predicate";
import { cpdRule, PRACTICE_VCT, registerPracticeTypes } from "@kashscript/predicate/fixtures";
import { createHeadlessWallet, PracticeDesk, PracticeIssuer, PracticeNetwork, PracticePublisher, PRACTICE_T0, type HeadlessOptions } from "../src/headless";
import type { HttpRequest, HttpResponse, Transport } from "../src/platform";

const DAY = 86_400;
const iso = (t: number): string => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
export const OWN_WORD = { ownWord: { declaration: { declared: true } } } as const;

export async function practiceDoor(seed: string, opts: Partial<Pick<HeadlessOptions, "hardwareSigning" | "batchSize">> = {}) {
  registerPracticeTypes();
  const clock = { t: PRACTICE_T0 };
  const now = () => clock.t;
  const net = new PracticeNetwork();
  const publisher = await PracticePublisher.create(now);
  const provider = await PracticeIssuer.create({
    origin: "https://cpd.practice.invalid",
    name: "A practice CPD provider",
    now,
    extra: {
      hours: {
        vct: PRACTICE_VCT.cpdRecord,
        issue: async ({ holder, now: t, context, signer }) =>
          issueSdJwt({
            header: { kid: signer.did },
            claims: { iss: signer.did, iat: t - (t % DAY), exp: t + 365 * DAY, vct: PRACTICE_VCT.cpdRecord, cnf: { jwk: jwkOf(holder) }, practice: true },
            sdProperties: context as Record<string, unknown>,
            decoys: 2,
            signer,
          }),
      },
    },
  });
  const desk = await PracticeDesk.create({ origin: "https://body.practice.invalid", name: "A practice professional body", now });
  const other = await PracticeDesk.create({ origin: "https://other-body.practice.invalid", name: "Another practice body", now });
  for (const h of [provider, desk, other]) net.mount(h.origin, h.handler);
  const list = await publisher.list([
    { did: provider.did, label: provider.name, dsts: [PRACTICE_VCT.cpdRecord] },
    { did: desk.did, label: desk.name, dsts: [DECISION_VCT] },
    { did: other.did, label: other.name, dsts: [DECISION_VCT] },
  ]);
  const report = await verifyTrustList(list, { pinnedPublishers: [publisher.did], nowSec: now() });
  for (const d of [desk, other]) {
    d.trustLists = [report];
    await d.publish(cpdRule({ body: d.did, providerList: `${publisher.did}#${report.listId}` }, { dates: { published: iso(PRACTICE_T0 - 10 * DAY), renewBy: iso(PRACTICE_T0 + 300 * DAY), endsAt: iso(PRACTICE_T0 + 700 * DAY) } }));
  }
  /** Set to change, delay or refuse what goes out; null lets everything through. */
  const wire: { on: Transport | null } = { on: null };
  const transport: Transport = (req) => (wire.on === null ? net.transport(req) : wire.on(req));
  const person = await createHeadlessWallet({ practice: true, seed, now, transport, pinnedPublishers: [publisher.did], ...opts });
  await person.wallet.trust.add(list);
  await person.wallet.proof.set(provider.origin, "on", provider.name);
  for (const [recordId, hours] of [["a", 70], ["b", 60]] as const) {
    const context = { recordId, hours, structured: true, completedOn: iso(PRACTICE_T0 - 100 * DAY).slice(0, 10) };
    const r = await person.wallet.receive.accept(await person.wallet.receive.open(provider.offer(["hours"], context)));
    if (r.status !== "stored") throw new Error(`receive: ${r.status}`);
  }
  /** Open the door's request and say yes; what goes out and comes back passes through `through`. */
  const send = async (through: ((req: HttpRequest, inner: Transport) => Promise<HttpResponse>) | null = null) => {
    const view = await person.wallet.doors.open(await desk.request());
    wire.on = through === null ? null : (req) => through(req, net.transport);
    try {
      return await person.wallet.doors.send(view, OWN_WORD);
    } finally {
      wire.on = null;
    }
  };
  return { clock, net, publisher, provider, desk, other, person, wallet: person.wallet, wire, send };
}
