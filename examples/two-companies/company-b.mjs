// Company B, on its own machine, with its own key. It signs only what it agreed to.
//   bun company-b.mjs name                                        B's name, to give to A
//   bun company-b.mjs answer <from-a.json> <agreed pages> <record.json>
import { verifyEnvelope } from "@kashscript/attest/dsse";
import { makeKeyResolver } from "@kashscript/attest/holder";
import { acceptCountersignRequest, assembleCountersignBundle } from "@kashscript/identity-server/countersign";
import { key, read, write } from "./keys.mjs";

const [command, from, agreed, out] = process.argv.slice(2);
const b = await key();

if (command === "name") console.log(b.did);

if (command === "answer") {
  const { subject, request } = read(from);
  // 1. Did the company that asks sign the work itself? A did:kash holds its own public key, so nothing is looked up.
  const checked = await verifyEnvelope(subject, makeKeyResolver(new Map(), new Map()));
  if (!checked.ok || !checked.verifiedKeyids.includes(request.body.requesterDid)) throw new Error("the work is not signed by who asks");
  // 2. Read the work, not only the sentence beside it: the sentence and its lines are the asker's own words.
  const work = checked.payloadJson;
  console.log("asked:", request.body.statement);
  console.log("work:", JSON.stringify(work));
  if (work.pages !== Number(agreed)) {
    // Saying no is doing nothing: no signature, no file, no record of it.
    console.log(`not signed: the file says ${work.pages} pages, and we agreed ${agreed}`);
    process.exit(3);
  }
  const answer = await acceptCountersignRequest({ request, subject, signingKey: b });
  if (!answer.ok) throw new Error(answer.reason); // for example REQUEST_EXPIRED: ask A for a new one
  write(out, assembleCountersignBundle({ subject: answer.envelope, request, acceptances: [answer.acceptance] }));
  console.log(`wrote ${out}: signed by ${b.did}. Send a copy back to A; both of you keep it.`);
}
