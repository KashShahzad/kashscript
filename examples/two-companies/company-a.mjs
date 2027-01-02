// Company A delivers a piece of work.
//   bun company-a.mjs name                                      A's name, to give to B
//   bun company-a.mjs send <pages> <to-b.json>                  sign the work, and ask B to sign it
//   bun company-a.mjs show <rule.json> <ask.json> <record>…     answer a desk's rule with records
import { signEnvelope } from "@kashscript/attest/dsse";
import { createCountersignRequest } from "@kashscript/identity-server/countersign";
import { checklist } from "@kashscript/predicate/checklist";
import { buildPacket } from "@kashscript/predicate/packet";
import { readRule } from "@kashscript/predicate/rule";
import { key, read, write } from "./keys.mjs";

const [command, ...args] = process.argv.slice(2);
const a = await key();

if (command === "name") console.log(a.did);

if (command === "send") {
  const [pages, out] = args;
  // The work is any JSON you like. The type is a name of your own for its shape.
  // `job` is a number of your own for this one job: two jobs that read the same, byte for byte, are counted once.
  const work = { job: crypto.randomUUID(), by: a.did, what: "SAMPLE: a website's pages", pages: Number(pages), deliveredOn: new Date().toISOString().slice(0, 10) };
  const subject = await signEnvelope(work, "application/vnd.companya.work+json", a); // A's signature
  const { request } = await createCountersignRequest({
    subject,
    requesterDid: a.did,
    requesterPrivateKey: a.privateKey,
    statement: "SAMPLE: confirm that you received these pages.",
    disclosures: [{ label: "Pages", value: String(work.pages) }],
  });
  write(out, { subject, request }); // send this file to B by any road; the request stays open for 14 days
  console.log(`wrote ${out}: ${work.pages} pages, signed by ${a.did}`);
}

if (command === "show") {
  const [ruleFile, askFile, ...records] = args;
  const rule = await readRule(read(ruleFile)); // the rule's author signed it; this checks that
  const held = records.map((file) => ({ ref: file, value: read(file) }));
  const list = await checklist(rule, held, { asOf: new Date().toISOString() }); // on A's side, before anything is sent
  for (const row of list.rows) console.log(row.words);
  const entries = records.map((file) => ({ kind: "artifact", queryId: "jobs", artifact: read(file), signer: a }));
  const packet = await buildPacket({ rule, request: read(askFile), entries, iatUnix: Math.floor(Date.now() / 1000) });
  write("packet.json", packet.vp_token);
  console.log("wrote packet.json: send it to the desk that asked");
}
