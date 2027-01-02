// A desk writes a rule over such records, and answers yes or not yet. It is any third organisation, with its own key.
//   bun desk.mjs rule                  writes rule.json (the rule, signed) and ask.json (what it asks of a sender)
//   bun desk.mjs decide <packet.json>
import { checkPacket } from "@kashscript/predicate/packet";
import { route } from "@kashscript/predicate/route";
import { readRule, ruleRequest, signRule } from "@kashscript/predicate/rule";
import { key, read, write } from "./keys.mjs";

const [command, packetFile] = process.argv.slice(2);
const desk = await key();
const day = (n) => `${new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10)}T00:00:00Z`;

if (command === "rule") {
  const body = {
    id: `${desk.did}/rule/two-jobs`, version: 1, author: desk.did, visibility: "public", practice: true,
    title: "SAMPLE: two accepted jobs",
    purpose: "We take on a supplier who has had two pieces of work accepted by a client.",
    parameters: { minJobs: { type: "number", value: 2 } },
    dates: { published: day(-1), renewBy: day(300), endsAt: day(700) }, // every rule renews, and ends
    decider: { role: "Supplier desk" }, // a role, never a name
    outcome: { grants: "A place on the supplier list.", binds: false, sensitive: false, automaticYes: true },
    reasons: [
      { code: "enough", outcome: "yes", text: "Two accepted jobs were shown." },
      { code: "not-enough", outcome: "not-yet", text: "Fewer than two accepted jobs were shown." },
      { code: "not-met", outcome: "no", text: "A person explains what was read." },
    ],
    contest: { windowDays: 30, answerDays: 14, how: "Write to the supplier desk. Another person answers." },
    anotherWay: "Send two references, and a person reads them.",
    criteria: [{
      id: "jobs",
      label: "Two pieces of work a client accepted",
      purpose: "Accepted work shows that the work was delivered and taken.",
      answer: { by: "receipts", query: [{
        id: "jobs", format: "kash-artifact", multiple: true,
        // countersigned records of A's type; "holder_path" says which field names who may show them
        meta: { dst_values: ["application/vnd.companya.work+json"], attestation: "countersigned", holder_path: ["by"] },
        claims: [{ id: "what", path: ["what"] }],
      }] },
      condition: { feel: "count(receipts) >= minJobs", types: {} },
    }],
  };
  const envelope = await signRule(body, desk);
  write("rule.json", envelope);
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
  write("ask.json", ruleRequest(await readRule(envelope), { nonce, responseUri: "https://desk.example/in" })); // nothing is sent there
  console.log("wrote rule.json and ask.json: send both to the supplier");
}

if (command === "decide") {
  const rule = await readRule(read("rule.json"));
  const asOf = new Date().toISOString();
  const check = await checkPacket({ rule, request: read("ask.json"), vp_token: read(packetFile), ctx: {}, asOf });
  for (const p of check.problems) console.log("problem:", p.why);
  const answer = await route(rule, check, { asOf }); // "automatic-yes", "not-yet" or "to-a-person", never a no
  const said = answer.reasons.map((code) => rule.body.reasons.find((r) => r.code === code)?.text ?? code);
  console.log("answer:", answer.route, "-", said.join(" "));
}
