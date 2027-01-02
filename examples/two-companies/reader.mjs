// A third person reads what a record says. `attest verify` says whether the signatures hold; this prints the words signed.
//   bun reader.mjs <record.json>
import { read } from "./keys.mjs";

const record = read(process.argv[2]);
console.log("asked by:", record.request.body.requesterDid);
console.log("the question:", record.request.body.statement);
console.log("signed by:", record.acceptances.map((a) => a.body.countersignerDid).join(", "));
console.log("the work:", Buffer.from(record.subject.payload, "base64").toString("utf8"));
