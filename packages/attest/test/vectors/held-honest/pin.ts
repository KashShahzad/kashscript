// KS-H1: pins each honest bundle here to the report the verifier gave BEFORE the rule that counts only keys somebody is shown to
// hold. Run once, on the code before that rule (attest 0.3.0-alpha.6); never again — `held-honest.test.ts` holds every later
// verifier to these reports, field for field.
//   bun test/vectors/held-honest/pin.ts        (from packages/attest; refuses to overwrite a report)

import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyCountersignBundle, type CountersignBundle } from "../../../src/countersign";

const DIR = import.meta.dir;
for (const file of readdirSync(DIR).filter((f) => f.endsWith(".bundle.json")).sort()) {
  const out = join(DIR, file.replace(/\.bundle\.json$/, ".report.json"));
  if (existsSync(out)) throw new Error(`${out} exists — the reports are pinned once`);
  const report = await verifyCountersignBundle(JSON.parse(readFileSync(join(DIR, file), "utf8")) as CountersignBundle);
  writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`${file}: ok=${report.ok} keys=${report.independentSignatureCount} → ${out}`);
}
