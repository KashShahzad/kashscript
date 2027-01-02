// The whole way, from empty folders, on the packages npm serves: `bun run.mjs [an empty folder]`.
// Four folders stand for four machines: company A, company B, a third person, and a desk. Only files pass between them,
// copied here as a person would send them. Nothing asks a server of ours; npm is read once, at the start.
// Needs Bun 1.2.5 or later and Node 20 or later. It stops at the first step that does not do what it says.
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const PACKAGES = [
  "@kashscript/identity-core@0.5.0-alpha.2",
  "@kashscript/attest@0.3.0-alpha.16",
  "@kashscript/identity-server@0.3.0-alpha.3", // by number: npm's `latest` has been 0.2.0
  "@kashscript/predicate@0.3.0-alpha.17",
  "@kashscript/module-manifest@0.1.0-alpha.8",
];
const here = import.meta.dir;
const STEPS = ["company-a.mjs", "company-b.mjs", "desk.mjs", "keys.mjs", "manifest.mjs", "reader.mjs", "net-off.cjs", "tool-room.json", "words.ndjson"];
const root = resolve(process.argv[2] ?? mkdtempSync(join(tmpdir(), "two-companies-")));
const [A, B, THIRD, DESK] = ["company-a", "company-b", "third-person", "desk"].map((n) => join(root, n));
const started = Date.now();

function sh(dir, program, args, expect = 0) {
  const r = spawnSync(program, args, { cwd: dir, encoding: "utf8", env: { ...process.env, BUN_INSTALL_CACHE_DIR: join(root, "cache") } });
  if (r.status !== expect) throw new Error(`${program} ${args.join(" ")}: exit ${r.status}, not ${expect}\n${r.stdout}${r.stderr}`);
  return r.stdout + r.stderr;
}
const bun = (dir, args, expect) => sh(dir, process.execPath, args, expect);
const must = (text, part) => { if (!text.includes(part)) throw new Error(`expected "${part}" in:\n${text}`); return text; };
const send = (from, to, file, as = file) => copyFileSync(join(from, file), join(to, as));
const verify = (file, expect = 0) =>
  sh(THIRD, "node", ["--require", join(THIRD, "net-off.cjs"), join("node_modules", "@kashscript", "attest", "dist", "bin", "attest.js"), "verify", file], expect);
let n = 0;
const step = (what) => console.log(`${++n}. ${what}`);

for (const dir of [A, B, THIRD, DESK]) {
  mkdirSync(dir, { recursive: true });
  if (readdirSync(dir).length > 0) throw new Error(`${dir} is not empty`);
  writeFileSync(join(dir, "package.json"), '{ "private": true }\n');
  for (const f of STEPS) copyFileSync(join(here, f), join(dir, f));
  bun(dir, ["add", "--exact", ...PACKAGES]);
}
step(`four empty folders, ${PACKAGES.length} packages from npm in each`);

const aName = bun(A, ["company-a.mjs", "name"]).trim();
const bName = bun(B, ["company-b.mjs", "name"]).trim();
step("A and B each made a key, and told the other its name");

bun(A, ["company-a.mjs", "send", "5", "to-b.json"]); // they agreed on 4
send(A, B, "to-b.json", "from-a.json");
must(bun(B, ["company-b.mjs", "answer", "from-a.json", "4", "record.json"], 3), "not signed: the file says 5 pages");
if (readdirSync(B).includes("record.json")) throw new Error("a no left a record");
step("B read 5 pages where 4 were agreed, and did not sign: no file, no trace");

const job = (name) => {
  bun(A, ["company-a.mjs", "send", "4", "to-b.json"]);
  send(A, B, "to-b.json", "from-a.json");
  must(bun(B, ["company-b.mjs", "answer", "from-a.json", "4", name]), "signed by " + bName);
  send(B, A, name); // both keep it
};
job("record.json");
step("A signed the right work, B signed it too, and both keep record.json");

send(B, THIRD, "record.json");
const words = bun(THIRD, ["reader.mjs", "record.json"]);
must(words, '"pages":4'); must(words, aName); must(words, bName);
const pass = verify("record.json");
must(pass, "two-signature proof: yes"); must(pass, "RESULT: PASS"); must(pass, bName);
must(sh(THIRD, "node", ["--require", join(THIRD, "net-off.cjs"), "-e", "fetch('https://registry.npmjs.org/')"], 1), "NET-OFF");
step("a third person read it and checked it, with this process's network shut: PASS, signed by A and B");

const wrong = JSON.parse(readFileSync(join(THIRD, "record.json"), "utf8"));
wrong.subject.payload = Buffer.from(Buffer.from(wrong.subject.payload, "base64").toString("utf8").replace('"pages":4', '"pages":9')).toString("base64");
writeFileSync(join(THIRD, "wrong.json"), JSON.stringify(wrong));
const fail = verify("wrong.json", 1);
must(fail, "signature        : FAIL"); must(fail, "RESULT: FAIL");
step("one figure changed in the work: FAIL, at the countersignature and what it is bound to");

bun(DESK, ["desk.mjs", "rule"]);
for (const f of ["rule.json", "ask.json"]) send(DESK, A, f);
const answerTo = (...records) => {
  bun(A, ["company-a.mjs", "show", "rule.json", "ask.json", ...records]);
  send(A, DESK, "packet.json");
  return bun(DESK, ["desk.mjs", "decide", "packet.json"]);
};
must(answerTo("record.json"), "answer: not-yet");
job("record-2.json");
must(answerTo("record.json", "record-2.json"), "answer: automatic-yes");
step("a desk's rule asks for two accepted jobs: one record is answered not yet, two are answered yes");

must(bun(DESK, ["manifest.mjs"]), "the manifest holds");
const manifest = JSON.parse(readFileSync(join(DESK, "tool-room.json"), "utf8"));
manifest.acts["tool.lend"].who = ["borrower"];
writeFileSync(join(DESK, "mistake.json"), JSON.stringify(manifest));
must(bun(DESK, ["manifest.mjs", "mistake.json"], 3), 'acts.tool.lend: no role "borrower"');
step("a module's manifest read, and a role that is not there named");

console.log(`the way holds: ${n} steps in ${((Date.now() - started) / 1000).toFixed(1)} s, in ${root}`);
