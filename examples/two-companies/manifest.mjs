// A module's manifest is read, and what is wrong in it is named.
//   bun manifest.mjs [tool-room.json]
// tool-room.json and words.ndjson are the worked example of specs/module-manifest.md, section 9.
import { lintManifest, NONE_IN_FORCE, readManifest, wordsTableOf } from "@kashscript/module-manifest";
import { readFileSync } from "node:fs";
import { read } from "./keys.mjs";

const docs = readFileSync("words.ndjson", "utf8").trim().split("\n").map(JSON.parse); // one document a language
const table = wordsTableOf(Object.fromEntries(docs.map((d) => [d.lang, d])));
if (!table.ok) throw new Error(table.problems.join("\n"));

const shape = readManifest(read(process.argv[2] ?? "tool-room.json")); // the format's own keys, and no other
const problems = shape.ok ? lintManifest(shape.manifest, { words: table.words, inForce: NONE_IN_FORCE }) : shape.problems;
console.log(problems.length === 0 ? "the manifest holds" : problems.join("\n"));
process.exit(problems.length === 0 ? 0 : 3);
