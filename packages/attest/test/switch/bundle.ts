/**
 * KS-B1 — one bundle of the file given, as `<out>`, with the switch named: `false` as a host's release defines it
 * (ADR-0043, point 4), or `unset`. It runs in a process of its own, as the seat's `bundle-of.ts` does: Bun 1.2.5 on
 * Windows panics when one process runs several builds in turn. Everything is inlined but Node's and Bun's own modules,
 * and `import.meta.dir` keeps naming the folder each source file is in, so a test file still finds its cases.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const [entry, out, mode] = process.argv.slice(2);
if (entry === undefined || out === undefined || (mode !== "false" && mode !== "unset")) throw new Error("usage: bun bundle.ts <entry> <out> false|unset");

const r = await Bun.build({
  entrypoints: [entry],
  target: "bun",
  // The branches the switch kills go, as in a release; no name is shortened, so only the switch can part the two.
  minify: { syntax: true },
  ...(mode === "false" ? { define: { KASH_DIAG: "false" } } : {}),
  plugins: [
    {
      name: "where-each-file-is",
      setup(build) {
        build.onLoad({ filter: /[\\/]test[\\/].*\.ts$/ }, (args) => ({ contents: readFileSync(args.path, "utf8").replaceAll("import.meta.dir", JSON.stringify(dirname(args.path))), loader: "ts" }));
      },
    },
  ],
});
if (!r.success) throw new Error(r.logs.map(String).join("\n"));
writeFileSync(out, await r.outputs[0]!.text());

export {};
