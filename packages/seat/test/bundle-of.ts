/**
 * bundle-of.ts — one browser bundle of the entry given, in a process of its own, printed as `{ inputs, text }`: every
 * module the bundler loaded, and the built text. bundle.test.ts runs it once for each bundle it reads, because Bun 1.2.5
 * on Windows panics when one process runs several builds in turn. Given `release` after the entry, it builds as a host's
 * release does (OS-11t): minified, with `KASH_DIAG` defined false, so the developer sentences fold away.
 */
const entry = process.argv[2];
if (entry === undefined) throw new Error("usage: bun bundle-of.ts <entry> [release]");
const release = process.argv[3] === "release";
const seen = new Set<string>();
const r = await Bun.build({
  entrypoints: [entry],
  target: "browser",
  ...(release ? { minify: true, define: { KASH_DIAG: "false" } } : {}),
  plugins: [
    {
      name: "inputs",
      setup(build) {
        build.onLoad({ filter: /.*/ }, (args) => {
          seen.add(args.path.split("\\").join("/"));
          return undefined as never;
        });
      },
    },
  ],
});
if (!r.success) throw new Error(r.logs.map(String).join("\n"));
process.stdout.write(JSON.stringify({ inputs: [...seen], text: await r.outputs[0]!.text() }));

export {};
