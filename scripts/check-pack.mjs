// Release pack check (backlog #1825): runs `npm pack --dry-run` and
// verifies the tarball file list carries both entry points (ESM +
// CJS + types) and no test/bench build output. Exits non-zero and
// names every problem when the list drifts.
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const raw = execFileSync("npm", ["pack", "--dry-run", "--json"], {
  cwd: root,
  encoding: "utf8",
});
const [pack] = JSON.parse(raw);
const files = new Set(pack.files.map((f) => f.path));
const required = [
  "package.json",
  "README.md",
  "dist/src/index.js",
  "dist/src/index.d.ts",
  "dist/src/signingClient.js",
  "dist/cjs/src/index.js",
  "dist/cjs/src/signingClient.js",
  "dist/cjs/package.json",
];
const problems = [];
for (const f of required)
  if (!files.has(f)) problems.push(`missing from tarball: ${f}`);
for (const f of files) {
  if (f.startsWith("dist/test/") || f.startsWith("dist/bench/"))
    problems.push(`test/bench output leaked into tarball: ${f}`);
  if (f.endsWith(".ts") && !f.endsWith(".d.ts"))
    problems.push(`TypeScript source leaked into tarball: ${f}`);
}
if (problems.length > 0) {
  console.error(`pack check FAILED (${pack.filename}):`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(
  `pack check OK: ${pack.filename} carries ${files.size} files ` +
    `(ESM + CJS + types present, no test/bench output)`,
);
