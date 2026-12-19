import { execFileSync } from "node:child_process";
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import path from "node:path";

// Pins the release tarball shape (backlog #1825): `npm pack
// --dry-run` must list both entry points (ESM + CJS + types) and
// the signing-client modules, and must not leak test/bench build
// output or TypeScript sources. `--ignore-scripts` skips the
// prepack rebuild because `npm test` has already built dist/;
// `npm run pack:check` runs the same check with the full prepack.

const repoRoot = path.dirname(
  path.dirname(path.dirname(fileURLToPath(import.meta.url))),
); // dist/test/*.test.js -> repo root

function packFileList(): string[] {
  const raw = execFileSync(
    "npm",
    ["pack", "--dry-run", "--json", "--ignore-scripts"],
    { cwd: repoRoot, encoding: "utf8" },
  );
  const parsed = JSON.parse(raw) as { files: { path: string }[] }[];
  assert.ok(parsed.length >= 1, "npm pack --json returned no pack entry");
  return parsed[0]!.files.map((f) => f.path);
}

test("npm pack tarball carries ESM, CJS and type entries", () => {
  const files = new Set(packFileList());
  for (const required of [
    "package.json",
    "README.md",
    "dist/src/index.js",
    "dist/src/index.d.ts",
    "dist/src/signingClient.js",
    "dist/src/signingClient.d.ts",
    "dist/cjs/src/index.js",
    "dist/cjs/src/signingClient.js",
    "dist/cjs/package.json",
  ])
    assert.ok(files.has(required), `tarball is missing ${required}`);
});

test("npm pack tarball leaks no test/bench output or TypeScript sources", () => {
  const files = packFileList();
  for (const f of files) {
    assert.ok(!f.startsWith("dist/test/"), `test output leaked: ${f}`);
    assert.ok(!f.startsWith("dist/bench/"), `bench output leaked: ${f}`);
    assert.ok(!f.startsWith("src/"), `source tree leaked: ${f}`);
    assert.ok(!f.startsWith("test/"), `test tree leaked: ${f}`);
    assert.ok(
      !(f.endsWith(".ts") && !f.endsWith(".d.ts")),
      `TypeScript source leaked: ${f}`,
    );
  }
});
