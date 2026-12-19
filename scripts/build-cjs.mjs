// CommonJS build (backlog #1825).
//
// TypeScript 7 only offers NodeNext/Bundler module resolution, and
// NodeNext decides a .ts file's emit format from the nearest
// package.json "type" — this package is "type": "module", so a
// direct second tsc pass would emit ESM again. The CJS pass
// therefore compiles a staging copy of src/ (minus the demo, whose
// import.meta entry check is ESM-only) under a {"type":"commonjs"}
// package scope, so NodeNext emits real CommonJS .js files whose
// "./x.js" specifiers resolve unchanged. The staging tree lives
// under dist/ (wiped by `npm run clean`, excluded from the tarball
// by the package.json "files" whitelist) and is removed on success.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const staging = path.join(root, "dist", ".cjs-staging");
const outDir = path.join(root, "dist", "cjs");

rmSync(staging, { recursive: true, force: true });
rmSync(outDir, { recursive: true, force: true });
mkdirSync(path.join(staging, "src"), { recursive: true });
cpSync(path.join(root, "src"), path.join(staging, "src"), {
  recursive: true,
  filter: (src) => !src.endsWith(`${path.sep}demo.ts`),
});
writeFileSync(
  path.join(staging, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
);
writeFileSync(
  path.join(staging, "tsconfig.json"),
  JSON.stringify(
    {
      compilerOptions: {
        declaration: false,
        module: "NodeNext",
        moduleResolution: "NodeNext",
        outDir: "../cjs",
        rootDir: ".",
        skipLibCheck: true,
        strict: true,
        exactOptionalPropertyTypes: true,
        target: "ES2022",
        types: ["node"],
        typeRoots: [path.join(root, "node_modules", "@types")],
        noUncheckedIndexedAccess: true,
      },
      include: ["src/**/*"],
    },
    null,
    2,
  ) + "\n",
);

execFileSync(
  process.execPath,
  [path.join(root, "node_modules", "typescript", "bin", "tsc"), "-p", path.join(staging, "tsconfig.json")],
  { cwd: root, stdio: "inherit" },
);

// The package root is "type": "module"; mark the CJS output tree so
// Node loads its .js files as CommonJS.
writeFileSync(
  path.join(outDir, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
);
rmSync(staging, { recursive: true, force: true });
