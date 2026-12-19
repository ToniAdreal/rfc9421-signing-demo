import { strict as assert } from "node:assert";
import { test } from "node:test";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

// Guards the package entry points (backlog #1825): the `exports`
// map is the controlled entry — ESM `import` -> dist/src/, CJS
// `require` -> dist/cjs/src/, `types` -> the ESM declarations —
// `main` (CJS) and `module` (ESM) are kept for older resolvers, and
// every declared target must agree and point at real build output.
// Both entries are exercised by name below: an ESM self-reference
// import and a CJS require() round trip. The two entries are
// distinct module instances (the dual-package hazard, pinned
// explicitly), so consumers must pick one entry per process.

const repoRoot = path.dirname(
  path.dirname(path.dirname(fileURLToPath(import.meta.url))),
); // dist/test/*.test.js -> repo root

type PackageJson = {
  name: string;
  main?: string;
  module?: string;
  types?: string;
  exports?: Record<string, Record<string, string> | string>;
};

function readPackageJson(): PackageJson {
  return JSON.parse(
    readFileSync(path.join(repoRoot, "package.json"), "utf8"),
  ) as PackageJson;
}

function stripDotSlash(p: string): string {
  return p.startsWith("./") ? p.slice(2) : p;
}

test("package.json declares an exports map for '.' with types/import/require/default", () => {
  const pkg = readPackageJson();
  assert.ok(pkg.exports, "package.json must declare an exports map");
  const dot = pkg.exports["."];
  assert.ok(dot && typeof dot === "object", "exports must define a '.' entry");
  assert.equal(dot.types, "./dist/src/index.d.ts");
  assert.equal(dot.import, "./dist/src/index.js");
  assert.equal(dot.require, "./dist/cjs/src/index.js");
  assert.equal(dot.default, "./dist/src/index.js");
});

test("exports, main, module and types agree on the same entry files", () => {
  const pkg = readPackageJson();
  const dot = pkg.exports?.["."] as Record<string, string>;
  assert.equal(stripDotSlash(dot!.require!), pkg.main);
  assert.equal(stripDotSlash(dot!.import!), pkg.module);
  assert.equal(stripDotSlash(dot!.default!), pkg.module);
  assert.equal(stripDotSlash(dot!.types!), pkg.types);
});

test("every declared entry file exists after build", () => {
  const pkg = readPackageJson();
  const dot = pkg.exports?.["."] as Record<string, string>;
  for (const target of [pkg.main, pkg.module, pkg.types, dot.types, dot.import, dot.require, dot.default]) {
    assert.ok(target, "entry target must be declared");
    const resolved = path.join(repoRoot, stripDotSlash(target));
    assert.ok(
      existsSync(resolved),
      `declared entry "${target}" does not exist after build`,
    );
  }
  const marker = JSON.parse(
    readFileSync(path.join(repoRoot, "dist", "cjs", "package.json"), "utf8"),
  ) as { type?: string };
  assert.equal(marker.type, "commonjs");
});

test("self-referencing import by package name exposes the core API", async () => {
  const pkg = readPackageJson();
  // Non-literal specifier: the package name is read from package.json
  // itself, so a rename or a broken exports map fails here, not a
  // hard-coded string that happens to match.
  const specifier: string = pkg.name;
  const mod = (await import(specifier)) as Record<string, unknown>;
  assert.equal(typeof mod.generateEd25519KeyPair, "function");
  assert.equal(typeof mod.signRequest, "function");
  assert.equal(typeof mod.verifyRequest, "function");

  const generateEd25519KeyPair = mod.generateEd25519KeyPair as () => {
    publicKey: unknown;
    privateKey: unknown;
  };
  const signRequest = mod.signRequest as (
    req: Record<string, unknown>,
    opts: Record<string, unknown>,
  ) => { headers: Record<string, string>; body: string };
  const verifyRequest = mod.verifyRequest as (
    req: unknown,
    opts: Record<string, unknown>,
  ) => { ok: boolean; keyId?: string };

  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount: 100 }),
    },
    { keyId: "exports-smoke-1", alg: "ed25519", key: privateKey, created: 1700000000 },
  );
  assert.ok(signed.headers["signature-input"]!.includes('keyid="exports-smoke-1"'));
  const result = verifyRequest(signed, { key: publicKey, now: 1700000060 });
  assert.equal(result.ok, true);
  assert.equal(result.keyId, "exports-smoke-1");
});

test("importing via the module entry resolves the same module as self-reference", async () => {
  const pkg = readPackageJson();
  assert.ok(pkg.module);
  const byModule = (await import(
    pathToFileURL(path.join(repoRoot, pkg.module)).href
  )) as Record<string, unknown>;
  const specifier: string = pkg.name;
  const byName = (await import(specifier)) as Record<string, unknown>;
  assert.equal(byName.signRequest, byModule.signRequest);
  assert.equal(typeof byName.createSigningClient, "function");
});

test("require by package name loads the CJS entry and round-trips sign/verify", async () => {
  const pkg = readPackageJson();
  const { createRequire } = await import("node:module");
  const requireFn = createRequire(import.meta.url);
  const cjs = requireFn(pkg.name) as Record<string, unknown>;
  assert.equal(typeof cjs.createSigningClient, "function");
  assert.equal(typeof cjs.signRequest, "function");
  assert.equal(typeof cjs.verifyRequest, "function");

  const generateEd25519KeyPair = cjs.generateEd25519KeyPair as () => {
    publicKey: unknown;
    privateKey: unknown;
  };
  const signRequest = cjs.signRequest as (
    req: Record<string, unknown>,
    opts: Record<string, unknown>,
  ) => { headers: Record<string, string>; body: string };
  const verifyRequest = cjs.verifyRequest as (
    req: unknown,
    opts: Record<string, unknown>,
  ) => { ok: boolean; keyId?: string };

  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount: 100 }),
    },
    { keyId: "cjs-smoke-1", alg: "ed25519", key: privateKey, created: 1700000000 },
  );
  const result = verifyRequest(signed, { key: publicKey, now: 1700000060 });
  assert.equal(result.ok, true);
  assert.equal(result.keyId, "cjs-smoke-1");

  // Dual-package hazard, pinned: the CJS and ESM entries are
  // distinct module instances in one process, so a consumer must
  // pick one entry and use it consistently (classes such as
  // SigningClientError do not cross the boundary by identity).
  const specifier: string = pkg.name;
  const esm = (await import(specifier)) as Record<string, unknown>;
  assert.notEqual(cjs.signRequest, esm.signRequest);
  assert.notEqual(cjs.SigningClientError, esm.SigningClientError);
});

test("the CJS entry's signing client verifies through its own resolver", async () => {
  const pkg = readPackageJson();
  const { createRequire } = await import("node:module");
  const cjs = createRequire(import.meta.url)(pkg.name) as Record<string, unknown>;
  const generateEd25519KeyPair = cjs.generateEd25519KeyPair as () => {
    publicKey: unknown;
    privateKey: unknown;
  };
  const createSigningClient = cjs.createSigningClient as (opts: unknown) => {
    sign: (req: unknown) => { headers: Record<string, string> };
    verify: (req: unknown) => Promise<{ ok: boolean }>;
  };
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const client = createSigningClient({
    keyResolver: () => publicKey,
    signingKey: privateKey,
    signDefaults: { alg: "ed25519", keyId: "cjs-client-1", created: 1700000000 },
    verifyDefaults: { now: 1700000060 },
  });
  const signed = client.sign({
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ amount: 100 }),
  });
  assert.equal((await client.verify(signed)).ok, true);
});
