import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  buildJwksDocument,
  exportPrivateKeyJwk,
  exportPrivateKeyJwkP256,
  exportPrivateKeyJwkP384,
  exportPrivateKeyJwkP521,
  exportPrivateKeyJwkRsa,
  exportPrivateKeyPem,
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportPublicKeyPem,
  exportSymmetricKeyJwk,
  generateEd25519KeyPair,
  generateHmacSecret,
  generateP256KeyPair,
  generateP384KeyPair,
  generateP521KeyPair,
  generateRsaPssKeyPair,
  importPrivateKey,
  importPrivateKeyJwk,
  importPublicKey,
  importPublicKeyJwk,
  importPublicKeyJwkP256,
  importPublicKeyJwkP384,
  importPublicKeyJwkP521,
  importPublicKeyJwkRsa,
  importSymmetricKeyJwk,
  secretKey,
} from "../src/index.js";

/**
 * Key-import fuzz (backlog #1553): the JWK / PEM importers are the one
 * entry point where hostile input (a peer JWKS document, a pasted PEM,
 * a KMS-exported JWK) reaches this library, and until now they had no
 * fuzz corpus — only hand-written shape tests. This file pins the
 * either/or contract the two parser fuzz files pin for the signature
 * parsers:
 *
 * - ACCEPT only when the imported key round-trips: re-exporting the
 *   key reproduces the input's key material byte-for-byte (base64url
 *   members compared as decoded bytes, RSA integer members compared
 *   as integers, so a non-canonical-but-equivalent encoding is still
 *   the same key; `kty` / `crv` compared as strings). A mutation that
 *   silently becomes a *different* key fails here.
 * - REJECT only as a plain `Error` (constructor === `Error`) whose
 *   message starts with a known prefix for that entry
 *   (`importPublicKeyJwk: …`, `importPrivateKeyJwk: …`, …). A
 *   `TypeError` / `ReferenceError` / `RangeError` / `SyntaxError`
 *   escaping — e.g. node:crypto's raw `TypeError` for a mistyped
 *   input, or an unwrapped OpenSSL error — fails the test.
 * - NEVER silently accept a wrong-curve / wrong-type / wrong-half
 *   key: every golden JWK is cross-fed to every other family
 *   importer, private JWKs are fed to the public importers, and
 *   public JWKs are fed to `importPrivateKeyJwk`.
 *
 * Threat model: inputs are JSON-shaped values (string / number /
 * boolean / null / array / plain object), exactly what `JSON.parse`
 * of a JWKS document or KMS payload can produce. Exotic objects
 * (getters, `BigInt`, circular references) cannot arrive that way
 * and are out of scope.
 *
 * Two documented design tolerances shape the oracle. First, the
 * importers read only the members they know and ignore the rest
 * (RFC 7517: unrecognized members are ignored), so an extra member
 * (`kid`, `alg`, …) is accepted and dropped on re-export — the
 * oracle therefore compares the re-export against the input
 * *restricted to the exported fields*, not full input equality
 * (pinned explicitly below). `use` and `key_ops` are the exception:
 * every importer enforces them (backlog #1560 on the public /
 * symmetric importers, the private importer from the start), so an
 * extra `use` / `key_ops` that declares a non-verification purpose
 * is rejected with the known `invalid JWK:` prefix instead of being
 * tolerated — the either/or contract still holds either way.
 * Second, the PEM importers
 * pass a string / `Buffer` straight to node:crypto, so a malformed
 * PEM is rejected with node's own OpenSSL `Error` (message starting
 * `error:`, still a plain `Error`); only a non-string / non-`Buffer`
 * input gets the library's named `importPrivateKey: pem must be a
 * string or a Buffer, got …` guard.
 *
 * Timing guard: same median < 50ms + 20x catastrophic bound as
 * `parserFuzz.test.ts` (backlog #242).
 */

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SEED = 20261203;
const MAX_MS = 50;
const CATASTROPHIC_MS = MAX_MS * 20;

function assertTimingGuard(
  label: string,
  dts: readonly number[],
): { median: number; worst: number } {
  assert.ok(dts.length > 0, `${label}: no timing samples collected`);
  const sorted = [...dts].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)]!;
  const worst = sorted[sorted.length - 1]!;
  assert.ok(
    median < MAX_MS,
    `${label} median took ${median.toFixed(1)}ms (budget ${MAX_MS}ms)`,
  );
  assert.ok(
    worst < CATASTROPHIC_MS,
    `${label} worst case took ${worst.toFixed(1)}ms (catastrophic budget ${CATASTROPHIC_MS}ms)`,
  );
  return { median, worst };
}

const rand = mulberry32(SEED);
const int = (n: number): number => Math.floor(rand() * n);
const pick = <T>(arr: readonly T[]): T => arr[int(arr.length)]!;

// ---------------------------------------------------------------------------
// Golden key material (fresh keys per run; the corpus is deterministic
// given them because every mutation draws from the seeded `rand`).
// ---------------------------------------------------------------------------

const ed = generateEd25519KeyPair();
const p256 = generateP256KeyPair();
const p384 = generateP384KeyPair();
const p521 = generateP521KeyPair();
const rsa = generateRsaPssKeyPair();
const secret32 = secretKey(generateHmacSecret("hmac-sha256"));
const secret64 = secretKey(generateHmacSecret("hmac-sha512"));

const PUB_JWKS: Record<string, Record<string, unknown>> = {
  ed: exportPublicKeyJwk(ed.publicKey) as unknown as Record<string, unknown>,
  p256: exportPublicKeyJwkP256(p256.publicKey) as unknown as Record<
    string,
    unknown
  >,
  p384: exportPublicKeyJwkP384(p384.publicKey) as unknown as Record<
    string,
    unknown
  >,
  p521: exportPublicKeyJwkP521(p521.publicKey) as unknown as Record<
    string,
    unknown
  >,
  rsa: exportPublicKeyJwkRsa(rsa.publicKey) as unknown as Record<
    string,
    unknown
  >,
};
const PRIV_JWKS: Record<string, Record<string, unknown>> = {
  ed: exportPrivateKeyJwk(ed.privateKey) as unknown as Record<
    string,
    unknown
  >,
  p256: exportPrivateKeyJwkP256(p256.privateKey) as unknown as Record<
    string,
    unknown
  >,
  p384: exportPrivateKeyJwkP384(p384.privateKey) as unknown as Record<
    string,
    unknown
  >,
  p521: exportPrivateKeyJwkP521(p521.privateKey) as unknown as Record<
    string,
    unknown
  >,
  rsa: exportPrivateKeyJwkRsa(rsa.privateKey) as unknown as Record<
    string,
    unknown
  >,
};
const OCT_JWKS: Record<string, Record<string, unknown>> = {
  hs256: exportSymmetricKeyJwk(secret32) as unknown as Record<
    string,
    unknown
  >,
  hs512: exportSymmetricKeyJwk(secret64, {
    alg: "HS512",
    kid: "hmac-512",
  }) as unknown as Record<string, unknown>,
};

const PEMS: Record<string, string> = {
  edPriv: exportPrivateKeyPem(ed.privateKey),
  p256Priv: exportPrivateKeyPem(p256.privateKey),
  rsaPriv: exportPrivateKeyPem(rsa.privateKey),
  sec1Priv: p256.privateKey.export({
    type: "sec1",
    format: "pem",
  }) as string,
  pkcs1Priv: rsa.privateKey.export({
    type: "pkcs1",
    format: "pem",
  }) as string,
  edPub: exportPublicKeyPem(ed.publicKey),
  p256Pub: exportPublicKeyPem(p256.publicKey),
  rsaPub: exportPublicKeyPem(rsa.publicKey),
};

// ---------------------------------------------------------------------------
// Importer / exporter table. `integerMembers` are the RSA integer
// members, compared as BigInts (a leading zero byte is the same key).
// ---------------------------------------------------------------------------

interface JwkImporter {
  name: string;
  importFn: (jwk: unknown) => KeyObject;
}

const PUBLIC_IMPORTERS: Record<string, JwkImporter> = {
  ed: { name: "importPublicKeyJwk", importFn: importPublicKeyJwk },
  p256: { name: "importPublicKeyJwkP256", importFn: importPublicKeyJwkP256 },
  p384: { name: "importPublicKeyJwkP384", importFn: importPublicKeyJwkP384 },
  p521: { name: "importPublicKeyJwkP521", importFn: importPublicKeyJwkP521 },
  rsa: { name: "importPublicKeyJwkRsa", importFn: importPublicKeyJwkRsa },
};
const PUBLIC_EXPORTERS: Record<string, (key: KeyObject) => unknown> = {
  ed: (k) => exportPublicKeyJwk(k),
  p256: (k) => exportPublicKeyJwkP256(k),
  p384: (k) => exportPublicKeyJwkP384(k),
  p521: (k) => exportPublicKeyJwkP521(k),
  rsa: (k) => exportPublicKeyJwkRsa(k),
};
const PRIVATE_EXPORTERS: Record<string, (key: KeyObject) => unknown> = {
  ed: (k) => exportPrivateKeyJwk(k),
  p256: (k) => exportPrivateKeyJwkP256(k),
  p384: (k) => exportPrivateKeyJwkP384(k),
  p521: (k) => exportPrivateKeyJwkP521(k),
  rsa: (k) => exportPrivateKeyJwkRsa(k),
};
const RSA_INTEGER_MEMBERS: ReadonlySet<string> = new Set([
  "n",
  "e",
  "d",
  "p",
  "q",
  "dp",
  "dq",
  "qi",
]);
const EMPTY_SET: ReadonlySet<string> = new Set();
const PRIVATE_IMPORTER: JwkImporter = {
  name: "importPrivateKeyJwk",
  importFn: importPrivateKeyJwk,
};
const SYMMETRIC_IMPORTER: JwkImporter = {
  name: "importSymmetricKeyJwk",
  importFn: importSymmetricKeyJwk,
};

// ---------------------------------------------------------------------------
// Mutation helpers (JSON-shaped values only — see the header).
// ---------------------------------------------------------------------------

const NASTY_B64_CHARS = ["+", "/", "=", "!", " ", "\n", "\t", "é", ".", ","];
const B64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function mutateB64url(s: string): string {
  if (s.length === 0) return pick(NASTY_B64_CHARS);
  const op = int(5);
  const pos = int(s.length);
  switch (op) {
    case 0:
      return s.slice(0, 1 + int(s.length));
    case 1:
      return s.slice(0, pos) + pick(NASTY_B64_CHARS) + s.slice(pos + 1);
    case 2:
      return s.slice(0, pos) + pick(NASTY_B64_CHARS) + s.slice(pos);
    case 3:
      return s.slice(0, pos) + s.slice(pos + 1);
    default:
      return s + pick(NASTY_B64_CHARS).repeat(1 + int(3));
  }
}

function typeSwapValue(): unknown {
  return pick([
    42,
    0,
    -1,
    1.5,
    true,
    false,
    null,
    [],
    ["x"],
    { a: 1 },
    "",
  ] as const);
}

function cloneJson<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

/** One random structured mutation of a golden JWK object. */
function mutateJwk(golden: Record<string, unknown>): Record<string, unknown> {
  const out = { ...golden };
  const members = Object.keys(out);
  const name = pick(members)!;
  const op = int(4);
  if (op === 0 && typeof out[name] === "string") {
    out[name] = mutateB64url(out[name] as string);
  } else if (op === 1) {
    out[name] = typeSwapValue();
  } else if (op === 2) {
    delete out[name];
  } else if (name === "kty") {
    out[name] = pick(["OKP", "EC", "RSA", "oct", "none", 123, null]);
  } else if (name === "crv") {
    out[name] = pick([
      "Ed25519",
      "P-256",
      "P-384",
      "P-521",
      "secp256k1",
      "none",
      123,
      null,
    ]);
  } else if (typeof out[name] === "string") {
    out[name] = mutateB64url(out[name] as string);
  } else {
    out[name] = typeSwapValue();
  }
  return out;
}

/** Swap only the PEM armor label (private ↔ public / certificate). */
function swapPemHeader(pem: string): string {
  if (pem.includes("PRIVATE KEY"))
    return pem.replace(
      "PRIVATE KEY",
      pick(["PUBLIC KEY", "CERTIFICATE", "RSA PRIVATE KEY"]),
    );
  return pem.replace(
    "PUBLIC KEY",
    pick(["PRIVATE KEY", "CERTIFICATE", "RSA PUBLIC KEY"]),
  );
}

/** One random structured mutation of a golden PEM string. */
function mutatePem(pem: string): string {
  const op = int(7);
  switch (op) {
    case 0:
      return pem.slice(0, 1 + int(pem.length));
    case 1: {
      const lines = pem.split("\n");
      const bodyIdx = 1 + int(Math.max(1, lines.length - 2));
      const line = lines[bodyIdx]!;
      const pos = int(Math.max(1, line.length));
      lines[bodyIdx] =
        line.slice(0, pos) + pick(["!", " ", "=", "?", "#"]) + line.slice(pos + 1);
      return lines.join("\n");
    }
    case 2:
      // Swap the armor label: a private PEM labelled public (and vice
      // versa), or a certificate label — all must fail loudly or, for
      // the private→public direction, import as the public half.
      if (pem.includes("PRIVATE KEY"))
        return pem.replace(
          "PRIVATE KEY",
          pick(["PUBLIC KEY", "CERTIFICATE", "RSA PRIVATE KEY"]),
        );
      return pem.replace(
        "PUBLIC KEY",
        pick(["PRIVATE KEY", "CERTIFICATE", "RSA PUBLIC KEY"]),
      );
    case 3: {
      const lines = pem.split("\n");
      return lines.slice(0, -2).join("\n");
    }
    case 4: {
      const lines = pem.split("\n");
      return lines.slice(1).join("\n");
    }
    case 5:
      return `garbage before the armor\n${pem}`;
    default: {
      const pos = int(pem.length);
      return pem.slice(0, pos) + pem.slice(pos + 1);
    }
  }
}

/** A base64url string that decodes to the same bytes but is not the
 * canonical encoding (low bits of the final character flipped), so a
 * canonical-encoding check must refuse it. */
function breakCanonical(k: string): string {
  const last = k[k.length - 1]!;
  const idx = B64URL_ALPHABET.indexOf(last);
  const flipped = B64URL_ALPHABET[(idx ^ 1) & 63]!;
  return k.slice(0, -1) + flipped;
}

// ---------------------------------------------------------------------------
// Corpus.
// ---------------------------------------------------------------------------

interface JwkCase {
  kind: string;
  importer: JwkImporter;
  exportFn: (key: KeyObject) => unknown;
  integerMembers: ReadonlySet<string>;
  input: unknown;
}

const JWK_CASES: JwkCase[] = [];

function addJwkCase(
  kind: string,
  importer: JwkImporter,
  exportFn: (key: KeyObject) => unknown,
  integerMembers: ReadonlySet<string>,
  input: unknown,
): void {
  JWK_CASES.push({ kind, importer, exportFn, integerMembers, input });
}

/** Hand-built synthetic cases for one golden JWK + importer pair. */
function addSyntheticJwkCases(
  golden: Record<string, unknown>,
  importer: JwkImporter,
  exportFn: (key: KeyObject) => unknown,
  integerMembers: ReadonlySet<string>,
  opts: {
    isPrivate: boolean;
    isOct: boolean;
    privateTwin?: Record<string, unknown>;
  },
): void {
  for (const m of Object.keys(golden)) {
    const deleted = { ...golden };
    delete deleted[m];
    addJwkCase(`synthetic/delete-${m}`, importer, exportFn, integerMembers, deleted);
    for (const bad of [42, null, []] as const) {
      addJwkCase(
        `synthetic/${m}-is-${JSON.stringify(bad)}`,
        importer,
        exportFn,
        integerMembers,
        { ...golden, [m]: bad },
      );
    }
  }
  if ("kty" in golden) {
    for (const kty of ["OKP", "EC", "RSA", "oct"]) {
      if (kty !== golden["kty"])
        addJwkCase(
          `synthetic/kty-${kty}`,
          importer,
          exportFn,
          integerMembers,
          { ...golden, kty },
        );
    }
  }
  if ("crv" in golden) {
    for (const crv of ["Ed25519", "P-256", "P-384", "P-521", "secp256k1"]) {
      if (crv !== golden["crv"])
        addJwkCase(
          `synthetic/crv-${crv}`,
          importer,
          exportFn,
          integerMembers,
          { ...golden, crv },
        );
    }
  }
  // Extra members: tolerated by design on every importer — except
  // `use` / `key_ops`, which every importer enforces (backlog #1560
  // on the public / symmetric importers, the private importer from
  // the start): a `use` / `key_ops` declaring a non-verification
  // purpose is rejected with the known `invalid JWK:` prefix, which
  // the either/or contract accepts as a rejection. The oracle checks
  // the material, not the extras.
  const extras: Array<[string, unknown]> = [
    ["kid", "k1"],
    ["alg", "ES256"],
    ["alg", "none"],
    ["alg", 123],
    ["use", "sig"],
    ["use", "enc"],
    ["use", 123],
    ["key_ops", ["verify"]],
    ["key_ops", ["encrypt"]],
    ["key_ops", "verify"],
    ["key_ops", [123]],
    ["ext", true],
    ["foo", "bar"],
    ["nested", { a: 1 }],
  ];
  for (const [name, value] of extras)
    addJwkCase(
      `synthetic/extra-${name}-${JSON.stringify(value)}`,
      importer,
      exportFn,
      integerMembers,
      { ...golden, [name]: value },
    );
  if (!opts.isPrivate && !opts.isOct && opts.privateTwin !== undefined) {
    // A private JWK (carrying "d") fed to a public importer.
    addJwkCase(
      "synthetic/private-jwk-to-public-importer",
      importer,
      exportFn,
      integerMembers,
      cloneJson(opts.privateTwin),
    );
  }
  if (opts.isPrivate && !opts.isOct) {
    // A public JWK (no "d") fed to the private importer.
    const pub = { ...golden };
    delete pub["d"];
    addJwkCase(
      "synthetic/public-jwk-to-private-importer",
      importer,
      exportFn,
      integerMembers,
      pub,
    );
  }
  if (opts.isOct) {
    const k = golden["k"] as string;
    const shortK = Buffer.from(generateHmacSecret("hmac-sha256").subarray(0, 16)).toString(
      "base64url",
    );
    addJwkCase("synthetic/oct-short-k", importer, exportFn, integerMembers, {
      ...golden,
      k: shortK,
    });
    addJwkCase("synthetic/oct-padded-k", importer, exportFn, integerMembers, {
      ...golden,
      k: `${k}=`,
    });
    addJwkCase(
      "synthetic/oct-noncanonical-k",
      importer,
      exportFn,
      integerMembers,
      { ...golden, k: breakCanonical(k) },
    );
    addJwkCase("synthetic/oct-alg-HS384", importer, exportFn, integerMembers, {
      ...golden,
      alg: "HS384",
    });
    addJwkCase(
      "synthetic/oct-alg-HS512-short-k",
      importer,
      exportFn,
      integerMembers,
      { ...golden, alg: "HS512" },
    );
  }
}

function buildJwkCases(): void {
  const families = ["ed", "p256", "p384", "p521", "rsa"] as const;
  // 1) Matching importer: random mutations + synthetic cases.
  for (const f of families) {
    const golden = PUB_JWKS[f]!;
    const importer = PUBLIC_IMPORTERS[f]!;
    const exportFn = PUBLIC_EXPORTERS[f]!;
    const ints = f === "rsa" ? RSA_INTEGER_MEMBERS : EMPTY_SET;
    for (let i = 0; i < 30; i++)
      addJwkCase(`mutation/${f}`, importer, exportFn, ints, mutateJwk(golden));
    addSyntheticJwkCases(golden, importer, exportFn, ints, {
      isPrivate: false,
      isOct: false,
      privateTwin: PRIV_JWKS[f]!,
    });
    // Private twin through the same public importer is covered by
    // the synthetic "d" case above; the matching private importer:
    const privGolden = PRIV_JWKS[f]!;
    const privExport = PRIVATE_EXPORTERS[f]!;
    for (let i = 0; i < 30; i++)
      addJwkCase(
        `mutation/${f}-private`,
        PRIVATE_IMPORTER,
        privExport,
        ints,
        mutateJwk(privGolden),
      );
    addSyntheticJwkCases(privGolden, PRIVATE_IMPORTER, privExport, ints, {
      isPrivate: true,
      isOct: false,
    });
  }
  // 2) Cross-feed: every public golden to every other public importer.
  for (const f of families) {
    for (const g of families) {
      if (f === g) continue;
      const importer = PUBLIC_IMPORTERS[g]!;
      const exportFn = PUBLIC_EXPORTERS[g]!;
      const ints = g === "rsa" ? RSA_INTEGER_MEMBERS : EMPTY_SET;
      addJwkCase(
        `crossfeed/${f}-to-${g}`,
        importer,
        exportFn,
        ints,
        cloneJson(PUB_JWKS[f]!),
      );
      addJwkCase(
        `crossfeed/${f}-to-${g}-mutated`,
        importer,
        exportFn,
        ints,
        mutateJwk(PUB_JWKS[f]!),
      );
    }
  }
  // 3) Private goldens to the public importers (the "d" guard), and
  // public goldens to the private importer (the missing-"d" guard).
  for (const f of families) {
    const importer = PUBLIC_IMPORTERS[f]!;
    const exportFn = PUBLIC_EXPORTERS[f]!;
    const ints = f === "rsa" ? RSA_INTEGER_MEMBERS : EMPTY_SET;
    addJwkCase(
      `crossfeed/private-${f}-to-public`,
      importer,
      exportFn,
      ints,
      cloneJson(PRIV_JWKS[f]!),
    );
    addJwkCase(
      `crossfeed/public-${f}-to-private`,
      PRIVATE_IMPORTER,
      PRIVATE_EXPORTERS[f]!,
      ints,
      cloneJson(PUB_JWKS[f]!),
    );
  }
  // 4) Symmetric goldens: both importers that accept `oct`.
  for (const [name, golden] of Object.entries(OCT_JWKS)) {
    for (let i = 0; i < 30; i++) {
      addJwkCase(
        `mutation/oct-${name}`,
        SYMMETRIC_IMPORTER,
        (k) => exportSymmetricKeyJwk(k),
        EMPTY_SET,
        mutateJwk(golden),
      );
      addJwkCase(
        `mutation/oct-${name}-private`,
        PRIVATE_IMPORTER,
        (k) => exportSymmetricKeyJwk(k),
        EMPTY_SET,
        mutateJwk(golden),
      );
    }
    addSyntheticJwkCases(golden, SYMMETRIC_IMPORTER, (k) =>
      exportSymmetricKeyJwk(k),
    EMPTY_SET, { isPrivate: false, isOct: true });
    addSyntheticJwkCases(golden, PRIVATE_IMPORTER, (k) =>
      exportSymmetricKeyJwk(k),
    EMPTY_SET, { isPrivate: true, isOct: true });
    // An `oct` JWK fed to a public importer must never become a key.
    addJwkCase(
      `crossfeed/oct-${name}-to-public-ed`,
      PUBLIC_IMPORTERS["ed"]!,
      PUBLIC_EXPORTERS["ed"]!,
      EMPTY_SET,
      cloneJson(golden),
    );
  }
  // 5) Non-object inputs to every JWK importer.
  const nonObjects: unknown[] = [
    null,
    undefined,
    0,
    42,
    1.5,
    "",
    "not-a-jwk",
    true,
    false,
    [],
    [cloneJson(PUB_JWKS["ed"]!)],
    { nested: cloneJson(PUB_JWKS["ed"]!) },
  ];
  const allImporters: Array<{
    importer: JwkImporter;
    exportFn: (key: KeyObject) => unknown;
    ints: ReadonlySet<string>;
  }> = [
    ...families.map((f) => ({
      importer: PUBLIC_IMPORTERS[f]!,
      exportFn: PUBLIC_EXPORTERS[f]!,
      ints: f === "rsa" ? RSA_INTEGER_MEMBERS : EMPTY_SET,
    })),
    {
      importer: SYMMETRIC_IMPORTER,
      exportFn: (k: KeyObject) => exportSymmetricKeyJwk(k),
      ints: EMPTY_SET,
    },
    {
      importer: PRIVATE_IMPORTER,
      exportFn: PRIVATE_EXPORTERS["ed"]!,
      ints: EMPTY_SET,
    },
  ];
  for (const v of nonObjects)
    for (const { importer, exportFn, ints } of allImporters)
      addJwkCase(
        `non-object/${JSON.stringify(v)?.slice(0, 40) ?? String(v)}`,
        importer,
        exportFn,
        ints,
        // Primitives pass through; only objects are deep-copied
        // (JSON round-tripping `undefined` throws).
        v === null || typeof v !== "object" ? v : cloneJson(v),
      );
}

buildJwkCases();

interface PemCase {
  kind: string;
  importName: "importPrivateKey" | "importPublicKey";
  importFn: (pem: string | Buffer) => KeyObject;
  kindForDer: "private" | "public";
  input: unknown;
}

const PEM_CASES: PemCase[] = [];

function buildPemCases(): void {
  for (const [name, pem] of Object.entries(PEMS)) {
    for (const side of [
      {
        importName: "importPrivateKey" as const,
        importFn: importPrivateKey,
        kindForDer: "private" as const,
      },
      {
        importName: "importPublicKey" as const,
        importFn: importPublicKey,
        kindForDer: "public" as const,
      },
    ]) {
      for (let i = 0; i < 18; i++)
        PEM_CASES.push({
          kind: `mutation/${name}`,
          ...side,
          input: mutatePem(pem),
        });
      for (const [label, input] of [
        ["header-swap", swapPemHeader(pem)],
        ["truncated-half", pem.slice(0, Math.floor(pem.length / 2))],
        ["no-footer", pem.split("\n").slice(0, -2).join("\n")],
        ["trailing-garbage", `${pem}\nTRAILER\n`],
        ["leading-garbage", `LEADER\n${pem}`],
        ["empty", ""],
        ["whitespace-only", "   \n\t  "],
        ["armor-only", "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"],
      ] as const)
        PEM_CASES.push({ kind: `synthetic/${name}/${label}`, ...side, input });
      PEM_CASES.push({
        kind: `buffer/${name}`,
        ...side,
        input: Buffer.from(pem, "utf8"),
      });
    }
  }
  const nonStrings: unknown[] = [
    null,
    undefined,
    0,
    42,
    {},
    [],
    true,
    Buffer.from("garbage, not a PEM"),
    Buffer.from(""),
  ];
  for (const v of nonStrings)
    for (const side of [
      {
        importName: "importPrivateKey" as const,
        importFn: importPrivateKey,
        kindForDer: "private" as const,
      },
      {
        importName: "importPublicKey" as const,
        importFn: importPublicKey,
        kindForDer: "public" as const,
      },
    ])
      PEM_CASES.push({
        kind: `non-string/${String(v)?.slice(0, 24)}`,
        ...side,
        input: v,
      });
  // One pathological size: a 200KB base64-looking blob must fail fast,
  // never hang the decoder.
  const huge = `-----BEGIN PRIVATE KEY-----\n${"QUJD".repeat(50000)}\n-----END PRIVATE KEY-----\n`;
  for (const side of [
    {
      importName: "importPrivateKey" as const,
      importFn: importPrivateKey,
      kindForDer: "private" as const,
    },
    {
      importName: "importPublicKey" as const,
      importFn: importPublicKey,
      kindForDer: "public" as const,
    },
  ])
    PEM_CASES.push({ kind: "huge-blob", ...side, input: huge });
}

buildPemCases();

// ---------------------------------------------------------------------------
// Oracles.
// ---------------------------------------------------------------------------

function bigIntOfBase64url(v: unknown, label: string): bigint {
  assert.equal(
    typeof v,
    "string",
    `${label}: expected a base64url string, got ${v === null ? "null" : typeof v}`,
  );
  assert.ok((v as string).length > 0, `${label}: empty base64url string`);
  return BigInt(`0x${Buffer.from(v as string, "base64url").toString("hex") || "0"}`);
}

/** Accept oracle for JWK importers: the re-exported key material must
 * match the input's material member-for-member. */
function assertJwkMaterialEqual(
  input: unknown,
  reExported: Record<string, unknown>,
  integerMembers: ReadonlySet<string>,
  label: string,
): void {
  assert.equal(
    typeof input,
    "object",
    `${label}: accepted a non-object input`,
  );
  assert.notEqual(input, null, `${label}: accepted a null input`);
  const o = input as Record<string, unknown>;
  for (const [name, value] of Object.entries(reExported)) {
    const raw = o[name];
    if (integerMembers.has(name)) {
      assert.equal(
        bigIntOfBase64url(raw, `${label}/${name}`),
        bigIntOfBase64url(value, `${label}/${name} (re-export)`),
        `${label}: RSA member ${name} changed across the round-trip`,
      );
    } else if (
      typeof value === "string" &&
      (name === "x" || name === "y" || name === "d" || name === "k")
    ) {
      assert.equal(
        typeof raw,
        "string",
        `${label}: accepted but input ${name} is not a string`,
      );
      assert.deepEqual(
        Buffer.from(raw as string, "base64url"),
        Buffer.from(value, "base64url"),
        `${label}: ${name} bytes changed across the round-trip`,
      );
    } else {
      assert.deepEqual(raw, value, `${label}: ${name} changed across the round-trip`);
    }
  }
}

function assertPlainErrorWithPrefix(
  err: unknown,
  prefixes: readonly string[],
  label: string,
): void {
  assert.ok(err instanceof Error, `${label}: escaped a non-Error: ${String(err)}`);
  assert.equal(
    err.constructor,
    Error,
    `${label}: escaped a ${err.constructor.name}, not a plain Error: ${err.message}`,
  );
  assert.ok(
    prefixes.some((p) => err.message.startsWith(p)),
    `${label}: rejection without a known prefix: ${err.message.slice(0, 160)}`,
  );
}

function derBytes(key: KeyObject, kind: "private" | "public"): Buffer {
  return key.export({
    format: "der",
    type: kind === "private" ? "pkcs8" : "spki",
  }) as Buffer;
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

test("fuzz corpus has at least 1000 cases", () => {
  const total = JWK_CASES.length + PEM_CASES.length + DOC_CASES.length;
  assert.ok(total >= 1000, `only ${total} cases`);
  console.log(
    `fuzz: ${JWK_CASES.length} JWK cases + ${PEM_CASES.length} PEM cases + ` +
      `${DOC_CASES.length} JWKS-document cases = ${total}`,
  );
});

test("golden JWKs round-trip byte-identically through their importers", () => {
  for (const f of ["ed", "p256", "p384", "p521", "rsa"] as const) {
    assert.deepEqual(
      PUBLIC_EXPORTERS[f]!(PUBLIC_IMPORTERS[f]!.importFn(cloneJson(PUB_JWKS[f]!))),
      PUB_JWKS[f]!,
      `${f} public JWK`,
    );
    assert.deepEqual(
      PRIVATE_EXPORTERS[f]!(PRIVATE_IMPORTER.importFn(cloneJson(PRIV_JWKS[f]!))),
      PRIV_JWKS[f]!,
      `${f} private JWK`,
    );
  }
  assert.deepEqual(
    exportSymmetricKeyJwk(SYMMETRIC_IMPORTER.importFn(cloneJson(OCT_JWKS["hs256"]!))),
    OCT_JWKS["hs256"]!,
    "oct HS256 JWK",
  );
  assert.deepEqual(
    exportSymmetricKeyJwk(
      SYMMETRIC_IMPORTER.importFn(cloneJson(OCT_JWKS["hs512"]!)),
      { alg: "HS512", kid: "hmac-512" },
    ),
    OCT_JWKS["hs512"]!,
    "oct HS512 JWK",
  );
});

test("JWK importers: either/or contract over the fuzz corpus", () => {
  const dts: number[] = [];
  let accept = 0;
  let reject = 0;
  for (const c of JWK_CASES) {
    const t0 = performance.now();
    let key: KeyObject | undefined;
    let err: unknown;
    try {
      key = c.importer.importFn(c.input);
    } catch (e) {
      err = e;
    }
    dts.push(performance.now() - t0);
    if (err === undefined) {
      accept++;
      assert.ok(key !== undefined, `${c.kind}: import returned undefined`);
      const re = c.exportFn(key) as Record<string, unknown>;
      assertJwkMaterialEqual(
        c.input,
        re,
        c.integerMembers,
        `${c.kind}/${c.importer.name}`,
      );
    } else {
      reject++;
      assertPlainErrorWithPrefix(
        err,
        [`${c.importer.name}: `],
        `${c.kind}/${c.importer.name}`,
      );
    }
  }
  const { median, worst } = assertTimingGuard("JWK import", dts);
  console.log(
    `fuzz: ${JWK_CASES.length} JWK cases, accept ${accept}, reject ${reject}, ` +
      `median ${median.toFixed(2)}ms, worst ${worst.toFixed(1)}ms`,
  );
});

test("PEM importers: either/or contract over the fuzz corpus", () => {
  const dts: number[] = [];
  let accept = 0;
  let reject = 0;
  for (const c of PEM_CASES) {
    const t0 = performance.now();
    let key: KeyObject | undefined;
    let err: unknown;
    try {
      key = c.importFn(c.input as string | Buffer);
    } catch (e) {
      err = e;
    }
    dts.push(performance.now() - t0);
    if (err === undefined) {
      accept++;
      assert.ok(key !== undefined, `${c.kind}: import returned undefined`);
      const rePem =
        c.kindForDer === "private"
          ? exportPrivateKeyPem(key)
          : exportPublicKeyPem(key);
      const key2 = c.importFn(rePem);
      assert.deepEqual(
        derBytes(key2, c.kindForDer),
        derBytes(key, c.kindForDer),
        `${c.kind}/${c.importName}: re-exported PEM re-imports to different key material`,
      );
    } else {
      reject++;
      assertPlainErrorWithPrefix(
        err,
        [`${c.importName}: `, "error:"],
        `${c.kind}/${c.importName}`,
      );
    }
  }
  const { median, worst } = assertTimingGuard("PEM import", dts);
  console.log(
    `fuzz: ${PEM_CASES.length} PEM cases, accept ${accept}, reject ${reject}, ` +
      `median ${median.toFixed(2)}ms, worst ${worst.toFixed(1)}ms`,
  );
});

test("extra JWK members are tolerated and dropped on re-export (RFC 7517)", () => {
  const jwk = {
    ...cloneJson(PUB_JWKS["ed"]!),
    kid: "ed-key-1",
    alg: "EdDSA",
    use: "sig",
    key_ops: ["verify"],
    ext: true,
  };
  const key = importPublicKeyJwk(jwk);
  assert.deepEqual(exportPublicKeyJwk(key), PUB_JWKS["ed"]!);
});

test("non-canonical oct k is refused, and a P-384 JWK is never imported as P-256", () => {
  const k = OCT_JWKS["hs256"]!["k"] as string;
  assert.throws(
    () => importSymmetricKeyJwk({ ...cloneJson(OCT_JWKS["hs256"]!), k: breakCanonical(k) }),
    /not canonical base64url/,
  );
  assert.throws(
    () => importPublicKeyJwkP256(cloneJson(PUB_JWKS["p384"]!)),
    /expected crv "P-256"/,
  );
  assert.throws(
    () => importPublicKeyJwkP384(cloneJson(PUB_JWKS["p256"]!)),
    /expected crv "P-384"/,
  );
});

test("a private PEM imports as its public half through importPublicKey", () => {
  const pub = importPublicKey(PEMS["edPriv"]!);
  assert.equal(pub.type, "public");
  assert.deepEqual(
    pub.export({ format: "der", type: "spki" }),
    ed.publicKey.export({ format: "der", type: "spki" }),
  );
  assert.throws(() => importPrivateKey(PEMS["edPub"]!), Error);
});

// ---------------------------------------------------------------------------
// buildJwksDocument corpus: the publishing half of the JWKS round-trip.
// The expected documents are built from the exporters directly, not by
// calling `buildJwksDocument` itself, so the test does not grade the
// function against its own output.
// ---------------------------------------------------------------------------

function expectedDocEntry(key: KeyObject, kid: string): Record<string, unknown> {
  if (key.asymmetricKeyType === "ed25519")
    return { ...exportPublicKeyJwk(key), kid, alg: "EdDSA" };
  if (key.asymmetricKeyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === "prime256v1")
      return { ...exportPublicKeyJwkP256(key), kid, alg: "ES256" };
    if (curve === "secp384r1")
      return { ...exportPublicKeyJwkP384(key), kid, alg: "ES384" };
    if (curve === "secp521r1")
      return { ...exportPublicKeyJwkP521(key), kid, alg: "ES512" };
  }
  if (key.asymmetricKeyType === "rsa")
    return { ...exportPublicKeyJwkRsa(key), kid, alg: "PS512" };
  throw new Error(`no expected doc entry for ${String(key.asymmetricKeyType)}`);
}

interface DocCase {
  kind: string;
  entries: unknown;
  expect: "accept" | "reject";
  expected?: Record<string, unknown>;
}

const GOLDEN_ENTRIES = [
  { key: ed.publicKey, kid: "ed-key-1" },
  { key: p256.publicKey, kid: "p256-key-1" },
  { key: p384.publicKey, kid: "p384-key-1" },
  { key: p521.publicKey, kid: "p521-key-1" },
  { key: rsa.publicKey, kid: "rsa-key-1" },
];
const GOLDEN_DOC: Record<string, unknown> = {
  keys: GOLDEN_ENTRIES.map((e) => expectedDocEntry(e.key, e.kid)),
};

const DOC_CASES: DocCase[] = [
  { kind: "golden-five", entries: GOLDEN_ENTRIES, expect: "accept", expected: GOLDEN_DOC },
  { kind: "empty", entries: [], expect: "accept", expected: { keys: [] } },
  {
    kind: "single",
    entries: [{ key: ed.publicKey, kid: "ed-key-1" }],
    expect: "accept",
    expected: { keys: [expectedDocEntry(ed.publicKey, "ed-key-1")] },
  },
  {
    kind: "reordered",
    entries: [...GOLDEN_ENTRIES].reverse(),
    expect: "accept",
    expected: {
      keys: [...GOLDEN_ENTRIES].reverse().map((e) => expectedDocEntry(e.key, e.kid)),
    },
  },
  {
    kind: "entry-extra-field",
    entries: [{ key: ed.publicKey, kid: "ed-key-1", foo: "bar" }],
    expect: "accept",
    expected: { keys: [expectedDocEntry(ed.publicKey, "ed-key-1")] },
  },
  {
    kind: "same-key-two-kids",
    entries: [
      { key: ed.publicKey, kid: "ed-key-1" },
      { key: ed.publicKey, kid: "ed-key-2" },
    ],
    expect: "accept",
    expected: {
      keys: [
        expectedDocEntry(ed.publicKey, "ed-key-1"),
        expectedDocEntry(ed.publicKey, "ed-key-2"),
      ],
    },
  },
  {
    kind: "other-kid",
    entries: [{ key: rsa.publicKey, kid: "rotated-2026-12" }],
    expect: "accept",
    expected: { keys: [expectedDocEntry(rsa.publicKey, "rotated-2026-12")] },
  },
  {
    kind: "duplicate-kid",
    entries: [
      { key: ed.publicKey, kid: "dup" },
      { key: p256.publicKey, kid: "dup" },
    ],
    expect: "reject",
  },
  {
    kind: "empty-kid",
    entries: [{ key: ed.publicKey, kid: "" }],
    expect: "reject",
  },
  {
    kind: "numeric-kid",
    entries: [{ key: ed.publicKey, kid: 123 }],
    expect: "reject",
  },
  {
    kind: "missing-kid",
    entries: [{ key: ed.publicKey }],
    expect: "reject",
  },
  { kind: "null-entry", entries: [null], expect: "reject" },
  { kind: "string-entry", entries: ["not-an-entry"], expect: "reject" },
  { kind: "array-entry", entries: [[ed.publicKey, "ed-key-1"]], expect: "reject" },
  {
    kind: "missing-key",
    entries: [{ kid: "ed-key-1" }],
    expect: "reject",
  },
  {
    kind: "null-key",
    entries: [{ key: null, kid: "ed-key-1" }],
    expect: "reject",
  },
  {
    kind: "secret-key",
    entries: [{ key: secret32, kid: "hmac-1" }],
    expect: "reject",
  },
  {
    kind: "private-key",
    entries: [{ key: ed.privateKey, kid: "ed-key-1" }],
    expect: "reject",
  },
  {
    kind: "unsupported-curve",
    entries: [
      {
        key: generateKeyPairSync("ec", { namedCurve: "secp256k1" }).publicKey,
        kid: "k256-key-1",
      },
    ],
    expect: "reject",
  },
  { kind: "non-array-null", entries: null, expect: "reject" },
  { kind: "non-array-string", entries: "not-an-array", expect: "reject" },
  { kind: "non-array-number", entries: 42, expect: "reject" },
  { kind: "non-array-object", entries: { keys: [] }, expect: "reject" },
];

test("buildJwksDocument: either/or contract over the fuzz corpus", () => {
  let accept = 0;
  let reject = 0;
  for (const c of DOC_CASES) {
    let doc: unknown;
    let err: unknown;
    try {
      doc = buildJwksDocument(
        c.entries as Parameters<typeof buildJwksDocument>[0],
      );
    } catch (e) {
      err = e;
    }
    if (c.expect === "accept") {
      assert.equal(
        err,
        undefined,
        `${c.kind}: expected accept, got ${(err as Error | undefined)?.message}`,
      );
      assert.deepEqual(doc, c.expected, `${c.kind}: document differs from expected`);
      accept++;
    } else {
      assert.ok(err !== undefined, `${c.kind}: expected rejection, was accepted`);
      assertPlainErrorWithPrefix(err, ["buildJwksDocument: "], c.kind);
      reject++;
    }
  }
  console.log(
    `fuzz: ${DOC_CASES.length} JWKS-document cases, accept ${accept}, reject ${reject}`,
  );
});
