import test from "node:test";
import assert from "node:assert/strict";
import {
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportSymmetricKeyJwk,
  generateEd25519KeyPair,
  generateP256KeyPair,
  generateP384KeyPair,
  generateP521KeyPair,
  generateRsaPssKeyPair,
  importPublicKeyJwk,
  importPublicKeyJwkP256,
  importPublicKeyJwkP384,
  importPublicKeyJwkP521,
  importPublicKeyJwkRsa,
  importSymmetricKeyJwk,
  secretKey,
} from "../src/index.js";

/**
 * Key-use gating on the public-key / symmetric JWK importers
 * (backlog #1560): a JWK that declares its purpose must declare a
 * signing/verification purpose. `use` present and not `"sig"` is
 * refused, and `key_ops` present without `"verify"` is refused — the
 * same policy `importPrivateKeyJwk` already enforces with `"sign"`,
 * and the same filter `JwksKeyStore.refresh()` applies before import
 * (#940). A JWK carrying neither field is still accepted (backward
 * compatible: both fields are optional in a JWK, and most published
 * verification keys declare neither).
 *
 * Every rejection below is a plain `Error` carrying the caller's
 * `invalid JWK:` prefix, never a bare `TypeError` — this is key
 * setup, not signature checking.
 */

// Fresh goldens per run, exported once and reused across the cases.
const ED = exportPublicKeyJwk(generateEd25519KeyPair().publicKey);
const P256 = exportPublicKeyJwkP256(generateP256KeyPair().publicKey);
const P384 = exportPublicKeyJwkP384(generateP384KeyPair().publicKey);
const P521 = exportPublicKeyJwkP521(generateP521KeyPair().publicKey);
const RSA = exportPublicKeyJwkRsa(generateRsaPssKeyPair().publicKey);
const OCT = exportSymmetricKeyJwk(secretKey(Buffer.alloc(32, 7)));

test("ed25519: `use: \"enc\"` is refused", () => {
  assert.throws(
    () => importPublicKeyJwk({ ...ED, use: "enc" }),
    /importPublicKeyJwk: invalid JWK: unsupported "use" "enc" for a verification key \(only "sig" is accepted; an "enc" key cannot verify\)/,
  );
});

test("ed25519: `key_ops` without `\"verify\"` is refused", () => {
  assert.throws(
    () => importPublicKeyJwk({ ...ED, key_ops: ["encrypt"] }),
    /importPublicKeyJwk: invalid JWK: "key_ops" must include "verify" for a verification key, got \["encrypt"\]/,
  );
  assert.throws(
    () => importPublicKeyJwk({ ...ED, key_ops: ["sign"] }),
    /importPublicKeyJwk: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.throws(
    () => importPublicKeyJwk({ ...ED, key_ops: [] }),
    /importPublicKeyJwk: invalid JWK: "key_ops" must include "verify"/,
  );
});

test("ed25519: `use: \"sig\"` and `key_ops: [\"verify\"]` pass, and the key round-trips", () => {
  const imported = importPublicKeyJwk({ ...ED, use: "sig", key_ops: ["verify"] });
  assert.deepEqual(exportPublicKeyJwk(imported), ED);
  const withSignVerify = importPublicKeyJwk({ ...ED, key_ops: ["sign", "verify"] });
  assert.deepEqual(exportPublicKeyJwk(withSignVerify), ED);
});

test("ed25519: no `use` / `key_ops` still passes (backward compatible)", () => {
  const imported = importPublicKeyJwk(JSON.parse(JSON.stringify(ED)) as unknown);
  assert.deepEqual(exportPublicKeyJwk(imported), ED);
});

test("ed25519: malformed `use` / `key_ops` fail closed, never coerced", () => {
  assert.throws(
    () => importPublicKeyJwk({ ...ED, use: 123 }),
    /importPublicKeyJwk: invalid JWK: unsupported "use" 123/,
  );
  assert.throws(
    () => importPublicKeyJwk({ ...ED, key_ops: "verify" }),
    /importPublicKeyJwk: invalid JWK: "key_ops" must be an array of strings when present/,
  );
  assert.throws(
    () => importPublicKeyJwk({ ...ED, key_ops: [123] }),
    /importPublicKeyJwk: invalid JWK: "key_ops" must be an array of strings when present/,
  );
});

test("P-256: `use: \"enc\"` and `key_ops` without `\"verify\"` are refused", () => {
  assert.throws(
    () => importPublicKeyJwkP256({ ...P256, use: "enc" }),
    /importPublicKeyJwkP256: invalid JWK: unsupported "use" "enc"/,
  );
  assert.throws(
    () => importPublicKeyJwkP256({ ...P256, key_ops: ["sign"] }),
    /importPublicKeyJwkP256: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.deepEqual(
    exportPublicKeyJwkP256(importPublicKeyJwkP256({ ...P256, use: "sig", key_ops: ["verify"] })),
    P256,
  );
});

test("P-384: `use: \"enc\"` and `key_ops` without `\"verify\"` are refused", () => {
  assert.throws(
    () => importPublicKeyJwkP384({ ...P384, use: "enc" }),
    /importPublicKeyJwkP384: invalid JWK: unsupported "use" "enc"/,
  );
  assert.throws(
    () => importPublicKeyJwkP384({ ...P384, key_ops: ["sign"] }),
    /importPublicKeyJwkP384: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.deepEqual(
    exportPublicKeyJwkP384(importPublicKeyJwkP384({ ...P384, use: "sig", key_ops: ["verify"] })),
    P384,
  );
});

test("P-521: `use: \"enc\"` and `key_ops` without `\"verify\"` are refused", () => {
  assert.throws(
    () => importPublicKeyJwkP521({ ...P521, use: "enc" }),
    /importPublicKeyJwkP521: invalid JWK: unsupported "use" "enc"/,
  );
  assert.throws(
    () => importPublicKeyJwkP521({ ...P521, key_ops: ["sign"] }),
    /importPublicKeyJwkP521: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.deepEqual(
    exportPublicKeyJwkP521(importPublicKeyJwkP521({ ...P521, use: "sig", key_ops: ["verify"] })),
    P521,
  );
});

test("RSA: `use: \"enc\"` and `key_ops` without `\"verify\"` are refused", () => {
  assert.throws(
    () => importPublicKeyJwkRsa({ ...RSA, use: "enc" }),
    /importPublicKeyJwkRsa: invalid JWK: unsupported "use" "enc"/,
  );
  assert.throws(
    () => importPublicKeyJwkRsa({ ...RSA, key_ops: ["encrypt"] }),
    /importPublicKeyJwkRsa: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.deepEqual(
    exportPublicKeyJwkRsa(importPublicKeyJwkRsa({ ...RSA, use: "sig", key_ops: ["verify"] })),
    RSA,
  );
});

test("oct: `use: \"enc\"` and `key_ops` without `\"verify\"` are refused", () => {
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, use: "enc" }),
    /importSymmetricKeyJwk: invalid JWK: unsupported "use" "enc"/,
  );
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, key_ops: ["encrypt"] }),
    /importSymmetricKeyJwk: invalid JWK: "key_ops" must include "verify"/,
  );
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, key_ops: ["sign"] }),
    /importSymmetricKeyJwk: invalid JWK: "key_ops" must include "verify"/,
  );
});

test("oct: `use: \"sig\"` and `key_ops: [\"verify\"]` pass, and the secret round-trips", () => {
  const imported = importSymmetricKeyJwk({ ...OCT, use: "sig", key_ops: ["verify"] });
  const reexported = imported.export({ format: "jwk" }) as unknown as { k: string };
  assert.equal(reexported.k, OCT.k);
  const bare = importSymmetricKeyJwk(JSON.parse(JSON.stringify(OCT)) as unknown);
  assert.equal(
    (bare.export({ format: "jwk" }) as unknown as { k: string }).k,
    OCT.k,
  );
});

test("oct: malformed `use` / `key_ops` fail closed, never coerced", () => {
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, use: 123 }),
    /importSymmetricKeyJwk: invalid JWK: unsupported "use" 123/,
  );
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, key_ops: "verify" }),
    /importSymmetricKeyJwk: invalid JWK: "key_ops" must be an array of strings when present/,
  );
  assert.throws(
    () => importSymmetricKeyJwk({ ...OCT, key_ops: [123] }),
    /importSymmetricKeyJwk: invalid JWK: "key_ops" must be an array of strings when present/,
  );
});
