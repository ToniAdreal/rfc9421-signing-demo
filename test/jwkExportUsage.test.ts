import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { KeyObject } from "node:crypto";
import {
  buildJwksDocument,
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
  JwksKeyStore,
  secretKey,
  signRequest,
  verifyRequest,
} from "../src/index.js";

const CREATED = 1700000000;
const SECRET_32 = secretKey(Buffer.alloc(32, 7));

function freshReq() {
  return {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {} as Record<string, string>,
    body: '{"amount":100}',
  };
}

/**
 * Serve `getBody()` (re-read per request) from a local HTTP server on an
 * ephemeral port, same pattern as test/jwks.test.ts.
 */
async function serve(
  getBody: () => string,
): Promise<{ server: Server; url: string }> {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(getBody());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(typeof addr === "object" && addr !== null);
  return { server, url: `http://127.0.0.1:${addr.port}/.well-known/jwks.json` };
}

function close(server: Server): Promise<void> {
  return new Promise((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve())),
  );
}

test("jwk export usage: ed25519 annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const { publicKey } = generateEd25519KeyPair();
  const annotated = exportPublicKeyJwk(publicKey, { includeUsage: true });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  // A JSON round-trip (the wire shape) still imports to the same key.
  const imported = importPublicKeyJwk(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(exportPublicKeyJwk(imported, { includeUsage: true }), annotated);
  assert.equal(exportPublicKeyJwk(imported).use, undefined);
});

test("jwk export usage: P-256 annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const { publicKey } = generateP256KeyPair();
  const annotated = exportPublicKeyJwkP256(publicKey, { includeUsage: true });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  const imported = importPublicKeyJwkP256(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(
    exportPublicKeyJwkP256(imported, { includeUsage: true }),
    annotated,
  );
});

test("jwk export usage: P-384 annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const { publicKey } = generateP384KeyPair();
  const annotated = exportPublicKeyJwkP384(publicKey, { includeUsage: true });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  const imported = importPublicKeyJwkP384(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(
    exportPublicKeyJwkP384(imported, { includeUsage: true }),
    annotated,
  );
});

test("jwk export usage: P-521 annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const { publicKey } = generateP521KeyPair();
  const annotated = exportPublicKeyJwkP521(publicKey, { includeUsage: true });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  const imported = importPublicKeyJwkP521(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(
    exportPublicKeyJwkP521(imported, { includeUsage: true }),
    annotated,
  );
});

test("jwk export usage: RSA annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const { publicKey } = generateRsaPssKeyPair();
  const annotated = exportPublicKeyJwkRsa(publicKey, { includeUsage: true });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  const imported = importPublicKeyJwkRsa(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(
    exportPublicKeyJwkRsa(imported, { includeUsage: true }),
    annotated,
  );
});

test("jwk export usage: oct annotated JWK carries use/key_ops and round-trips through the importer", () => {
  const annotated = exportSymmetricKeyJwk(SECRET_32, {
    alg: "HS256",
    kid: "hmac-key-1",
    includeUsage: true,
  });
  assert.equal(annotated.use, "sig");
  assert.deepEqual(annotated.key_ops, ["verify"]);
  const imported = importSymmetricKeyJwk(JSON.parse(JSON.stringify(annotated)));
  assert.deepEqual(
    exportSymmetricKeyJwk(imported, {
      alg: "HS256",
      kid: "hmac-key-1",
      includeUsage: true,
    }),
    annotated,
  );
});

function assertBareShape(name: string, jwk: object, keys: string[]): void {
  assert.deepEqual(Object.keys(jwk), keys);
  assert.equal("use" in jwk, false, name);
  assert.equal("key_ops" in jwk, false, name);
}

test("jwk export usage: default export is the bare shape, and includeUsage: false matches it", () => {
  const ed = generateEd25519KeyPair().publicKey;
  const p256 = generateP256KeyPair().publicKey;
  const p384 = generateP384KeyPair().publicKey;
  const p521 = generateP521KeyPair().publicKey;
  const rsa = generateRsaPssKeyPair().publicKey;
  const bareEd = exportPublicKeyJwk(ed);
  const bareP256 = exportPublicKeyJwkP256(p256);
  const bareP384 = exportPublicKeyJwkP384(p384);
  const bareP521 = exportPublicKeyJwkP521(p521);
  const bareRsa = exportPublicKeyJwkRsa(rsa);
  const bareOct = exportSymmetricKeyJwk(SECRET_32);
  assertBareShape("ed25519", bareEd, ["kty", "crv", "x"]);
  assertBareShape("P-256", bareP256, ["kty", "crv", "x", "y"]);
  assertBareShape("P-384", bareP384, ["kty", "crv", "x", "y"]);
  assertBareShape("P-521", bareP521, ["kty", "crv", "x", "y"]);
  assertBareShape("RSA", bareRsa, ["kty", "n", "e"]);
  assertBareShape("oct", bareOct, ["kty", "k"]);
  // Explicit false is the default, not a third shape.
  assert.deepEqual(exportPublicKeyJwk(ed, { includeUsage: false }), bareEd);
  assert.deepEqual(
    exportSymmetricKeyJwk(SECRET_32, { includeUsage: false }),
    bareOct,
  );
});

test("jwk export usage: buildJwksDocument annotates every entry when includeUsage is set, and none by default", () => {
  const ed = generateEd25519KeyPair().publicKey;
  const p256 = generateP256KeyPair().publicKey;
  const annotated = buildJwksDocument(
    [
      { key: ed, kid: "ed-key-1" },
      { key: p256, kid: "p256-key-1" },
    ],
    { includeUsage: true },
  );
  assert.deepEqual(annotated, {
    keys: [
      {
        ...exportPublicKeyJwk(ed, { includeUsage: true }),
        kid: "ed-key-1",
        alg: "EdDSA",
      },
      {
        ...exportPublicKeyJwkP256(p256, { includeUsage: true }),
        kid: "p256-key-1",
        alg: "ES256",
      },
    ],
  });
  for (const key of annotated.keys) {
    assert.equal(key.use, "sig");
    assert.deepEqual(key.key_ops, ["verify"]);
  }
  const bare = buildJwksDocument([
    { key: ed, kid: "ed-key-1" },
    { key: p256, kid: "p256-key-1" },
  ]);
  for (const key of bare.keys) {
    assert.equal("use" in key, false);
    assert.equal("key_ops" in key, false);
  }
  assert.deepEqual(
    buildJwksDocument(
      [
        { key: ed, kid: "ed-key-1" },
        { key: p256, kid: "p256-key-1" },
      ],
      { includeUsage: false },
    ),
    bare,
  );
});

test("jwk export usage: an annotated JWKS document refreshes into JwksKeyStore and verifies (ed25519 + oct)", async () => {
  const ed = generateEd25519KeyPair();
  const doc = {
    keys: [
      ...buildJwksDocument([{ key: ed.publicKey, kid: "ed-key-1" }], {
        includeUsage: true,
      }).keys,
      exportSymmetricKeyJwk(SECRET_32, {
        alg: "HS256",
        kid: "hmac-key-1",
        includeUsage: true,
      }),
    ],
  };
  const { server, url } = await serve(() => JSON.stringify(doc));
  try {
    const store = new JwksKeyStore(url);
    await store.refresh();
    assert.equal(store.size, 2);
    const signedEd = signRequest(freshReq(), {
      keyId: "ed-key-1",
      alg: "ed25519",
      key: ed.privateKey,
      created: CREATED,
    });
    const edRes = verifyRequest(signedEd, {
      keyResolver: store.resolve,
      now: CREATED,
    });
    assert.equal(edRes.ok, true);
    assert.equal(edRes.keyId, "ed-key-1");
    const signedHmac = signRequest(freshReq(), {
      keyId: "hmac-key-1",
      alg: "hmac-sha256",
      key: SECRET_32,
      created: CREATED,
    });
    const hmacRes = verifyRequest(signedHmac, {
      keyResolver: store.resolve,
      now: CREATED,
    });
    assert.equal(hmacRes.ok, true);
    assert.equal(hmacRes.keyId, "hmac-key-1");
  } finally {
    await close(server);
  }
});

test("jwk export usage: use \"enc\" and key_ops without \"verify\" are still refused by the importers", () => {
  const { publicKey } = generateEd25519KeyPair();
  const annotated = exportPublicKeyJwk(publicKey, { includeUsage: true });
  assert.throws(
    () => importPublicKeyJwk({ ...annotated, use: "enc" }),
    /unsupported "use" "enc"/,
  );
  assert.throws(
    () => importPublicKeyJwk({ ...annotated, key_ops: ["sign"] }),
    /"key_ops" must include "verify"/,
  );
  const oct = exportSymmetricKeyJwk(SECRET_32, { includeUsage: true });
  assert.throws(
    () => importSymmetricKeyJwk({ ...oct, use: "enc" }),
    /unsupported "use" "enc"/,
  );
  assert.throws(
    () => importSymmetricKeyJwk({ ...oct, key_ops: ["encrypt"] }),
    /"key_ops" must include "verify"/,
  );
});

test("jwk export usage: a non-boolean includeUsage is a caller-configuration error", () => {
  const { publicKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      exportPublicKeyJwk(publicKey, {
        includeUsage: "yes" as unknown as boolean,
      }),
    /exportPublicKeyJwk: `includeUsage` must be a boolean, got "yes"/,
  );
  assert.throws(
    () =>
      exportPublicKeyJwkP256(generateP256KeyPair().publicKey, {
        includeUsage: 1 as unknown as boolean,
      }),
    /exportPublicKeyJwkP256: `includeUsage` must be a boolean, got 1/,
  );
  assert.throws(
    () =>
      exportSymmetricKeyJwk(SECRET_32, {
        includeUsage: "yes" as unknown as boolean,
      }),
    /exportSymmetricKeyJwk: `includeUsage` must be a boolean, got "yes"/,
  );
  assert.throws(
    () =>
      buildJwksDocument([{ key: publicKey, kid: "ed-key-1" }], {
        includeUsage: 1 as unknown as boolean,
      }),
    /buildJwksDocument: `includeUsage` must be a boolean, got 1/,
  );
  // The resolver-facing KeyObject is untouched by the new option.
  const resolved: KeyObject | undefined = importPublicKeyJwk(
    exportPublicKeyJwk(publicKey, { includeUsage: true }),
  );
  assert.ok(resolved !== undefined);
});
