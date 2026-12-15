import test from "node:test";
import assert from "node:assert/strict";
import {
  bodyToBuffer,
  contentDigest,
  digest,
  generateEd25519KeyPair,
  signRequest,
  verifyRequest,
  type BodyInput,
} from "../src/index.js";

/**
 * `BodyInput` is `string | Buffer | Uint8Array` (src/digest.ts). Every
 * digest entry point promises the three forms hash the same bytes for
 * the same content; these pins lock that equivalence directly, per
 * form, per algorithm, against hand-pinned golden values — not merely
 * "all three agree", which would stay green if all three drifted
 * together (e.g. a future normalization encoding strings as latin1).
 */

const JSON_BODY = '{"amount":100.00,"currency":"USD"}';
const JSON_SHA256 =
  "sha-256=:qHycHWk7IkbwexRKk+xxmcx9yK3dOFd1TTawJhW6NrQ=:";
const JSON_SHA512 =
  "sha-512=:IVJsvrg3bjX8PGlZxcOsH+KTlnxLh7sLadQHrbsDfwNzo9VQQRTUTKYlmcsgNzctXmo+I9vDOVyYWITDlUYzAA==:";

const EMPTY_SHA256 =
  "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";
const EMPTY_SHA512 =
  "sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:";

// Multibyte UTF-8: accented latin (2 bytes), an astral emoji (4 bytes,
// a surrogate pair in UTF-16), and CJK (3 bytes each).
const MULTI_BODY = '{"note":"héllo 🌍 支付","amount":42}';
const MULTI_SHA256 =
  "sha-256=:We6kGzACX5BB8DvM7sI+MBsVhkODq1bcMbKn/0ZZyt4=:";
const MULTI_SHA512 =
  "sha-512=:XyAFfEZ87kbUANrP9wTyYRaTS5ju6EAExF79qtinCEJlKPBDgsLtq8q/98Qpxf2UWV1AvdjjRUUgY6jJ372NAg==:";

// Raw bytes a UTF-8 string cannot express (NUL, 0xFF, 0x80).
const BINARY_BYTES = [0, 255, 1, 254, 128, 10, 13, 0, 42];
const BINARY_SHA256 =
  "sha-256=:xFjQBvjx8Zlf/NZNFWeRej9/aHHsf+GClcOrAQkbSBc=:";
const BINARY_SHA512 =
  "sha-512=:it8a/0tYKmkPENNA7vLaT+XTAN806jd2dllrWf4EgnFsv5/7U4KwBbpRvAYNVUPVVjbGfM+RKIjmlVeRJjY1IA==:";

function threeForms(text: string): [BodyInput, BodyInput, BodyInput] {
  const bytes = Buffer.from(text, "utf8");
  return [text, bytes, new Uint8Array(bytes)];
}

test("JSON body: string/Buffer/Uint8Array content-digest sha-256 identical, golden", () => {
  const [asString, asBuffer, asView] = threeForms(JSON_BODY);
  assert.equal(contentDigest(asString, "sha-256"), JSON_SHA256);
  assert.equal(contentDigest(asBuffer, "sha-256"), JSON_SHA256);
  assert.equal(contentDigest(asView, "sha-256"), JSON_SHA256);
});

test("JSON body: string/Buffer/Uint8Array content-digest sha-512 identical, golden", () => {
  const [asString, asBuffer, asView] = threeForms(JSON_BODY);
  assert.equal(contentDigest(asString, "sha-512"), JSON_SHA512);
  assert.equal(contentDigest(asBuffer, "sha-512"), JSON_SHA512);
  assert.equal(contentDigest(asView, "sha-512"), JSON_SHA512);
});

test("JSON body: the legacy digest() agrees across the three forms too", () => {
  const [asString, asBuffer, asView] = threeForms(JSON_BODY);
  assert.equal(digest(asString, "sha-256"), JSON_SHA256);
  assert.equal(digest(asBuffer, "sha-256"), JSON_SHA256);
  assert.equal(digest(asView, "sha-256"), JSON_SHA256);
  assert.equal(digest(asView, "sha-512"), JSON_SHA512);
});

test("contentDigest default algorithm is sha-512 in all three forms", () => {
  const [asString, asBuffer, asView] = threeForms(JSON_BODY);
  assert.equal(contentDigest(asString), JSON_SHA512);
  assert.equal(contentDigest(asBuffer), JSON_SHA512);
  assert.equal(contentDigest(asView), JSON_SHA512);
});

test("empty body: all three forms hash as the well-known empty digest", () => {
  const forms: BodyInput[] = ["", Buffer.alloc(0), new Uint8Array(0)];
  for (const form of forms) {
    assert.equal(contentDigest(form, "sha-256"), EMPTY_SHA256);
    assert.equal(contentDigest(form, "sha-512"), EMPTY_SHA512);
    assert.equal(digest(form, "sha-256"), EMPTY_SHA256);
    assert.equal(digest(form, "sha-512"), EMPTY_SHA512);
  }
});

test("multibyte body: the string form encodes UTF-8, not UTF-16 code units", () => {
  // The fixture must actually be multibyte, or the equivalence pins
  // below would pass vacuously under a wrong single-byte encoding.
  assert.ok(Buffer.byteLength(MULTI_BODY, "utf8") > MULTI_BODY.length);
  assert.equal(Buffer.byteLength(MULTI_BODY, "utf8"), 41);
  assert.deepEqual(
    bodyToBuffer(MULTI_BODY),
    Buffer.from(MULTI_BODY, "utf8"),
  );
});

test("multibyte body: three forms identical under sha-256, golden", () => {
  const [asString, asBuffer, asView] = threeForms(MULTI_BODY);
  assert.equal(contentDigest(asString, "sha-256"), MULTI_SHA256);
  assert.equal(contentDigest(asBuffer, "sha-256"), MULTI_SHA256);
  assert.equal(contentDigest(asView, "sha-256"), MULTI_SHA256);
});

test("multibyte body: three forms identical under sha-512, golden", () => {
  const [asString, asBuffer, asView] = threeForms(MULTI_BODY);
  assert.equal(contentDigest(asString, "sha-512"), MULTI_SHA512);
  assert.equal(contentDigest(asBuffer, "sha-512"), MULTI_SHA512);
  assert.equal(contentDigest(asView, "sha-512"), MULTI_SHA512);
  assert.equal(digest(asView, "sha-512"), MULTI_SHA512);
});

test("binary body: Buffer and Uint8Array agree under both algorithms, golden", () => {
  const asBuffer = Buffer.from(BINARY_BYTES);
  const asView = new Uint8Array(BINARY_BYTES);
  assert.equal(contentDigest(asBuffer, "sha-256"), BINARY_SHA256);
  assert.equal(contentDigest(asView, "sha-256"), BINARY_SHA256);
  assert.equal(contentDigest(asBuffer, "sha-512"), BINARY_SHA512);
  assert.equal(contentDigest(asView, "sha-512"), BINARY_SHA512);
});

test("a Uint8Array subarray hashes only its viewed slice, never the backing store", () => {
  const store = new Uint8Array([9, 9, 104, 101, 108, 108, 111, 9, 9]);
  const slice = store.subarray(2, 7); // "hello"
  assert.equal(
    contentDigest(slice, "sha-256"),
    "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
  );
  assert.equal(contentDigest(slice, "sha-256"), contentDigest("hello", "sha-256"));
});

test("a Uint8Array view with a byteOffset hashes only its window", () => {
  const backing = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer;
  const window = new Uint8Array(backing, 2, 3); // [3, 4, 5]
  assert.deepEqual(bodyToBuffer(window), Buffer.from([3, 4, 5]));
  assert.equal(
    contentDigest(window, "sha-256"),
    contentDigest(Buffer.from([3, 4, 5]), "sha-256"),
  );
});

test("bodyToBuffer: Buffer passes through by identity, Uint8Array is copied detached", () => {
  const buf = Buffer.from("hello", "utf8");
  assert.equal(bodyToBuffer(buf), buf);
  const store = new Uint8Array([104, 101, 108, 108, 111]);
  const copied = bodyToBuffer(store);
  store[0] = 72; // mutate the backing store after conversion
  assert.deepEqual(copied, Buffer.from("hello", "utf8"));
});

test("bodyToBuffer refuses non-BodyInput shapes with its named message", () => {
  for (const bad of [123, null, undefined, {}, [1, 2]] as unknown[]) {
    assert.throws(
      () => bodyToBuffer(bad as BodyInput),
      /body must be a string, a Buffer, or a Uint8Array/,
    );
  }
  assert.throws(
    () => contentDigest(123 as unknown as string),
    /contentDigest: "body" must be a string, a Buffer, or a Uint8Array, got number/,
  );
});

// --- cross-form end-to-end: the form the signer used must not matter
// to the verifier, only the bytes ---

const CREATED = 1700000000;
const { publicKey, privateKey } = generateEd25519KeyPair();

function signWith(body: BodyInput) {
  return signRequest(
    { method: "POST", url: "https://api.example.com/v1/payments", headers: {}, body },
    {
      key: privateKey,
      alg: "ed25519",
      created: CREATED,
      keyId: "k",
      coveredComponents: ["@method", "@authority", "@path", "content-digest"],
    },
  );
}

test("signed as Uint8Array, verified as string: verifies", () => {
  const signed = signWith(new Uint8Array(Buffer.from(JSON_BODY, "utf8")));
  const res = verifyRequest(
    { ...signed, body: JSON_BODY },
    { key: publicKey, now: CREATED + 60 },
  );
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("signed as string, verified as Buffer: verifies", () => {
  const signed = signWith(JSON_BODY);
  const res = verifyRequest(
    { ...signed, body: Buffer.from(JSON_BODY, "utf8") },
    { key: publicKey, now: CREATED + 60 },
  );
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("signed as Buffer (multibyte), verified as Uint8Array: verifies", () => {
  const signed = signWith(Buffer.from(MULTI_BODY, "utf8"));
  const res = verifyRequest(
    { ...signed, body: new Uint8Array(Buffer.from(MULTI_BODY, "utf8")) },
    { key: publicKey, now: CREATED + 60 },
  );
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("one byte flipped in the Uint8Array form: BODY_DIGEST_MISMATCH", () => {
  // The equivalence above is byte-exactness, not leniency: a single
  // changed byte in any form must still break the binding.
  const signed = signWith(JSON_BODY);
  const tampered = new Uint8Array(Buffer.from(JSON_BODY, "utf8"));
  tampered[10] = tampered[10]! ^ 0x01;
  const res = verifyRequest(
    { ...signed, body: tampered },
    { key: publicKey, now: CREATED + 60 },
  );
  assert.equal(res.ok, false);
  assert.equal(res.code, "BODY_DIGEST_MISMATCH");
});
