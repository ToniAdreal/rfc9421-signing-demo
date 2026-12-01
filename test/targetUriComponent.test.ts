import test from "node:test";
import assert from "node:assert/strict";
import {
  buildSignatureBase,
  generateEd25519KeyPair,
  signRequest,
  signResponse,
  verifyRequest,
  verifyResponse,
  type RequestLike,
} from "../src/index.js";

const CREATED = 1700000000;
const COVERED = ["@method", "@target-uri"];
const URL = "https://api.example.com/v1/payments?a=1";

function makeReq(url: string): RequestLike {
  return { method: "POST", url, headers: {} };
}

function sign(url: string, coveredComponents: string[] = COVERED) {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(makeReq(url), {
    keyId: "tu1",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    coveredComponents,
  });
  return { signed, publicKey };
}

test("sign→verify round-trip with @target-uri covered (with query)", () => {
  const { signed, publicKey } = sign(URL);
  assert.match(signed.headers["signature-input"]!, /"@target-uri"/);
  const res = verifyRequest(signed, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, true);
});

test("tampered scheme fails with SIGNATURE_MISMATCH", () => {
  const { signed, publicKey } = sign(URL);
  const tampered = { ...signed, url: "http://api.example.com/v1/payments?a=1" };
  const res = verifyRequest(tampered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("tampered authority fails with SIGNATURE_MISMATCH", () => {
  const { signed, publicKey } = sign(URL);
  const tampered = { ...signed, url: "https://other.example.net/v1/payments?a=1" };
  const res = verifyRequest(tampered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("tampered path fails with SIGNATURE_MISMATCH", () => {
  const { signed, publicKey } = sign(URL);
  const tampered = { ...signed, url: "https://api.example.com/v1/refunds?a=1" };
  const res = verifyRequest(tampered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("tampered query fails with SIGNATURE_MISMATCH", () => {
  const { signed, publicKey } = sign(URL);
  const tampered = { ...signed, url: "https://api.example.com/v1/payments?a=2" };
  const res = verifyRequest(tampered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("golden signature base: RFC 9421 §2.2.2 example URL, full byte assertion", () => {
  const base = buildSignatureBase(
    ["@method", "@target-uri"],
    makeReq("https://www.example.com/path?param=value"),
    { created: CREATED, keyid: "k1", alg: "ed25519" },
  );
  assert.equal(
    base,
    `"@method": POST\n` +
      `"@target-uri": https://www.example.com/path?param=value\n` +
      `"@signature-params": ("@method" "@target-uri");created=1700000000;keyid="k1";alg="ed25519"`,
  );
});

test("only @target-uri covered: a scheme/authority change alone breaks verification (unlike @request-target)", () => {
  const { signed, publicKey } = sign(URL, ["@target-uri"]);
  // Same path+query on another scheme still fails: @target-uri binds
  // the full absolute URI, scheme and authority included.
  const movedScheme = { ...signed, url: "http://api.example.com/v1/payments?a=1" };
  const resScheme = verifyRequest(movedScheme, { key: publicKey, now: CREATED + 60 });
  assert.equal(resScheme.ok, false);
  assert.equal(resScheme.code, "SIGNATURE_MISMATCH");
  const movedAuthority = { ...signed, url: "https://other.example.net/v1/payments?a=1" };
  const resAuthority = verifyRequest(movedAuthority, { key: publicKey, now: CREATED + 60 });
  assert.equal(resAuthority.ok, false);
  assert.equal(resAuthority.code, "SIGNATURE_MISMATCH");
});

test("no query string: golden base has no trailing \"?\"", () => {
  const base = buildSignatureBase(
    ["@target-uri"],
    makeReq("https://api.example.com/v1/payments"),
    { created: CREATED, keyid: "k1", alg: "ed25519" },
  );
  assert.equal(
    base,
    `"@target-uri": https://api.example.com/v1/payments\n` +
      `"@signature-params": ("@target-uri");created=1700000000;keyid="k1";alg="ed25519"`,
  );
});

test("a fragment in the supplied url is carried verbatim into @target-uri", () => {
  // RFC 9421 §2.2.2 defines the value as the target URI (RFC 9110
  // §7.1), and a fragment is not part of a target URI on the wire —
  // so a well-formed caller never supplies one. The implementation
  // (components.ts, `case "@target-uri": return target.url`) returns
  // the supplied string verbatim and does not strip it, unlike
  // @request-target, which reconstructs from the parsed parts and
  // drops the fragment. This test pins the implemented behaviour:
  // whatever string the caller supplies is the component value.
  const base = buildSignatureBase(
    ["@target-uri"],
    makeReq("https://api.example.com/v1/payments?a=1#section"),
    { created: CREATED, keyid: "k1", alg: "ed25519" },
  );
  assert.match(base, /^"@target-uri": https:\/\/api\.example\.com\/v1\/payments\?a=1#section$/m);
  // Same bytes on both sides still round-trip: the fragment is bound,
  // so changing it breaks verification too.
  const { signed, publicKey } = sign("https://api.example.com/v1/payments?a=1#section");
  const res = verifyRequest(signed, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, true);
  const tampered = {
    ...signed,
    url: "https://api.example.com/v1/payments?a=1#other",
  };
  const res2 = verifyRequest(tampered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res2.ok, false);
  assert.equal(res2.code, "SIGNATURE_MISMATCH");
});

test("\"@target-uri\";req resolves against the associated request", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const associated = makeReq(URL);
  const response: RequestLike = {
    method: "GET",
    url: "https://callbacks.example.com/v1/result",
    headers: {},
    status: 200,
    request: associated,
  };
  const base = buildSignatureBase(["@target-uri;req"], response, {});
  assert.match(base, /^"@target-uri";req: https:\/\/api\.example\.com\/v1\/payments\?a=1$/m);
  const signed = signResponse(
    { status: 200, headers: {} },
    {
      keyId: "tu1",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      request: associated,
      coveredComponents: ["@status", "@target-uri;req"],
    },
  );
  const res = verifyResponse(signed, { key: publicKey, now: CREATED + 60, request: associated });
  assert.equal(res.ok, true);
  const tamperedReq = makeReq("https://api.example.com/v1/payments?a=9");
  const res2 = verifyResponse(signed, { key: publicKey, now: CREATED + 60, request: tamperedReq });
  assert.equal(res2.ok, false);
  assert.equal(res2.code, "SIGNATURE_MISMATCH");
});

test("component id is case-insensitive: '@TARGET-URI' works", () => {
  const { signed, publicKey } = sign(URL, ["@TARGET-URI"]);
  assert.match(signed.headers["signature-input"]!, /"@target-uri"/);
  const res = verifyRequest(signed, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, true);
});

test("url case is preserved verbatim: no scheme/authority lowercasing", () => {
  // Unlike @scheme/@authority, which normalize to lowercase,
  // @target-uri returns RequestLike.url as supplied — so the signer
  // and verifier must see the same bytes, and a case-only change
  // breaks verification.
  const base = buildSignatureBase(
    ["@target-uri"],
    makeReq("HTTPS://API.EXAMPLE.COM/V1/Payments?A=1"),
    { created: CREATED, keyid: "k1", alg: "ed25519" },
  );
  assert.match(base, /^"@target-uri": HTTPS:\/\/API\.EXAMPLE\.COM\/V1\/Payments\?A=1$/m);
  const { signed, publicKey } = sign("HTTPS://API.EXAMPLE.COM/V1/Payments?A=1");
  const res = verifyRequest(signed, { key: publicKey, now: CREATED + 60 });
  assert.equal(res.ok, true);
  const lowered = { ...signed, url: "https://api.example.com/V1/Payments?A=1" };
  const res2 = verifyRequest(lowered, { key: publicKey, now: CREATED + 60 });
  assert.equal(res2.ok, false);
  assert.equal(res2.code, "SIGNATURE_MISMATCH");
});

test("missing url fails closed: sign throws, verify returns SIGNATURE_BASE_BUILD_FAILED", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(
        { method: "POST", headers: {} } as RequestLike,
        {
          keyId: "tu1",
          alg: "ed25519",
          key: privateKey,
          created: CREATED,
          coveredComponents: ["@target-uri"],
        },
      ),
    /Invalid URL/,
  );
  const { signed } = sign(URL);
  const res = verifyRequest(
    { ...signed, url: undefined } as unknown as RequestLike,
    { key: publicKey, now: CREATED + 60 },
  );
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_BASE_BUILD_FAILED");
});
