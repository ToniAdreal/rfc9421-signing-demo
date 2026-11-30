import test from "node:test";
import assert from "node:assert/strict";
import {
  generateEd25519KeyPair,
  signResponse,
  verifyAllResponseLabels,
  verifyResponse,
  verifyResponseAsync,
  type SignedHttpResponse,
} from "../src/index.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
// Backlog #1504: the response-side twin of `test/requireContentDigest.test.ts`
// (#1457). `verifyResponse` strips `request` and forwards every other
// option — including `requireContentDigest` — into `verifyRequest`, with
// the body carried through the shared `responseToRequestLike` synthesis
// (`src/response.ts`), so the gate in `src/verify.ts` should reject a
// digest-less body here exactly as it does on the request side. The
// request-side file already pins the two headline inheritance cases
// (`verifyResponse` single-label rejection and the per-label
// `requireContentDigestByLabel` isolation); this file pins the rest of
// the response-side surface: the digest-issued pass, the tampered-body
// digest mismatch, empty/absent bodies, the async twin, the global
// per-label flag, and the legacy-`Digest` non-satisfaction.
//
// `signResponse` with `coveredComponents: ["@status"]` mints a signed
// response whose body is not digest-bound — the response-side analogue
// of the request file's hand-built digest-less signatures (`signResponse`
// with its default coverage emits `content-digest` whenever the body is
// covered, so it cannot mint this shape either).
const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = '{"amount":10630,"currency":"USD"}';
const MISSING_CONTENT_DIGEST_REASON =
  "request carries a non-empty body but no content-digest header and requireContentDigest is set";

const { publicKey, privateKey } = generateEd25519KeyPair();
const merchant = generateEd25519KeyPair();
const gateway = generateEd25519KeyPair();

/** Sign `body` over `@status` only — no `content-digest` header anywhere. */
function signedResponseNoDigest(
  body: string | undefined,
  label = "sig1",
  pair: { publicKey: typeof publicKey; privateKey: typeof privateKey } = {
    publicKey,
    privateKey,
  },
): SignedHttpResponse {
  const signed = signResponse(
    { status: 200, headers: {}, body },
    {
      label,
      key: pair.privateKey,
      keyId: "k",
      alg: "ed25519",
      created: CREATED,
      coveredComponents: ["@status"],
    },
  );
  assert.equal(signed.headers["content-digest"], undefined);
  return signed;
}

/** Sign `body` with the default coverage — `content-digest` is covered. */
function signedResponseWithDigest(body: string): SignedHttpResponse {
  const signed = signResponse(
    { status: 200, headers: {}, body },
    {
      key: privateKey,
      keyId: "k",
      alg: "ed25519",
      created: CREATED,
    },
  );
  assert.notEqual(signed.headers["content-digest"], undefined);
  return signed;
}

/** Dual-sign `body` (no `content-digest` header) under two labels. */
function dualSignedResponseNoDigest(body: string): SignedHttpResponse {
  const merchantRes = signedResponseNoDigest(body, "merchant", merchant);
  const gatewayRes = signedResponseNoDigest(body, "gateway", gateway);
  return {
    ...merchantRes,
    headers: {
      ...merchantRes.headers,
      "signature-input": `${merchantRes.headers["signature-input"]}, ${gatewayRes.headers["signature-input"]}`,
      signature: `${merchantRes.headers["signature"]}, ${gatewayRes.headers["signature"]}`,
    },
  };
}

// ---------- verifyResponse: the gate ----------

test("verifyResponseRequireContentDigest: body without content-digest fails with MISSING_CONTENT_DIGEST (code and reason pinned)", () => {
  const signed = signedResponseNoDigest(BODY);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_CONTENT_DIGEST");
  assert.equal(res.reason, MISSING_CONTENT_DIGEST_REASON);
});

test("verifyResponseRequireContentDigest: unset (default) leaves a digest-less body verifying", () => {
  const signed = signedResponseNoDigest(BODY);
  const res = verifyResponse(signed, { key: publicKey, now: NOW });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireContentDigest: header present and matching still verifies, tampered body fails with BODY_DIGEST_MISMATCH", () => {
  const signed = signedResponseWithDigest(BODY);
  const ok = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(ok.ok, true, JSON.stringify(ok));
  const tampered: SignedHttpResponse = {
    ...signed,
    body: '{"amount":1,"currency":"USD"}',
  };
  const bad = verifyResponse(tampered, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "BODY_DIGEST_MISMATCH");
});

test("verifyResponseRequireContentDigest: empty string body passes (nothing to bind)", () => {
  const signed = signedResponseNoDigest("");
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireContentDigest: absent body passes", () => {
  const signed = signedResponseNoDigest(undefined);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireContentDigest: a legacy Digest header does not satisfy the requirement", () => {
  const signed = signedResponseNoDigest(BODY);
  const withLegacyDigest: SignedHttpResponse = {
    ...signed,
    headers: {
      ...signed.headers,
      digest: "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
    },
  };
  const res = verifyResponse(withLegacyDigest, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_CONTENT_DIGEST");
});

// ---------- verifyResponseAsync: the async twin ----------

test("verifyResponseRequireContentDigest: verifyResponseAsync honors the gate", async () => {
  const signed = signedResponseNoDigest(BODY);
  const rejected = await verifyResponseAsync(signed, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, "MISSING_CONTENT_DIGEST");
  assert.equal(rejected.reason, MISSING_CONTENT_DIGEST_REASON);
  const withDigest = signedResponseWithDigest(BODY);
  const ok = await verifyResponseAsync(withDigest, {
    key: publicKey,
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(ok.ok, true, JSON.stringify(ok));
});

// ---------- verifyAllResponseLabels: per-label coverage ----------

test("verifyResponseRequireContentDigest: verifyAllResponseLabels global true rejects every label", () => {
  const signed = dualSignedResponseNoDigest(BODY);
  const results = verifyAllResponseLabels(signed, {
    keys: {
      merchant: merchant.publicKey,
      gateway: gateway.publicKey,
    },
    now: NOW,
    requireContentDigest: true,
  });
  assert.equal(results.length, 2);
  for (const r of results) {
    assert.equal(r.ok, false);
    assert.equal(r.code, "MISSING_CONTENT_DIGEST");
  }
});

test("verifyResponseRequireContentDigest: verifyAllResponseLabels per-label false overrides the global true", () => {
  const signed = dualSignedResponseNoDigest(BODY);
  const results = verifyAllResponseLabels(signed, {
    keys: {
      merchant: merchant.publicKey,
      gateway: gateway.publicKey,
    },
    now: NOW,
    requireContentDigest: true,
    requireContentDigestByLabel: { gateway: false },
  });
  assert.equal(results.length, 2);
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("merchant")?.ok, false);
  assert.equal(byLabel.get("merchant")?.code, "MISSING_CONTENT_DIGEST");
  assert.equal(byLabel.get("gateway")?.ok, true, JSON.stringify(results));
});
