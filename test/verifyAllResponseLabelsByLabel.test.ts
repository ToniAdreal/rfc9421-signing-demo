import test from "node:test";
import assert from "node:assert/strict";
import {
  createHmac,
  createSign,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import {
  addResponseSignature,
  buildSignatureBase,
  contentDigest,
  generateEd25519KeyPair,
  generateP256KeyPair,
  secretKey,
  signatureInputValue,
  signResponse,
  verifyAllResponseLabels,
  type HttpResponseLike,
  type SignatureParams,
  type SignedHttpResponse,
  type VerifyResult,
} from "../src/index.js";

// Backlog #1513: the response-side ByLabel delegation was backed only
// on the request side. `verifyAllResponseLabels` strips `request` and
// forwards every other option to `verifyAllLabels`
// (`src/response.ts`, `const { request, ...verifyAllOpts } = opts`),
// so the ten ByLabel maps below already reach the per-label checks —
// but no response-side test ever proved it: a grep over `test/` for
// each map name plus `response` came back empty. A delegation that is
// never exercised on the response path can silently regress (a future
// refactor could drop a map from the forward, or the response
// synthesis could mangle the label the map keys on) while the
// request-side twins stay green.
//
// The fixture is the canonical multi-party settlement flow from
// `test/verifyAllResponseLabels.test.ts`: the merchant signs the
// settlement response with ed25519, the gateway appends hmac-sha256.
// Every test below asserts the other label is unaffected, so a map
// that leaked across labels would fail here, not just a map that was
// dropped entirely.
//
// Zero real network; keys are fresh per run (ed25519 / hmac signatures
// are fixed-length, so the byte-length limits below are stable).

const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = JSON.stringify({ settled: true, amount: 100 });

const merchant = generateEd25519KeyPair();
const GATEWAY = secretKey(randomBytes(32));
const GATEWAY_OLD = secretKey(randomBytes(32));
const GATEWAY_NEW = secretKey(randomBytes(32));
const WRONG = secretKey(randomBytes(32));
const merchantP256 = generateP256KeyPair();

function settlementResponse(): HttpResponseLike {
  return {
    status: 200,
    headers: {
      "content-type": "application/json",
      "x-settlement-id": "stl_42",
    },
    body: BODY,
  };
}

interface DualOpts {
  merchantCovered?: string[];
  gatewayCovered?: string[];
  merchantTag?: string;
  gatewayTag?: string;
  merchantNonce?: string;
  gatewayNonce?: string;
  merchantCreated?: number;
  gatewayCreated?: number;
  merchantExpires?: number;
  gatewayExpires?: number;
  gatewaySecret?: KeyObject;
}

/** Dual-signed response: merchant ed25519 first, gateway hmac appended. */
function dualSigned(opts: DualOpts = {}): SignedHttpResponse {
  const merchantSigned = signResponse(settlementResponse(), {
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: merchant.privateKey,
    created: opts.merchantCreated ?? CREATED,
    expires: opts.merchantExpires ?? CREATED + 600,
    label: "merchant",
    coveredComponents: opts.merchantCovered ?? ["@status", "content-digest"],
    ...(opts.merchantTag !== undefined ? { tag: opts.merchantTag } : {}),
    ...(opts.merchantNonce !== undefined
      ? { nonce: opts.merchantNonce }
      : {}),
  });
  return addResponseSignature(merchantSigned, {
    keyId: "gateway-key-9",
    alg: "hmac-sha256",
    key: opts.gatewaySecret ?? GATEWAY,
    created: opts.gatewayCreated ?? CREATED,
    expires: opts.gatewayExpires ?? CREATED + 600,
    label: "gateway",
    coveredComponents: opts.gatewayCovered ?? ["@status", "content-digest"],
    ...(opts.gatewayTag !== undefined ? { tag: opts.gatewayTag } : {}),
    ...(opts.gatewayNonce !== undefined ? { nonce: opts.gatewayNonce } : {}),
  });
}

function keys() {
  return { merchant: merchant.publicKey, gateway: GATEWAY };
}

function byLabel(results: VerifyResult[]) {
  return Object.fromEntries(results.map((r) => [r.label, r]));
}

function sharedSignatureBytes(signed: SignedHttpResponse): number {
  return Buffer.byteLength(signed.headers["signature"] as string, "utf8");
}

function sharedSignatureInputBytes(signed: SignedHttpResponse): number {
  return Buffer.byteLength(
    signed.headers["signature-input"] as string,
    "utf8",
  );
}

/**
 * Sign like a foreign signer that never emits the optional `alg`
 * parameter, mirroring `test/responseAlgFallback.test.ts` but with a
 * caller-chosen label so the merchant label can be the alg-less one
 * while the gateway label keeps its `alg`. The base is built over the
 * same internal shape `verifyResponse` rebuilds (method `""`, url
 * `https://response.invalid/`, the response's own status), covering
 * `@status` plus `content-digest`.
 */
function signResponseWithoutAlg(
  res: HttpResponseLike,
  key: KeyObject,
  keyId: string,
  label: string,
): SignedHttpResponse {
  const covered =
    res.body !== undefined ? ["@status", "content-digest"] : ["@status"];
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) {
    if (v === undefined) continue;
    headers[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  if (covered.includes("content-digest")) {
    if (res.body === undefined)
      throw new Error("content-digest is covered but the response has no body");
    headers["content-digest"] = contentDigest(res.body);
  }
  const params: SignatureParams = { created: CREATED, keyid: keyId }; // no alg, ever
  const base = buildSignatureBase(
    covered,
    {
      method: "",
      url: "https://response.invalid/",
      headers,
      body: res.body,
      status: res.status,
    },
    params,
  );
  let sig: Buffer;
  if (key.type === "secret") {
    sig = createHmac("sha256", key).update(base, "utf8").digest();
  } else if (key.asymmetricKeyType === "ed25519") {
    sig = cryptoSign(null, Buffer.from(base, "utf8"), key);
  } else if (key.asymmetricKeyType === "ec") {
    // A spec-conformant foreign P-256 signer emits the raw r||s value
    // RFC 9421 §3.3.4 defines (node:crypto's ieee-p1363 encoding).
    sig = createSign("sha256")
      .update(base, "utf8")
      .sign({ key, dsaEncoding: "ieee-p1363" });
  } else {
    throw new Error("signResponseWithoutAlg: unsupported key shape for this helper");
  }
  headers["signature-input"] = signatureInputValue(label, covered, params);
  headers["signature"] = `${label}=:${sig.toString("base64")}:`;
  assert.ok(
    !headers["signature-input"].includes("alg="),
    "precondition: foreign wire must not carry alg",
  );
  return {
    status: res.status,
    headers,
    ...(res.body !== undefined ? { body: res.body } : {}),
  };
}

/** Merchant P-256 without `alg`, gateway hmac with `alg` — the split the map must express. */
function dualAlgLessMerchant(): SignedHttpResponse {
  const merchantSigned = signResponseWithoutAlg(
    settlementResponse(),
    merchantP256.privateKey,
    "merchant-key-1",
    "merchant",
  );
  return addResponseSignature(merchantSigned, {
    keyId: "gateway-key-9",
    alg: "hmac-sha256",
    key: GATEWAY,
    created: CREATED,
    expires: CREATED + 600,
    label: "gateway",
    coveredComponents: ["@status", "content-digest"],
  });
}

// ---------- baseline ----------

test("verifyAllResponseLabels x ByLabel: dual-signed response verifies both labels with no map configured", () => {
  const results = verifyAllResponseLabels(dualSigned(), {
    now: NOW,
    keys: keys(),
  });
  assert.deepEqual(
    results.map((r) => [r.label, r.ok, r.keyId, r.alg]),
    [
      ["merchant", true, "merchant-key-1", "ed25519"],
      ["gateway", true, "gateway-key-9", "hmac-sha256"],
    ],
  );
  assert.deepEqual(results[0]?.coveredComponents, [
    "@status",
    "content-digest",
  ]);
  assert.deepEqual(results[1]?.coveredComponents, [
    "@status",
    "content-digest",
  ]);
});

// ---------- requireTagByLabel ----------

test("verifyAllResponseLabels x requireTagByLabel: merchant required, gateway not — tag-less merchant rejected, tagged gateway passes", () => {
  const results = byLabel(
    verifyAllResponseLabels(
      dualSigned({ gatewayTag: "settlement-webhook-v1" }),
      {
        now: NOW,
        keys: keys(),
        requireTagByLabel: { merchant: true },
      },
    ),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "MISSING_TAG");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
  assert.equal(results["gateway"]?.tag, "settlement-webhook-v1");
});

// ---------- requireNonceByLabel ----------

test("verifyAllResponseLabels x requireNonceByLabel: merchant required, gateway not — nonce-less merchant rejected, gateway passes with its nonce echoed", () => {
  const results = byLabel(
    verifyAllResponseLabels(
      dualSigned({ gatewayNonce: "gw-nonce-1" }),
      {
        now: NOW,
        keys: keys(),
        requireNonceByLabel: { merchant: true },
      },
    ),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "MISSING_NONCE");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
  assert.equal(results["gateway"]?.nonce, "gw-nonce-1");
});

// ---------- requiredComponentsByLabel ----------

test("verifyAllResponseLabels x requiredComponentsByLabel: merchant missing content-digest fails, gateway covering x-settlement-id passes", () => {
  const results = byLabel(
    verifyAllResponseLabels(
      dualSigned({
        merchantCovered: ["@status"],
        gatewayCovered: ["@status", "content-digest", "x-settlement-id"],
      }),
      {
        now: NOW,
        keys: keys(),
        requiredComponentsByLabel: {
          merchant: ["content-digest"],
          gateway: ["x-settlement-id"],
        },
      },
    ),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "MISSING_REQUIRED_COMPONENT");
  assert.match(results["merchant"]?.reason ?? "", /content-digest/);
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

// ---------- maxSignatureLengthByLabel ----------

test("verifyAllResponseLabels x maxSignatureLengthByLabel: a tight per-label limit rejects only its label", () => {
  const signed = dualSigned();
  const sigBytes = sharedSignatureBytes(signed);
  assert.ok(sigBytes > 50, `fixture signature header is ${sigBytes} bytes`);
  const results = byLabel(
    verifyAllResponseLabels(signed, {
      now: NOW,
      keys: keys(),
      maxSignatureLengthByLabel: { merchant: 50 },
    }),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "SIGNATURE_TOO_LARGE");
  // The reason names the per-label limit and the shared header length
  // it was measured against — the limit is on the shared `signature`
  // header, not one label's base64 value (same reading as the
  // request-side twin in `test/maxSignatureLengthByLabel.test.ts`).
  assert.match(results["merchant"]?.reason ?? "", /maxSignatureLength=50/);
  assert.match(results["merchant"]?.reason ?? "", new RegExp(`${sigBytes} bytes`));
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

// ---------- maxSignatureInputLengthByLabel ----------

test("verifyAllResponseLabels x maxSignatureInputLengthByLabel: a tight per-label limit rejects only its label", () => {
  const signed = dualSigned();
  const inputBytes = sharedSignatureInputBytes(signed);
  assert.ok(inputBytes > 50, `fixture signature-input header is ${inputBytes} bytes`);
  const results = byLabel(
    verifyAllResponseLabels(signed, {
      now: NOW,
      keys: keys(),
      maxSignatureInputLengthByLabel: { gateway: 50 },
    }),
  );
  assert.equal(results["merchant"]?.ok, true, JSON.stringify(results["merchant"]));
  assert.equal(results["gateway"]?.ok, false);
  assert.equal(results["gateway"]?.code, "SIGNATURE_INPUT_TOO_LARGE");
  assert.match(results["gateway"]?.reason ?? "", /maxSignatureInputLength=50/);
  assert.match(results["gateway"]?.reason ?? "", new RegExp(`${inputBytes} bytes`));
});

// ---------- clockSkewToleranceSecByLabel ----------

test("verifyAllResponseLabels x clockSkewToleranceSecByLabel: 120s skew rejected for the 5s merchant, accepted for the 300s gateway", () => {
  // Both signatures are minted 120s ahead of the verifier's clock, so
  // a single global tolerance cannot express "merchant too far ahead,
  // gateway within tolerance" — the per-label map is what splits them.
  const results = byLabel(
    verifyAllResponseLabels(
      dualSigned({ merchantCreated: NOW + 120, gatewayCreated: NOW + 120 }),
      {
        now: NOW,
        keys: keys(),
        clockSkewToleranceSecByLabel: { merchant: 5, gateway: 300 },
      },
    ),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "CREATED_IN_FUTURE");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

// ---------- expiredToleranceSecByLabel ----------

test("verifyAllResponseLabels x expiredToleranceSecByLabel: 30s past expiry rejected for the 0s merchant, accepted for the 120s gateway", () => {
  // Both signatures expired 30s before the verifier's clock; only the
  // gateway's per-label window absorbs it.
  const results = byLabel(
    verifyAllResponseLabels(
      dualSigned({
        merchantCreated: CREATED,
        merchantExpires: CREATED + 60,
        gatewayCreated: CREATED,
        gatewayExpires: CREATED + 60,
      }),
      {
        now: CREATED + 90,
        keys: keys(),
        expiredToleranceSecByLabel: { merchant: 0, gateway: 120 },
      },
    ),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "EXPIRED");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

// ---------- algFallbackByLabel ----------

test("verifyAllResponseLabels x algFallbackByLabel: merchant infer verifies the alg-less P-256 label, gateway with alg unaffected", () => {
  const results = byLabel(
    verifyAllResponseLabels(dualAlgLessMerchant(), {
      now: NOW,
      keys: {
        merchant: merchantP256.publicKey,
        gateway: GATEWAY,
      },
      algFallbackByLabel: { merchant: "infer" },
    }),
  );
  assert.equal(results["merchant"]?.ok, true, JSON.stringify(results["merchant"]));
  assert.equal(results["merchant"]?.alg, "ecdsa-p256-sha256");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
  assert.equal(results["gateway"]?.alg, "hmac-sha256");
});

test("verifyAllResponseLabels x algFallbackByLabel: without the map the alg-less merchant fails while the gateway still verifies", () => {
  const results = byLabel(
    verifyAllResponseLabels(dualAlgLessMerchant(), {
      now: NOW,
      keys: {
        merchant: merchantP256.publicKey,
        gateway: GATEWAY,
      },
    }),
  );
  // The legacy default for a missing `alg` is ed25519: verifying the
  // P-256 raw r||s value as ed25519 simply returns false, so the
  // merchant fails with SIGNATURE_MISMATCH — the same split the
  // request-side twin pins (`test/algFallbackByLabel.test.ts`: the
  // P-256 merchant is SIGNATURE_MISMATCH, the secret-key gateway is
  // VERIFICATION_ERROR, because ed25519-verify against a secret key
  // throws a shape error instead of returning false).
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "SIGNATURE_MISMATCH");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

// ---------- candidateKeysByLabel ----------

test("verifyAllResponseLabels x candidateKeysByLabel: merchant and gateway each verify with their own rotation list", () => {
  const results = byLabel(
    verifyAllResponseLabels(dualSigned({ gatewaySecret: GATEWAY_NEW }), {
      now: NOW,
      candidateKeysByLabel: {
        merchant: [merchant.publicKey],
        gateway: [GATEWAY_OLD, GATEWAY_NEW],
      },
    }),
  );
  assert.equal(results["merchant"]?.ok, true, JSON.stringify(results["merchant"]));
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

test("verifyAllResponseLabels x candidateKeysByLabel: gateway still verifies with the old secret during rotation, a wrong secret fails only the gateway", () => {
  const rotated = byLabel(
    verifyAllResponseLabels(dualSigned({ gatewaySecret: GATEWAY_OLD }), {
      now: NOW,
      candidateKeysByLabel: {
        merchant: [merchant.publicKey],
        gateway: [GATEWAY_OLD, GATEWAY_NEW],
      },
    }),
  );
  assert.equal(rotated["merchant"]?.ok, true, JSON.stringify(rotated["merchant"]));
  assert.equal(rotated["gateway"]?.ok, true, JSON.stringify(rotated["gateway"]));

  const wrong = byLabel(
    verifyAllResponseLabels(dualSigned({ gatewaySecret: WRONG }), {
      now: NOW,
      candidateKeysByLabel: {
        merchant: [merchant.publicKey],
        gateway: [GATEWAY_OLD, GATEWAY_NEW],
      },
    }),
  );
  assert.equal(wrong["merchant"]?.ok, true, JSON.stringify(wrong["merchant"]));
  assert.equal(wrong["gateway"]?.ok, false);
  assert.equal(wrong["gateway"]?.code, "SIGNATURE_MISMATCH");
});

// ---------- allowedAlgsByLabel ----------

test("verifyAllResponseLabels x allowedAlgsByLabel: merchant outside its whitelist fails, gateway inside its own passes", () => {
  const results = byLabel(
    verifyAllResponseLabels(dualSigned(), {
      now: NOW,
      keys: keys(),
      allowedAlgsByLabel: {
        merchant: ["hmac-sha256"],
        gateway: ["hmac-sha256"],
      },
    }),
  );
  assert.equal(results["merchant"]?.ok, false);
  assert.equal(results["merchant"]?.code, "ALG_NOT_ALLOWED");
  assert.equal(results["merchant"]?.alg, "ed25519");
  assert.equal(results["gateway"]?.ok, true, JSON.stringify(results["gateway"]));
});

test("verifyAllResponseLabels x allowedAlgsByLabel: matching per-label whitelists verify both labels", () => {
  const results = verifyAllResponseLabels(dualSigned(), {
    now: NOW,
    keys: keys(),
    allowedAlgsByLabel: {
      merchant: ["ed25519"],
      gateway: ["hmac-sha256"],
    },
  });
  assert.deepEqual(
    results.map((r) => [r.label, r.ok]),
    [
      ["merchant", true],
      ["gateway", true],
    ],
  );
});
