import test from "node:test";
import assert from "node:assert/strict";
import {
  addResponseSignature,
  generateEd25519KeyPair,
  ReplayCache,
  secretKey,
  signResponse,
  verifyAllResponseLabels,
  verifyResponse,
  type SignedHttpResponse,
} from "../src/index.js";

// Backlog #1519: `addResponseSignature` delegates to `signResponse`
// passing its options through untouched (`src/response.ts`, `{ ...opts,
// ...(digestAlg ...)}`), and `SignResponseOptions` carries `autoNonce`
// (via `SignOptions.autoNonce`, `src/sign.ts:207`) — so an appended
// gateway label should get a fresh UUID v4 nonce exactly like the
// request-side `addSignature` path pinned by `test/signAutoNonce.test.ts`
// (backlog #1173). The response-side append path was never pinned:
// if the passthrough ever dropped `autoNonce`, the merchant and gateway
// labels would share one nonce and the second label would trip the
// one-nonce-per-label fail-closed semantics (`NONCE_REPLAY`) documented
// in SECURITY.md — on the multi-party settlement-response flow (merchant
// + gateway co-signing) that is the payments line's core usage.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = JSON.stringify({ settled: true, amount: 100 });

/** UUID v4, lowercase, as emitted by `crypto.randomUUID()`. */
const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const merchant = generateEd25519KeyPair();
const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");
const auditorSecret = secretKey("auditor-shared-secret-32-bytes-0!");

function settlementResponse(body?: string): {
  status: number;
  headers: Record<string, string>;
  body?: string;
} {
  return {
    status: 200,
    headers: { "content-type": "application/json" },
    ...(body !== undefined ? { body } : {}),
  };
}

/** Read the `nonce="..."` parameter out of one label's `signature-input` entry. */
function wireNonceForLabel(
  signed: SignedHttpResponse,
  label: string,
): string | undefined {
  const input = signed.headers["signature-input"];
  assert.ok(input !== undefined, "signature-input header is present");
  const entry = input
    .split(/,\s*(?=[a-zA-Z0-9_-]+=)/)
    .find((part) => part.startsWith(`${label}=`));
  assert.ok(entry !== undefined, `signature-input has a ${label} entry`);
  const m = /;nonce="([^"]*)"/.exec(entry);
  return m === null ? undefined : m[1];
}

function merchantSigned(nonce?: string): SignedHttpResponse {
  return signResponse(settlementResponse(BODY), {
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: merchant.privateKey,
    created: CREATED,
    label: "merchant",
    ...(nonce !== undefined ? { nonce } : {}),
  });
}

function keys() {
  return { merchant: merchant.publicKey, gateway: gatewaySecret };
}

function verifyAllOpts(cache?: ReplayCache) {
  // Backlog #1411: a nonce-carrying signature needs a lifetime
  // bounded within the cache TTL (3600s) whenever a replay store
  // is configured.
  return {
    keys: keys(),
    now: NOW,
    maxSignatureAgeSec: 3600,
    ...(cache !== undefined ? { replayCache: cache } : {}),
  };
}

// ---------- inheritance: the appended label gets its own fresh nonce ----------

test("addResponseSignature inherits autoNonce: the gateway label gets a fresh UUID v4 nonce, distinct from the merchant nonce", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  const merchantNonce = wireNonceForLabel(dual, "merchant");
  const gatewayNonce = wireNonceForLabel(dual, "gateway");
  assert.equal(merchantNonce, "merchant-nonce-1");
  assert.ok(gatewayNonce !== undefined && UUID_V4_RE.test(gatewayNonce));
  assert.notEqual(gatewayNonce, "merchant-nonce-1");

  const results = verifyAllResponseLabels(dual, verifyAllOpts());
  assert.deepEqual(
    results.map((r) => r.label),
    ["merchant", "gateway"],
  );
  assert.deepEqual(
    results.map((r) => r.ok),
    [true, true],
  );
  assert.equal(results[0]?.nonce, "merchant-nonce-1");
  assert.equal(results[1]?.nonce, gatewayNonce);
});

test("two successive autoNonce appends each get a different fresh nonce", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  const triple = addResponseSignature(dual, {
    keyId: "auditor-key-3",
    alg: "hmac-sha256",
    key: auditorSecret,
    created: CREATED,
    autoNonce: true,
    label: "auditor",
  });
  const gatewayNonce = wireNonceForLabel(triple, "gateway");
  const auditorNonce = wireNonceForLabel(triple, "auditor");
  assert.ok(gatewayNonce !== undefined && UUID_V4_RE.test(gatewayNonce));
  assert.ok(auditorNonce !== undefined && UUID_V4_RE.test(auditorNonce));
  assert.notEqual(gatewayNonce, auditorNonce);
  assert.notEqual(gatewayNonce, "merchant-nonce-1");
  assert.notEqual(auditorNonce, "merchant-nonce-1");

  const results = verifyAllResponseLabels(triple, {
    ...verifyAllOpts(),
    keys: { ...keys(), auditor: auditorSecret },
  });
  assert.deepEqual(
    results.map((r) => r.label),
    ["merchant", "gateway", "auditor"],
  );
  assert.deepEqual(
    results.map((r) => r.ok),
    [true, true, true],
  );
  assert.equal(results[1]?.nonce, gatewayNonce);
  assert.equal(results[2]?.nonce, auditorNonce);
});

// ---------- mutual exclusion and the off paths ----------

test("autoNonce: true with an explicit nonce throws (mutually exclusive, request-side wording)", () => {
  assert.throws(
    () =>
      addResponseSignature(merchantSigned("merchant-nonce-1"), {
        keyId: "gateway-key-7",
        alg: "hmac-sha256",
        key: gatewaySecret,
        created: CREATED,
        autoNonce: true,
        nonce: "gateway-nonce-1",
        label: "gateway",
      }),
    /"nonce" and "autoNonce" are mutually exclusive/,
  );
});

test("default (no autoNonce): the appended label writes no nonce, merchant nonce untouched", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    label: "gateway",
  });
  assert.equal(wireNonceForLabel(dual, "merchant"), "merchant-nonce-1");
  assert.equal(wireNonceForLabel(dual, "gateway"), undefined);
  const results = verifyAllResponseLabels(dual, verifyAllOpts());
  assert.deepEqual(
    results.map((r) => r.ok),
    [true, true],
  );
  assert.equal(results[1]?.nonce, undefined);
});

test("autoNonce: false appends without a nonce", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: false,
    label: "gateway",
  });
  assert.equal(wireNonceForLabel(dual, "gateway"), undefined);
  const results = verifyAllResponseLabels(dual, verifyAllOpts());
  assert.deepEqual(
    results.map((r) => r.ok),
    [true, true],
  );
});

// ---------- the generated nonce is real replay protection, per label ----------

test("dual-label response replays: second verify with the same ReplayCache fails both labels with NONCE_REPLAY", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  const gatewayNonce = wireNonceForLabel(dual, "gateway");
  assert.ok(gatewayNonce !== undefined);

  const cache = new ReplayCache({ ttlSec: 3600, now: () => NOW });
  const first = verifyAllResponseLabels(dual, verifyAllOpts(cache));
  assert.deepEqual(
    first.map((r) => r.ok),
    [true, true],
  );
  assert.equal(cache.size, 2);

  const second = verifyAllResponseLabels(dual, verifyAllOpts(cache));
  assert.deepEqual(
    second.map((r) => r.label),
    ["merchant", "gateway"],
  );
  assert.deepEqual(
    second.map((r) => r.ok),
    [false, false],
  );
  assert.deepEqual(
    second.map((r) => r.code),
    ["NONCE_REPLAY", "NONCE_REPLAY"],
  );
  assert.equal(second[0]?.nonce, "merchant-nonce-1");
  assert.equal(second[1]?.nonce, gatewayNonce);
  // The replay itself adds no further entries.
  assert.equal(cache.size, 2);
});

test("the appended nonce is covered by the signature: tampering the gateway wire nonce fails SIGNATURE_MISMATCH", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  const gatewayNonce = wireNonceForLabel(dual, "gateway");
  assert.ok(gatewayNonce !== undefined);
  const tampered: SignedHttpResponse = {
    ...dual,
    headers: {
      ...dual.headers,
      "signature-input": (
        dual.headers["signature-input"] as string
      ).replace(gatewayNonce, "00000000-0000-4000-8000-000000000000"),
    },
  };
  const results = verifyAllResponseLabels(tampered, verifyAllOpts());
  assert.deepEqual(
    results.map((r) => r.label),
    ["merchant", "gateway"],
  );
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "SIGNATURE_MISMATCH");
});

// ---------- the input response is not mutated ----------

test("addResponseSignature with autoNonce does not mutate the input response", () => {
  const signed = merchantSigned("merchant-nonce-1");
  const before = { ...signed.headers };
  addResponseSignature(signed, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  assert.deepEqual(signed.headers, before);
});

// ---------- single-label verifyResponse echoes the appended nonce ----------

test("verifyResponse on the gateway label echoes the autoNonce-generated nonce", () => {
  const dual = addResponseSignature(merchantSigned("merchant-nonce-1"), {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    autoNonce: true,
    label: "gateway",
  });
  const gatewayNonce = wireNonceForLabel(dual, "gateway");
  assert.ok(gatewayNonce !== undefined && UUID_V4_RE.test(gatewayNonce));
  const res = verifyResponse(dual, {
    key: gatewaySecret,
    now: NOW,
    label: "gateway",
    maxSignatureAgeSec: 3600,
  });
  assert.equal(res.ok, true);
  assert.equal(res.nonce, gatewayNonce);
});
