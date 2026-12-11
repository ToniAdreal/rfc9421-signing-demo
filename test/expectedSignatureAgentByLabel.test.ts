import test from "node:test";
import assert from "node:assert/strict";
import {
  addResponseSignature,
  addSignature,
  generateEd25519KeyPair,
  secretKey,
  signRequest,
  signResponse,
  verifyAllLabels,
  verifyAllLabelsAsync,
  verifyAllResponseLabels,
} from "../src/index.js";

const CREATED = 1700000000;
const NOW = CREATED + 60;
const MERCHANT_AGENT = "https://keys.example.com/jwks.json";
const GATEWAY_AGENT = "https://gateway.example.com/.well-known/jwks.json";

function paymentRequest() {
  return {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ amount: 250, currency: "USD" }),
  };
}

/**
 * The canonical multi-party flow: the merchant signs with its ed25519
 * key and attributes its own agent directory, then the gateway
 * appends its hmac signature attributing a different directory.
 */
function agentDual() {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");
  const merchantSigned = signRequest(paymentRequest(), {
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    label: "merchant",
    signatureAgent: MERCHANT_AGENT,
  });
  const dual = addSignature(merchantSigned, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    label: "gateway",
    signatureAgent: GATEWAY_AGENT,
  });
  return { dual, merchantPublic: publicKey, gatewaySecret };
}

function verifyDual(
  dual: ReturnType<typeof agentDual>["dual"],
  merchantPublic: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
  gatewaySecret: ReturnType<typeof secretKey>,
  opts: Record<string, unknown> = {},
) {
  return verifyAllLabels(dual, {
    key: merchantPublic,
    now: NOW,
    keys: { gateway: gatewaySecret },
    ...opts,
  });
}

test("per-label agents: each label pinned to its own directory passes", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const results = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgentByLabel: {
      merchant: MERCHANT_AGENT,
      gateway: GATEWAY_AGENT,
    },
  });
  assert.equal(results.length, 2);
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, true);
  assert.equal(results[0]?.signatureAgent, MERCHANT_AGENT);
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
  assert.equal(results[1]?.signatureAgent, GATEWAY_AGENT);
});

test("swapped per-label URIs fail both labels with SIGNATURE_AGENT_MISMATCH", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const results = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgentByLabel: {
      merchant: GATEWAY_AGENT,
      gateway: MERCHANT_AGENT,
    },
  });
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(
    results[0]?.reason,
    `signature-agent mismatch: expected "${GATEWAY_AGENT}", got "${MERCHANT_AGENT}"`,
  );
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(
    results[1]?.reason,
    `signature-agent mismatch: expected "${MERCHANT_AGENT}", got "${GATEWAY_AGENT}"`,
  );
});

test("per-label entry overrides the global pin; unmapped label falls back to it", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  // Global pin is the gateway's directory: without the map the
  // merchant label would fail it. The map entry wins for merchant,
  // and the unmapped gateway label falls back to the global pin.
  const results = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgent: GATEWAY_AGENT,
    expectedSignatureAgentByLabel: { merchant: MERCHANT_AGENT },
  });
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.ok, true);
});

test("global-only behavior is unchanged when no map is set", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const pinned = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgent: MERCHANT_AGENT,
  });
  assert.equal(pinned[0]?.ok, true);
  assert.equal(pinned[1]?.ok, false);
  assert.equal(pinned[1]?.code, "SIGNATURE_AGENT_MISMATCH");
  const unpinned = verifyDual(dual, merchantPublic, gatewaySecret);
  assert.equal(unpinned[0]?.ok, true);
  assert.equal(unpinned[1]?.ok, true);
});

test("a map entry for an absent label is ignored", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const results = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgentByLabel: {
      merchant: MERCHANT_AGENT,
      gateway: GATEWAY_AGENT,
      auditor: "https://auditor.example.com/jwks.json",
    },
  });
  assert.equal(results.length, 2);
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.ok, true);
});

test("a non-https map value is a named configuration error", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  assert.throws(
    () =>
      verifyDual(dual, merchantPublic, gatewaySecret, {
        expectedSignatureAgentByLabel: {
          merchant: "http://keys.example.com/jwks.json",
        },
      }),
    /verifyAllLabels: `expectedSignatureAgentByLabel\["merchant"\]` must be an absolute https URI, got "http:\/\/keys\.example\.com\/jwks\.json"/,
  );
});

test("malformed maps and non-string values throw named configuration errors", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  for (const bad of [[], null, "https://keys.example.com/jwks.json", 42]) {
    assert.throws(
      () =>
        verifyDual(dual, merchantPublic, gatewaySecret, {
          expectedSignatureAgentByLabel: bad,
        }),
      /verifyAllLabels: `expectedSignatureAgentByLabel` must be a label→agent-URI object/,
    );
  }
  assert.throws(
    () =>
      verifyDual(dual, merchantPublic, gatewaySecret, {
        expectedSignatureAgentByLabel: { merchant: 42 },
      }),
    /verifyAllLabels: `expectedSignatureAgentByLabel\["merchant"\]` must be an absolute https URI, got number/,
  );
});

test("the unknown-option guard accepts the new key and still rejects a typo", () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const ok = verifyDual(dual, merchantPublic, gatewaySecret, {
    expectedSignatureAgentByLabel: { merchant: MERCHANT_AGENT },
  });
  assert.equal(ok[0]?.ok, true);
  assert.throws(
    () =>
      verifyDual(dual, merchantPublic, gatewaySecret, {
        expectedSignatureAgentsByLabel: { merchant: MERCHANT_AGENT },
      }),
    /expectedSignatureAgentsByLabel/,
  );
});

test("verifyAllLabelsAsync honors the map identically, including the configuration error", async () => {
  const { dual, merchantPublic, gatewaySecret } = agentDual();
  const ok = await verifyAllLabelsAsync(dual, {
    key: merchantPublic,
    now: NOW,
    keys: { gateway: gatewaySecret },
    expectedSignatureAgentByLabel: {
      merchant: MERCHANT_AGENT,
      gateway: GATEWAY_AGENT,
    },
  });
  assert.equal(ok[0]?.ok, true);
  assert.equal(ok[1]?.ok, true);
  const swapped = await verifyAllLabelsAsync(dual, {
    key: merchantPublic,
    now: NOW,
    keys: { gateway: gatewaySecret },
    expectedSignatureAgentByLabel: {
      merchant: GATEWAY_AGENT,
      gateway: MERCHANT_AGENT,
    },
  });
  assert.equal(swapped[0]?.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(swapped[1]?.code, "SIGNATURE_AGENT_MISMATCH");
  await assert.rejects(
    verifyAllLabelsAsync(dual, {
      key: merchantPublic,
      now: NOW,
      keys: { gateway: gatewaySecret },
      expectedSignatureAgentByLabel: {
        gateway: "http://gateway.example.com/jwks.json",
      },
    }),
    /verifyAllLabelsAsync: `expectedSignatureAgentByLabel\["gateway"\]` must be an absolute https URI/,
  );
});

test("the response side inherits the per-label map", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");
  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: JSON.stringify({ ok: true }) },
    {
      keyId: "merchant-key-1",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      label: "merchant",
      signatureAgent: MERCHANT_AGENT,
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    label: "gateway",
    signatureAgent: GATEWAY_AGENT,
  });
  const ok = verifyAllResponseLabels(dual, {
    key: publicKey,
    now: NOW,
    keys: { gateway: gatewaySecret },
    expectedSignatureAgentByLabel: {
      merchant: MERCHANT_AGENT,
      gateway: GATEWAY_AGENT,
    },
  });
  assert.equal(ok[0]?.ok, true);
  assert.equal(ok[1]?.ok, true);
  const swapped = verifyAllResponseLabels(dual, {
    key: publicKey,
    now: NOW,
    keys: { gateway: gatewaySecret },
    expectedSignatureAgentByLabel: {
      merchant: GATEWAY_AGENT,
      gateway: MERCHANT_AGENT,
    },
  });
  assert.equal(swapped[0]?.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(swapped[1]?.code, "SIGNATURE_AGENT_MISMATCH");
});
