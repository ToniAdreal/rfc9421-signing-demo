import test from "node:test";
import assert from "node:assert/strict";
import {
  generateEd25519KeyPair,
  signRequest,
  signResponse,
  verifyAllLabels,
  verifyRequest,
  verifyRequestAsync,
  verifyResponse,
  type SignedHttpRequest,
} from "../src/index.js";

const CREATED = 1700000000;
const NOW = CREATED + 60;
const AGENT = "https://keys.example.com/jwks.json";
const AGENT2 = "https://gateway.example.com/.well-known/jwks.json";

function paymentRequest() {
  return {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
  };
}

function signedWithAgent(privateKey: Parameters<typeof signRequest>[1]["key"]) {
  return signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    signatureAgent: AGENT,
  });
}

test("matching expectedSignatureAgent verifies and echoes the member", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const res = verifyRequest(signedWithAgent(privateKey), {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});

test("a different agent URI fails with SIGNATURE_AGENT_MISMATCH and echoes the member", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const res = verifyRequest(signedWithAgent(privateKey), {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT2,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(
    res.reason,
    `signature-agent mismatch: expected "${AGENT2}", got "${AGENT}"`,
  );
  assert.equal(res.signatureAgent, AGENT);
});

test("a signature with no member fails the pin", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
  });
  const res = verifyRequest(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(
    res.reason,
    `signature-agent mismatch: expected "${AGENT}", got no signature-agent member`,
  );
  assert.equal(res.signatureAgent, undefined);
});

test("an unattributed member cannot satisfy the pin", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  // Signed without the member; the header is attached afterwards, so
  // the signature never bound it — even though the URI is exactly
  // the expected one, it is not the signer's claim.
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
  });
  const withHeader: SignedHttpRequest = {
    ...signedReq,
    headers: { ...signedReq.headers, "signature-agent": `sig1="${AGENT}"` },
  };
  const unpinned = verifyRequest(withHeader, { key: publicKey, now: NOW });
  assert.equal(unpinned.ok, true);
  assert.equal(unpinned.signatureAgent, undefined);
  const res = verifyRequest(withHeader, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_AGENT_MISMATCH");
  assert.equal(
    res.reason,
    `signature-agent mismatch: expected "${AGENT}", got no attributed signature-agent member`,
  );
  // The wire member is still echoed so the rejection is auditable.
  assert.equal(res.signatureAgent, AGENT);
});

test("a forged signature with the wrong agent still reports SIGNATURE_MISMATCH", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signedWithAgent(privateKey);
  const tampered: SignedHttpRequest = {
    ...signedReq,
    headers: {
      ...signedReq.headers,
      "signature-agent": `sig1="${AGENT2}"`,
    },
  };
  const res = verifyRequest(tampered, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT2,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("a non-https expected value is a configuration error", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signedWithAgent(privateKey);
  for (const bad of [
    "http://keys.example.com/jwks.json",
    "/jwks.json",
    "",
    42 as unknown as string,
    null as unknown as string,
  ]) {
    assert.throws(
      () =>
        verifyRequest(signedReq, {
          key: publicKey,
          now: NOW,
          expectedSignatureAgent: bad,
        }),
      /verifyRequest: `expectedSignatureAgent` must be an absolute https URI/,
    );
  }
});

test("without the option, behavior is unchanged", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const res = verifyRequest(signedWithAgent(privateKey), {
    key: publicKey,
    now: NOW,
  });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});

test("verifyRequestAsync applies the same pin", async () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signedWithAgent(privateKey);
  const ok = await verifyRequestAsync(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(ok.ok, true);
  const bad = await verifyRequestAsync(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT2,
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "SIGNATURE_AGENT_MISMATCH");
  await assert.rejects(
    verifyRequestAsync(signedReq, {
      key: publicKey,
      now: NOW,
      expectedSignatureAgent: "http://keys.example.com/jwks.json",
    }),
    /verifyRequestAsync: `expectedSignatureAgent` must be an absolute https URI/,
  );
});

test("verifyResponse inherits the pin", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedRes = signResponse(
    { status: 200, headers: {}, body: JSON.stringify({ ok: true }) },
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      signatureAgent: AGENT,
    },
  );
  const ok = verifyResponse(signedRes, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.signatureAgent, AGENT);
  const bad = verifyResponse(signedRes, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT2,
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "SIGNATURE_AGENT_MISMATCH");
});

test("verifyAllLabels applies the global pin to every label", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signedWithAgent(privateKey);
  const ok = verifyAllLabels(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(ok.length, 1);
  assert.equal(ok[0]?.ok, true);
  const bad = verifyAllLabels(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT2,
  });
  assert.equal(bad[0]?.ok, false);
  assert.equal(bad[0]?.code, "SIGNATURE_AGENT_MISMATCH");
  assert.throws(
    () =>
      verifyAllLabels(signedReq, {
        key: publicKey,
        now: NOW,
        expectedSignatureAgent: "http://keys.example.com/jwks.json",
      }),
    /verifyAllLabels: `expectedSignatureAgent` must be an absolute https URI/,
  );
});

test("a covered but invalid member still reports INVALID_SIGNATURE_AGENT under the pin", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  // Hand-mint a covered non-https member: sign with the header preset
  // and covered explicitly, so crypto passes and validity is judged.
  const signedReq = signRequest(
    {
      ...paymentRequest(),
      headers: {
        "content-type": "application/json",
        "signature-agent": `sig1="http://keys.example.com/jwks.json"`,
      },
    },
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@target-uri",
        "content-type",
        `signature-agent;key="sig1"`,
      ],
    },
  );
  const res = verifyRequest(signedReq, {
    key: publicKey,
    now: NOW,
    expectedSignatureAgent: AGENT,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "INVALID_SIGNATURE_AGENT");
});
