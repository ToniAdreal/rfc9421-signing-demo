import test from "node:test";
import assert from "node:assert/strict";
import {
  addSignature,
  generateEd25519KeyPair,
  secretKey,
  signRequest,
  signResponse,
  verifyAllLabels,
  verifyRequest,
  verifyRequestOrThrow,
  verifyResponse,
  type SignedHttpRequest,
} from "../src/index.js";

const CREATED = 1700000000;
const NOW = CREATED + 60;
const AGENT = "https://keys.example.com/jwks.json";
const AGENT2 = "https://gateway.example.com/.well-known/jwks.json";

function paymentRequest(
  headers: Record<string, string> = {},
  body?: string,
) {
  return {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json", ...headers },
    body,
  };
}

test("sign→verify round-trip echoes the Signature-Agent URI and covers it with ;key", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    signatureAgent: AGENT,
  });
  assert.equal(
    signedReq.headers["signature-agent"],
    `sig1="${AGENT}"`,
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
  assert.ok(
    res.coveredComponents?.includes(`signature-agent;key="sig1"`),
    `coveredComponents should include the ;key selection, got ${JSON.stringify(res.coveredComponents)}`,
  );
});

test("tampering with the signed Signature-Agent URI breaks the signature", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    signatureAgent: AGENT,
  });
  const tampered: SignedHttpRequest = {
    ...signedReq,
    headers: {
      ...signedReq.headers,
      "signature-agent": `sig1="https://evil.example.com/jwks.json"`,
    },
  };
  const res = verifyRequest(tampered, { key: publicKey, now: NOW });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
  // The wire claim is still echoed on the failure, so the rejection
  // is auditable — the verifier reports what it saw, not what the
  // signer sent.
  assert.equal(res.signatureAgent, "https://evil.example.com/jwks.json");
});

test("sign side rejects an http:// Signature-Agent URI", () => {
  const { privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(paymentRequest(), {
        keyId: "k",
        alg: "ed25519",
        key: privateKey,
        created: CREATED,
        signatureAgent: "http://keys.example.com/jwks.json",
      }),
    /signRequest: "signatureAgent" must be an absolute https URI/,
  );
});

test("verify side rejects a non-https member with INVALID_SIGNATURE_AGENT", () => {
  // Minted by hand: the signer only validates its own
  // `signatureAgent` option, never a pre-set header — so a foreign
  // signer that sent an http member produces a signature whose base
  // still matches (the member IS covered), and the verifier must
  // reject it as a policy failure, after the crypto check passes.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({
      "signature-agent": `sig1="http://keys.example.com/jwks.json"`,
    }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        `signature-agent;key="sig1"`,
      ],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, false);
  assert.equal(res.code, "INVALID_SIGNATURE_AGENT");
  assert.equal(res.signatureAgent, "http://keys.example.com/jwks.json");
});

test("a signature with no Signature-Agent header still verifies, agent undefined", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
  });
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("a member carrying parameters is ignored, not rejected (latest draft §5.2.1)", () => {
  // The -00 draft's `type=jwks_uri` parameter no longer exists: -01
  // removed the value types, and the current draft says a verifier
  // MUST ignore a member that carries parameters. The signature
  // still verifies (the member IS covered, parameters included, so
  // the base matches), but no agent is attributed.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({
      "signature-agent": `sig1="${AGENT}";type="jwks_uri"`,
    }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        `signature-agent;key="sig1"`,
      ],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("the legacy bare-String form verifies and is attributed to the covering label", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": `"${AGENT}"` }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: ["@method", "@authority", "@path", "signature-agent"],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});

test("multi-label: each label carries and verifies its own Signature-Agent member", () => {
  const merchant = generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");
  const body = JSON.stringify({ amount: 250, currency: "USD" });
  const merchantSigned = signRequest(paymentRequest(undefined, body), {
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: merchant.privateKey,
    created: CREATED,
    label: "merchant",
    signatureAgent: AGENT,
  });
  const dual = addSignature(merchantSigned, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    label: "gateway",
    signatureAgent: AGENT2,
  });
  assert.equal(
    dual.headers["signature-agent"],
    `merchant="${AGENT}", gateway="${AGENT2}"`,
  );
  const results = verifyAllLabels(dual, {
    key: merchant.publicKey,
    now: NOW,
    keys: { gateway: gatewaySecret },
  });
  assert.equal(results[0]?.ok, true);
  assert.equal(results[0]?.signatureAgent, AGENT);
  assert.equal(results[1]?.ok, true);
  assert.equal(results[1]?.signatureAgent, AGENT2);
});

test("sign side refuses a label that cannot be a dictionary member key", () => {
  const { privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(paymentRequest(), {
        keyId: "k",
        alg: "ed25519",
        key: privateKey,
        created: CREATED,
        label: "Sig1",
        signatureAgent: AGENT,
      }),
    /signRequest: "label" "Sig1" cannot be a "Signature-Agent" dictionary member key/,
  );
});

test("a caller that already covers the bare field gets no duplicate ;key coverage", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    signatureAgent: AGENT,
    coveredComponents: ["@method", "@authority", "@path", "signature-agent"],
  });
  const agentEntries = (signedReq.coveredComponents ?? []).filter((c) =>
    c.toLowerCase().startsWith("signature-agent"),
  );
  assert.deepEqual(agentEntries, [`signature-agent`]);
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});

test("a malformed Signature-Agent header fails verification, after crypto passes", () => {
  // The header is covered bare here, the way a foreign signer that
  // bound the whole field would send it: a member that cannot be
  // parsed as a Dictionary would break base construction for a
  // `;key` selection at sign time, so the bare form is how a
  // malformed header reaches a verifier with the field bound. The
  // base still matches, crypto passes, and the agent check fires.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": "{{{" }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        "signature-agent",
      ],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, false);
  assert.equal(res.code, "INVALID_SIGNATURE_AGENT");
  assert.equal(res.signatureAgent, undefined);
});

test("an uncovered malformed Signature-Agent header is ignored, not rejected", () => {
  // The agent check polices only a member the signature bound
  // (bare or `;key`): a header the signer never committed to is
  // unauthenticated wire content. A foreign signer that sent
  // garbage in this field without covering it must not fail
  // verification — and neither must a header covered only via a
  // serialization form such as `;sf` (see the Date / Display String
  // round-trip tests, which cover `signature-agent;sf` to bind a
  // serialization, not an agent member).
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": "{{{" }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("a member present only for another label is not attributed to this label", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": `other="${AGENT2}"` }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("a non-string member value fails verification", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": "sig1=123" }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        `signature-agent;key="sig1"`,
      ],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, false);
  assert.equal(res.code, "INVALID_SIGNATURE_AGENT");
  assert.equal(res.signatureAgent, undefined);
});

test("verifyRequestOrThrow returns the Signature-Agent member on success", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(paymentRequest(), {
    keyId: "k",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    signatureAgent: AGENT,
  });
  const res = verifyRequestOrThrow(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.signatureAgent, AGENT);
});

test("sign side rejects an empty-string Signature-Agent URI", () => {
  const { privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(paymentRequest(), {
        keyId: "k",
        alg: "ed25519",
        key: privateKey,
        created: CREATED,
        signatureAgent: "",
      }),
    /signRequest: "signatureAgent" must be an absolute https URI/,
  );
});

test("sign side rejects a non-string Signature-Agent value", () => {
  const { privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(paymentRequest(), {
        keyId: "k",
        alg: "ed25519",
        key: privateKey,
        created: CREATED,
        // Deliberately mistyped: the fail-fast must name the problem
        // instead of crashing on a later dereference.
        signatureAgent: 42 as unknown as string,
      }),
    /signRequest: "signatureAgent" must be an absolute https URI, got number/,
  );
});

test("sign side rejects a relative Signature-Agent URI", () => {
  const { privateKey } = generateEd25519KeyPair();
  assert.throws(
    () =>
      signRequest(paymentRequest(), {
        keyId: "k",
        alg: "ed25519",
        key: privateKey,
        created: CREATED,
        signatureAgent: "/jwks.json",
      }),
    /signRequest: "signatureAgent" must be an absolute https URI/,
  );
});

test("a pre-set member for another label gains this label's member alongside it", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": `other="${AGENT2}"` }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      signatureAgent: AGENT,
    },
  );
  assert.equal(
    signedReq.headers["signature-agent"],
    `other="${AGENT2}", sig1="${AGENT}"`,
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});

test("a well-formed member the signature does not cover is not attributed on success", () => {
  // Draft §5.2.2: "A verifier MUST NOT attribute a signature to a
  // member that signature does not cover." The header is on the wire
  // and well-formed, the signature verifies on its own terms — but
  // the signer never committed to the member, so no agent is
  // reported on the successful result.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({ "signature-agent": `sig1="${AGENT}"` }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
    },
  );
  assert.ok(
    !signedReq.coveredComponents?.some((c) =>
      c.toLowerCase().startsWith("signature-agent"),
    ),
    "fixture must not cover signature-agent",
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("a member covered only under another label's key is not attributed", () => {
  // The signature binds `signature-agent;key="other"` — the other
  // label's member — which says nothing about this label's member,
  // even though both sit in the same header.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signedReq = signRequest(
    paymentRequest({
      "signature-agent": `sig1="${AGENT}", other="${AGENT2}"`,
    }),
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        `signature-agent;key="other"`,
      ],
    },
  );
  const res = verifyRequest(signedReq, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, undefined);
});

test("response round-trip: signResponse echoes the member on verifyResponse", () => {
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
  assert.equal(
    signedRes.headers["signature-agent"],
    `sig1="${AGENT}"`,
  );
  const res = verifyResponse(signedRes, { key: publicKey, now: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.signatureAgent, AGENT);
});
