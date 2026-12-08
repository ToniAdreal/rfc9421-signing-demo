import test from "node:test";
import assert from "node:assert/strict";
import {
  addResponseSignature,
  generateEd25519KeyPair,
  signRequest,
  signResponse,
  verifyAllLabels,
  verifyAllResponseLabels,
  type HttpResponseLike,
  type SignedHttpRequest,
  type SignedHttpResponse,
} from "../src/index.js";

// Backlog #1620: the global `candidateKeys` rotation list shared by
// two labels on the same message — the one rotation branch the
// per-label `candidateKeysByLabel` tests never covered. The per-label
// map pins "each label tries only its own list"; the global list pins
// "one list, tried in order, first full pass wins — per label".
// Merchant signs with the first candidate, gateway with the second,
// so each label must land on a different entry of the same list.
//
// Premise correction, verified against `src/verify.ts:3866` before
// writing these tests: the backlog item also asked for
// "`candidateKeysByLabel` + the global list on the same label throws
// a configuration error". That is not what the code does — the
// per-label resolution is `opts.candidateKeysByLabel?.[label] ??
// opts.candidateKeys`, i.e. a mapped list *replaces* the global one
// for that label (the same replace-not-union rule as
// `requiredComponentsByLabel`), and combining the two is a documented,
// already-tested configuration: `test/candidateKeysByLabel.test.ts`
// ("label missing from the map falls back to global candidateKeys")
// passes both at once. The mutual-exclusion rule the code actually
// enforces is candidates-vs-key/resolver per label
// (`src/verify.ts:3870-3874`), not map-vs-global. These tests pin the
// real behaviour — a mapped list wins for its label, the global list
// serves the rest — instead of asserting a throw that does not exist.
//
// Zero real network; keys are fresh per run.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = '{"amount":100}';
const RESPONSE_BODY = JSON.stringify({ settled: true, amount: 100 });

const merchant = generateEd25519KeyPair();
const gateway = generateEd25519KeyPair();
const WRONG = generateEd25519KeyPair();

function baseRequest() {
  return {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: BODY,
  };
}

function mergeSignatures(
  a: SignedHttpRequest,
  b: SignedHttpRequest,
): SignedHttpRequest {
  return {
    ...a,
    headers: {
      ...a.headers,
      "signature-input": `${a.headers["signature-input"]}, ${b.headers["signature-input"]}`,
      signature: `${a.headers["signature"]}, ${b.headers["signature"]}`,
    },
  };
}

function signMerchantRequest(): SignedHttpRequest {
  return signRequest(baseRequest(), {
    label: "merchant",
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: merchant.privateKey,
    created: CREATED,
    coveredComponents: ["@method", "@authority", "@path", "content-digest"],
  });
}

function signGatewayRequest(): SignedHttpRequest {
  return signRequest(baseRequest(), {
    label: "gateway",
    keyId: "gateway-key-9",
    alg: "ed25519",
    key: gateway.privateKey,
    created: CREATED,
    coveredComponents: ["@method", "@authority", "@path", "content-digest"],
  });
}

function dualRequest(): SignedHttpRequest {
  return mergeSignatures(signMerchantRequest(), signGatewayRequest());
}

function settlementResponse(): HttpResponseLike {
  return {
    status: 200,
    headers: {
      "content-type": "application/json",
      "x-settlement-id": "stl_42",
    },
    body: RESPONSE_BODY,
  };
}

function dualResponse(): SignedHttpResponse {
  const merchantSigned = signResponse(settlementResponse(), {
    keyId: "merchant-key-1",
    alg: "ed25519",
    key: merchant.privateKey,
    created: CREATED,
    expires: CREATED + 600,
    label: "merchant",
    coveredComponents: ["@status", "content-digest"],
  });
  return addResponseSignature(merchantSigned, {
    keyId: "gateway-key-9",
    alg: "ed25519",
    key: gateway.privateKey,
    created: CREATED,
    expires: CREATED + 600,
    label: "gateway",
    coveredComponents: ["@status", "content-digest"],
  });
}

/** One shared rotation list: merchant hits the first entry, gateway the second. */
function globalCandidates() {
  return [merchant.publicKey, gateway.publicKey];
}

// ---------- request side: verifyAllLabels ----------

test("verifyAllLabels x candidateKeys: two labels each hit a different candidate of the same global list", () => {
  const results = verifyAllLabels(dualRequest(), {
    now: NOW,
    candidateKeys: globalCandidates(),
  });
  assert.equal(results.length, 2);
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, true);
  assert.equal(results[0]?.keyId, "merchant-key-1");
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
  assert.equal(results[1]?.keyId, "gateway-key-9");
});

test("verifyAllLabels x candidateKeys: removing the gateway key rejects only the gateway label", () => {
  const results = verifyAllLabels(dualRequest(), {
    now: NOW,
    candidateKeys: [merchant.publicKey],
  });
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "SIGNATURE_MISMATCH");
});

test("verifyAllLabels x candidateKeys: removing the merchant key rejects only the merchant label", () => {
  const results = verifyAllLabels(dualRequest(), {
    now: NOW,
    candidateKeys: [gateway.publicKey],
  });
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "SIGNATURE_MISMATCH");
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
});

test("verifyAllLabels x candidateKeys: a per-label list replaces the global list for its label (no throw)", () => {
  // The merchant is mapped to a list that never signed anything, so
  // it must fail even though its real key sits in the global list;
  // the gateway is unmapped, so it still verifies off the global list.
  // Combining both options is legal — see the header note.
  const results = verifyAllLabels(dualRequest(), {
    now: NOW,
    candidateKeys: globalCandidates(),
    candidateKeysByLabel: { merchant: [WRONG.publicKey] },
  });
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "SIGNATURE_MISMATCH");
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
});

test("verifyAllLabels x candidateKeys: an empty global list is a configuration error", () => {
  assert.throws(
    () =>
      verifyAllLabels(dualRequest(), {
        now: NOW,
        candidateKeys: [],
      }),
    /verifyRequest: `candidateKeys` must be a non-empty array of KeyObjects/,
  );
});

test("verifyAllLabels x candidateKeys: global candidates are mutually exclusive with a static key", () => {
  assert.throws(
    () =>
      verifyAllLabels(dualRequest(), {
        now: NOW,
        key: merchant.publicKey,
        candidateKeys: globalCandidates(),
      }),
    /mutually exclusive/,
  );
});

// ---------- response side: verifyAllResponseLabels ----------

test("verifyAllResponseLabels x candidateKeys: two labels each hit a different candidate of the same global list", () => {
  const results = verifyAllResponseLabels(dualResponse(), {
    now: NOW,
    candidateKeys: globalCandidates(),
  });
  assert.equal(results.length, 2);
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, true);
  assert.equal(results[0]?.keyId, "merchant-key-1");
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
  assert.equal(results[1]?.keyId, "gateway-key-9");
});

test("verifyAllResponseLabels x candidateKeys: removing the gateway key rejects only the gateway label", () => {
  const results = verifyAllResponseLabels(dualResponse(), {
    now: NOW,
    candidateKeys: [merchant.publicKey],
  });
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "SIGNATURE_MISMATCH");
});

test("verifyAllResponseLabels x candidateKeys: a per-label list replaces the global list for its label (no throw)", () => {
  const results = verifyAllResponseLabels(dualResponse(), {
    now: NOW,
    candidateKeys: globalCandidates(),
    candidateKeysByLabel: { merchant: [WRONG.publicKey] },
  });
  assert.equal(results[0]?.label, "merchant");
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "SIGNATURE_MISMATCH");
  assert.equal(results[1]?.label, "gateway");
  assert.equal(results[1]?.ok, true);
});

test("verifyAllResponseLabels x candidateKeys: an empty global list is a configuration error", () => {
  assert.throws(
    () =>
      verifyAllResponseLabels(dualResponse(), {
        now: NOW,
        candidateKeys: [],
      }),
    /verifyRequest: `candidateKeys` must be a non-empty array of KeyObjects/,
  );
});

test("verifyAllResponseLabels x candidateKeys: global candidates are mutually exclusive with a static key", () => {
  assert.throws(
    () =>
      verifyAllResponseLabels(dualResponse(), {
        now: NOW,
        key: merchant.publicKey,
        candidateKeys: globalCandidates(),
      }),
    /mutually exclusive/,
  );
});
