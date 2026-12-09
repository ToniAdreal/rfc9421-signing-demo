import test from "node:test";
import assert from "node:assert/strict";
import { sign as edSign } from "node:crypto";
import {
  addResponseSignature,
  buildSignatureBase,
  contentDigest,
  generateEd25519KeyPair,
  isVerifyError,
  signatureInputValue,
  signResponse,
  verifyAllResponseLabels,
  verifyAllResponseLabelsAsync,
  verifyResponse,
  verifyResponseAsync,
  verifyResponseOrThrow,
  verifiedFetch,
  type SignedHttpResponse,
  type VerifiedFetchResponse,
} from "../src/index.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
// Backlog #1633: `verifyResponse` gains an opt-in `requireStatus` — a
// response signature that does not cover `@status` binds no status
// code, so a 200-signed body can be replayed onto a 500 response.
// `signResponse` covers `@status` by default, so the status-less
// shapes below are minted by explicit `coveredComponents` overrides:
// `["content-digest"]` (body present) or `["content-type"]` (no body).
// The check runs before the signature base is rebuilt, like
// `requiredComponents`, so a forged status-less signature reports
// `MISSING_STATUS` rather than `SIGNATURE_MISMATCH`.
const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = '{"amount":10630,"currency":"USD"}';
const MISSING_STATUS_REASON =
  "signature does not cover `@status` but requireStatus is set";

const { publicKey, privateKey } = generateEd25519KeyPair();
const merchant = generateEd25519KeyPair();
const gateway = generateEd25519KeyPair();
const other = generateEd25519KeyPair();

type KeyPair = { publicKey: typeof publicKey; privateKey: typeof privateKey };

/** Sign `body` over `content-digest` only — no `@status` anywhere. */
function signedResponseNoStatus(
  body: string | undefined,
  label = "sig1",
  pair: KeyPair = { publicKey, privateKey },
): SignedHttpResponse {
  const signed = signResponse(
    { status: 200, headers: { "content-type": "application/json" }, body },
    {
      label,
      key: pair.privateKey,
      keyId: "k",
      alg: "ed25519",
      created: CREATED,
      coveredComponents:
        body !== undefined ? ["content-digest"] : ["content-type"],
    },
  );
  assert.ok(!signed.headers["signature-input"]?.includes("@status"));
  return signed;
}

/** Sign `body` with the default coverage — `@status` is covered. */
function signedResponseWithStatus(
  body: string | undefined,
  label = "sig1",
  pair: KeyPair = { publicKey, privateKey },
): SignedHttpResponse {
  const signed = signResponse(
    { status: 200, headers: { "content-type": "application/json" }, body },
    {
      label,
      key: pair.privateKey,
      keyId: "k",
      alg: "ed25519",
      created: CREATED,
    },
  );
  assert.ok(signed.headers["signature-input"]?.includes("@status"));
  return signed;
}

/**
 * Dual-sign `body`: merchant covers `@status` (default coverage),
 * gateway covers `content-digest` only. The merchant label is the
 * control; the gateway label is the status-less one.
 */
function dualSignedMixedStatus(body: string): SignedHttpResponse {
  const merchantSigned = signedResponseWithStatus(body, "merchant", merchant);
  return addResponseSignature(merchantSigned, {
    label: "gateway",
    key: gateway.privateKey,
    keyId: "gw",
    alg: "ed25519",
    created: CREATED,
    coveredComponents: ["content-digest"],
  });
}

// ---------- verifyResponse: the gate ----------

test("verifyResponseRequireStatus: signature without @status fails with MISSING_STATUS (code, reason, wire fields pinned)", () => {
  const signed = signedResponseNoStatus(BODY);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_STATUS");
  assert.equal(res.reason, MISSING_STATUS_REASON);
  assert.equal(res.label, "sig1");
  assert.equal(res.keyId, "k");
  assert.equal(res.alg, "ed25519");
  assert.deepEqual(res.coveredComponents, ["content-digest"]);
});

test("verifyResponseRequireStatus: unset (default) leaves a status-less signature verifying", () => {
  const signed = signedResponseNoStatus(BODY);
  const res = verifyResponse(signed, { key: publicKey, now: NOW });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireStatus: explicit false leaves a status-less signature verifying", () => {
  const signed = signedResponseNoStatus(BODY);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: false,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireStatus: @status covered still verifies with requireStatus", () => {
  const signed = signedResponseWithStatus(BODY);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireStatus: quoted \"@status\" counts as covered (hand-built foreign wire fixture)", () => {
  // This library's own signer never emits the quoted form — it takes
  // `coveredComponents` as bare identifiers — but a foreign signer
  // may serialize the component list as `("@status" "content-digest")`
  // (RFC 9421 §2.4 allows quoted identifiers), and the parser
  // normalizes that to `@status`. The fixture is hand-built with the
  // exported `buildSignatureBase` / `signatureInputValue` helpers over
  // the exact `RequestLike` shape `verifyResponse` synthesizes
  // internally, and signed with raw ed25519 — no `signResponse` call,
  // so the wire spelling is the foreign one, not this library's.
  const params = { created: CREATED, keyid: "k", alg: "ed25519" };
  const reqLike = {
    method: "",
    url: "https://response.invalid/",
    headers: {
      "content-type": "application/json",
      "content-digest": contentDigest(BODY),
    },
    body: BODY,
    status: 200,
  };
  const base = buildSignatureBase(["@status", "content-digest"], reqLike, params);
  const sig = edSign(null, Buffer.from(base, "utf8"), privateKey);
  const input = signatureInputValue("sig1", ["@status", "content-digest"], params);
  assert.ok(input.includes('"@status"'), `expected quoted @status, got ${input}`);
  const signed: SignedHttpResponse = {
    status: 200,
    headers: {
      "content-type": "application/json",
      "content-digest": contentDigest(BODY),
      "signature-input": input,
      signature: `sig1=:${sig.toString("base64")}:`,
    },
    body: BODY,
  };
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verifyResponseRequireStatus: tampered status still fails with SIGNATURE_MISMATCH (the binding is real)", () => {
  const signed = signedResponseWithStatus(BODY);
  const replayed: SignedHttpResponse = { ...signed, status: 500 };
  const res = verifyResponse(replayed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "SIGNATURE_MISMATCH");
});

test("verifyResponseRequireStatus: a forged status-less signature reports MISSING_STATUS, not SIGNATURE_MISMATCH (policy before crypto)", () => {
  const signed = signedResponseNoStatus(BODY, "sig1", other);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_STATUS");
});

test("verifyResponseRequireStatus: a status-less signature with no body fails the same way", () => {
  const signed = signedResponseNoStatus(undefined);
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_STATUS");
  assert.deepEqual(res.coveredComponents, ["content-type"]);
});

test("verifyResponseRequireStatus: @status;req does not satisfy the requirement (it binds the request's status, not the response's)", () => {
  const trigger = {
    method: "POST",
    url: "https://merchant.example/charge",
    headers: {},
    status: 200,
  };
  const signed = signResponse(
    { status: 200, headers: { "content-type": "application/json" }, body: BODY },
    {
      key: privateKey,
      keyId: "k",
      alg: "ed25519",
      created: CREATED,
      coveredComponents: ["@status;req", "content-digest"],
      request: trigger,
    },
  );
  // The `;req` form verifies fine against the attached request —
  // the failure below is the requirement, not the signature.
  const withoutRequirement = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    request: trigger,
  });
  assert.equal(withoutRequirement.ok, true, JSON.stringify(withoutRequirement));
  const res = verifyResponse(signed, {
    key: publicKey,
    now: NOW,
    request: trigger,
    requireStatus: true,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_STATUS");
});

test("verifyResponseRequireStatus: an unsigned response reports MISSING_SIGNATURE_INPUT, not MISSING_STATUS", () => {
  const res = verifyResponse(
    { status: 200, headers: { "content-type": "application/json" }, body: BODY },
    { key: publicKey, now: NOW, requireStatus: true },
  );
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_SIGNATURE_INPUT");
});

test("verifyResponseRequireStatus: non-boolean requireStatus values fail fast", () => {
  const signed = signedResponseNoStatus(BODY);
  for (const bad of ["yes", 1, null]) {
    assert.throws(
      () =>
        verifyResponse(signed, {
          key: publicKey,
          now: NOW,
          requireStatus: bad as unknown as boolean,
        }),
      /verifyResponse: `requireStatus` must be a boolean, got (string|number|null)/,
    );
  }
});

test("verifyResponseRequireStatus: verifyResponseOrThrow throws a VerifyError carrying MISSING_STATUS", () => {
  const signed = signedResponseNoStatus(BODY);
  assert.throws(
    () =>
      verifyResponseOrThrow(signed, {
        key: publicKey,
        now: NOW,
        requireStatus: true,
      }),
    (e: unknown) =>
      isVerifyError(e) &&
      e.code === "MISSING_STATUS" &&
      e.reason === MISSING_STATUS_REASON,
  );
});

// ---------- verifyResponseAsync: the async twin ----------

test("verifyResponseRequireStatus: verifyResponseAsync honors the gate", async () => {
  const rejected = signedResponseNoStatus(BODY);
  const bad = await verifyResponseAsync(rejected, {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "MISSING_STATUS");
  assert.equal(bad.reason, MISSING_STATUS_REASON);
  const ok = await verifyResponseAsync(signedResponseWithStatus(BODY), {
    key: publicKey,
    now: NOW,
    requireStatus: true,
  });
  assert.equal(ok.ok, true, JSON.stringify(ok));
  await assert.rejects(
    verifyResponseAsync(rejected, {
      key: publicKey,
      now: NOW,
      requireStatus: "yes" as unknown as boolean,
    }),
    /verifyResponseAsync: `requireStatus` must be a boolean, got string/,
  );
});

// ---------- verifyAllResponseLabels: per-label coverage ----------

test("verifyResponseRequireStatus: verifyAllResponseLabels global true rejects only the status-less label", () => {
  const signed = dualSignedMixedStatus(BODY);
  const results = verifyAllResponseLabels(signed, {
    keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
    now: NOW,
    requireStatus: true,
  });
  assert.equal(results.length, 2);
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("merchant")?.ok, true, JSON.stringify(results));
  assert.equal(byLabel.get("gateway")?.ok, false);
  assert.equal(byLabel.get("gateway")?.code, "MISSING_STATUS");
  assert.equal(byLabel.get("gateway")?.reason, MISSING_STATUS_REASON);
});

test("verifyResponseRequireStatus: verifyAllResponseLabels requireStatusByLabel isolates the check per label", () => {
  const signed = dualSignedMixedStatus(BODY);
  const results = verifyAllResponseLabels(signed, {
    keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
    now: NOW,
    requireStatusByLabel: { gateway: true },
  });
  assert.equal(results.length, 2);
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("merchant")?.ok, true, JSON.stringify(results));
  assert.equal(byLabel.get("gateway")?.code, "MISSING_STATUS");
});

test("verifyResponseRequireStatus: verifyAllResponseLabels per-label false overrides the global true", () => {
  const signed = dualSignedMixedStatus(BODY);
  const results = verifyAllResponseLabels(signed, {
    keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
    now: NOW,
    requireStatus: true,
    requireStatusByLabel: { gateway: false },
  });
  assert.equal(results.length, 2);
  for (const r of results) assert.equal(r.ok, true, JSON.stringify(results));
});

test("verifyResponseRequireStatus: verifyAllResponseLabels a forged status-less label still reports MISSING_STATUS", () => {
  const merchantSigned = signedResponseWithStatus(BODY, "merchant", merchant);
  const forgedGateway = signResponse(
    { status: 200, headers: { "content-type": "application/json" }, body: BODY },
    {
      label: "gateway",
      key: other.privateKey,
      keyId: "gw",
      alg: "ed25519",
      created: CREATED,
      coveredComponents: ["content-digest"],
    },
  );
  const dual: SignedHttpResponse = {
    ...merchantSigned,
    headers: {
      ...merchantSigned.headers,
      "signature-input": `${merchantSigned.headers["signature-input"]}, ${forgedGateway.headers["signature-input"]}`,
      signature: `${merchantSigned.headers["signature"]}, ${forgedGateway.headers["signature"]}`,
    },
  };
  const results = verifyAllResponseLabels(dual, {
    keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
    now: NOW,
    requireStatus: true,
  });
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("merchant")?.ok, true, JSON.stringify(results));
  assert.equal(byLabel.get("gateway")?.code, "MISSING_STATUS");
});

test("verifyResponseRequireStatus: verifyAllResponseLabels non-boolean values fail fast", () => {
  const signed = dualSignedMixedStatus(BODY);
  const keys = { merchant: merchant.publicKey, gateway: gateway.publicKey };
  assert.throws(
    () =>
      verifyAllResponseLabels(signed, {
        keys,
        now: NOW,
        requireStatus: "yes" as unknown as boolean,
      }),
    /verifyAllResponseLabels: `requireStatus` must be a boolean, got string/,
  );
  assert.throws(
    () =>
      verifyAllResponseLabels(signed, {
        keys,
        now: NOW,
        requireStatusByLabel: { gateway: "yes" as unknown as boolean },
      }),
    /verifyAllResponseLabels: `requireStatusByLabel\["gateway"\]` must be a boolean, got string/,
  );
  assert.throws(
    () =>
      verifyAllResponseLabels(signed, {
        keys,
        now: NOW,
        requireStatusByLabel: [] as unknown as Record<string, boolean>,
      }),
    /verifyAllResponseLabels: `requireStatusByLabel` must be a label→boolean object/,
  );
});

test("verifyResponseRequireStatus: verifyAllResponseLabelsAsync honors the per-label map", async () => {
  const signed = dualSignedMixedStatus(BODY);
  const results = await verifyAllResponseLabelsAsync(signed, {
    keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
    now: NOW,
    requireStatusByLabel: { gateway: true },
  });
  assert.equal(results.length, 2);
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("merchant")?.ok, true, JSON.stringify(results));
  assert.equal(byLabel.get("gateway")?.code, "MISSING_STATUS");
  await assert.rejects(
    verifyAllResponseLabelsAsync(signed, {
      keys: { merchant: merchant.publicKey, gateway: gateway.publicKey },
      now: NOW,
      requireStatusByLabel: { gateway: 1 as unknown as boolean },
    }),
    /verifyAllResponseLabelsAsync: `requireStatusByLabel\["gateway"\]` must be a boolean, got number/,
  );
});

// ---------- verifiedFetch: passthrough ----------

test("verifyResponseRequireStatus: verifiedFetch passes requireStatus through to the response verification", async () => {
  const fetchNoStatus = async (): Promise<VerifiedFetchResponse> => {
    const signed = signedResponseNoStatus(BODY);
    return {
      status: 200,
      headers: new Headers(signed.headers),
      arrayBuffer: async () => new ArrayBuffer(0),
      body: new ReadableStream<Uint8Array<ArrayBuffer>>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(BODY));
          controller.close();
        },
      }),
    };
  };
  await assert.rejects(
    verifiedFetch(
      "http://127.0.0.1:9/charge",
      { method: "POST", body: "{}" },
      {
        sign: {
          keyId: "client-key",
          alg: "ed25519",
          key: merchant.privateKey,
          created: CREATED,
        },
        verify: { key: publicKey, now: NOW, requireStatus: true },
        fetchImpl: fetchNoStatus,
      },
    ),
    (e: unknown) =>
      isVerifyError(e) &&
      e.code === "MISSING_STATUS" &&
      e.reason === MISSING_STATUS_REASON,
  );
  const fetchWithStatus = async (): Promise<VerifiedFetchResponse> => {
    const signed = signedResponseWithStatus(BODY);
    return {
      status: 200,
      headers: new Headers(signed.headers),
      arrayBuffer: async () => new ArrayBuffer(0),
      body: new ReadableStream<Uint8Array<ArrayBuffer>>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(BODY));
          controller.close();
        },
      }),
    };
  };
  const ok = await verifiedFetch(
    "http://127.0.0.1:9/charge",
    { method: "POST", body: "{}" },
    {
      sign: {
        keyId: "client-key",
        alg: "ed25519",
        key: merchant.privateKey,
        created: CREATED,
      },
      verify: { key: publicKey, now: NOW, requireStatus: true },
      fetchImpl: fetchWithStatus,
    },
  );
  assert.equal(ok.verifyResult.ok, true, JSON.stringify(ok.verifyResult));
  assert.equal(ok.body, BODY);
});
