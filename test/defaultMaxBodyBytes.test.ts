import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_MAX_BODY_BYTES,
  createVerifiedFetchHandler,
  generateEd25519KeyPair,
  signRequest,
  type VerifyResult,
} from "../src/index.js";

// Backlog #1697: every existing maxBodyBytes test passes an explicit
// small cap, so the default 1 MiB path — the one a deployment that
// never sets the option actually runs — had no name-level pin: a
// careless edit to DEFAULT_MAX_BODY_BYTES would silently raise (or
// lower) the flood bound every handler, fetch handler, and
// verifiedFetch inherits, with no test turning red. These tests pin
// the constant to its literal value and walk the no-option path at
// exactly that literal size, so the fixtures do not move if the
// constant does.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const URL = "http://127.0.0.1/webhook";
// The literal, not DEFAULT_MAX_BODY_BYTES: deriving the fixture size
// from the constant would let a mutated constant resize the fixture
// to match and stay green.
const ONE_MIB = 1_048_576;

const gateway = generateEd25519KeyPair();

function handler(calls: VerifyResult[]) {
  // Deliberately no handler options: maxBodyBytes must fall back to
  // DEFAULT_MAX_BODY_BYTES.
  return createVerifiedFetchHandler(
    { key: gateway.publicKey, now: NOW },
    (_req, result) => {
      calls.push(result);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  );
}

test("DEFAULT_MAX_BODY_BYTES is pinned at 1 MiB", () => {
  assert.equal(DEFAULT_MAX_BODY_BYTES, ONE_MIB);
});

test("default cap: a signed body of exactly 1 MiB verifies with no maxBodyBytes option", async () => {
  const body = "x".repeat(ONE_MIB);
  const signed = signRequest(
    {
      method: "POST",
      url: URL,
      headers: { "content-type": "text/plain" },
      body,
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: gateway.privateKey,
      created: CREATED,
    },
  );
  const calls: VerifyResult[] = [];
  const res = await handler(calls)(
    new Request(URL, {
      method: "POST",
      headers: signed.headers as Record<string, string>,
      body,
    }),
  );
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(await res.text()), { ok: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.ok, true);
  assert.equal(calls[0]?.keyId, "gateway-key");
});

test("default cap: a body one byte over 1 MiB is answered 413 with no maxBodyBytes option", async () => {
  // Unsigned on purpose: the cap is enforced while buffering, before
  // any verification, so the answer is 413, never 401 — and the
  // business handler is never called.
  const calls: VerifyResult[] = [];
  const res = await handler(calls)(
    new Request(URL, {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "x".repeat(ONE_MIB + 1),
    }),
  );
  assert.equal(res.status, 413);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "request body too large",
    code: "BODY_TOO_LARGE",
  });
  assert.equal(calls.length, 0);
});
